"""Storage and audited downloads confined to a configured calibration bucket."""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from typing import Callable
from urllib.parse import urlsplit
from uuid import UUID

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from .permissions import RUN_CREATE, RUN_READ
from .scan_artifacts import FORMATS, NameHashes, scan_bytes


PREFIX = "calibration-artifacts/"
LINK_SECONDS = 3600
BUCKET = re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")
POLICY = Path(__file__).with_name("lifecycle.json")


def client_from_env():
    endpoint = os.environ["CAL_OBJECT_ENDPOINT_URL"]
    uri = urlsplit(endpoint)
    if uri.scheme != "https" or not uri.hostname or uri.username or uri.password or uri.query or uri.fragment:
        raise ValueError("Use the customer's configured HTTPS object-store endpoint")
    region = os.environ["CAL_OBJECT_REGION"]
    access_key = os.environ["CAL_OBJECT_ACCESS_KEY_ID"]
    secret_key = os.environ["CAL_OBJECT_SECRET_ACCESS_KEY"]
    if not region or not access_key or not secret_key:
        raise ValueError("Object-store credentials and region must be configured")
    return boto3.client(
        "s3", endpoint_url=endpoint, region_name=region,
        aws_access_key_id=access_key, aws_secret_access_key=secret_key,
        aws_session_token=os.getenv("CAL_OBJECT_SESSION_TOKEN"),
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                      retries={"total_max_attempts": 1}, connect_timeout=5, read_timeout=30),
    )


@dataclass(frozen=True)
class Actor:
    id: UUID
    org_id: UUID
    site_id: UUID
    points: frozenset[str]

    def require(self, point: str, artifact) -> None:
        if ((self.org_id, self.site_id) != (artifact.org_id, artifact.site_id)
                or point not in self.points):
            raise PermissionError("Calibration access denied")


@dataclass(frozen=True)
class Artifact:
    id: UUID
    org_id: UUID
    site_id: UUID
    suffix: str

    def __post_init__(self):
        if self.suffix not in FORMATS:
            raise ValueError("Unsupported calibration artifact format")
        if not all(isinstance(value, UUID) for value in (self.id, self.org_id, self.site_id)):
            raise ValueError("Calibration references must use UUIDs")

    @property
    def key(self) -> str:
        return f"{PREFIX}{self.org_id}/{self.site_id}/{self.id}{self.suffix}"


@dataclass(frozen=True)
class DownloadAudit:
    actor_id: UUID
    org_id: UUID
    site_id: UUID
    artifact_id: UUID
    occurred_at: datetime
    expires_after_seconds: int
    action: str = "calibration.artifact.download_link_issued"


class CalibrationStorage:
    def __init__(self, client, bucket: str, audit: Callable[[DownloadAudit], None]):
        if not BUCKET.fullmatch(bucket):
            raise ValueError("Configure the dedicated non-versioned calibration bucket")
        self.client = client
        self.bucket = bucket
        self.audit = audit
        self._verified = False

    @classmethod
    def from_env(cls, audit: Callable[[DownloadAudit], None]):
        return cls(client_from_env(), os.environ["CAL_OBJECT_BUCKET"], audit)

    def _require_unversioned(self) -> None:
        versioning = self.client.get_bucket_versioning(Bucket=self.bucket)
        if versioning.get("Status"):
            raise ValueError("Lifecycle requires a bucket without prior versioning")

    def configure_lifecycle(self) -> dict:
        self._require_unversioned()
        desired = json.loads(POLICY.read_text(encoding="utf-8"))
        try:
            existing = self.client.get_bucket_lifecycle_configuration(Bucket=self.bucket).get("Rules", [])
        except ClientError as error:
            if error.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            existing = []
        if existing and existing != desired["Rules"]:
            raise ValueError("Review existing bucket lifecycle rules before applying the calibration policy")
        if not existing:
            self.client.put_bucket_lifecycle_configuration(Bucket=self.bucket, LifecycleConfiguration=desired)
        return self.verify_lifecycle()

    def verify_lifecycle(self) -> dict:
        self._verified = False
        self._require_unversioned()
        desired = json.loads(POLICY.read_text(encoding="utf-8"))
        observed = self.client.get_bucket_lifecycle_configuration(Bucket=self.bucket).get("Rules", [])
        if observed != desired["Rules"]:
            raise RuntimeError("Lifecycle readback did not match the expected 180-day policy")
        self._verified = True
        return {"bucket": self.bucket, "rules": observed}

    def publish(self, actor: Actor, artifact: Artifact, payload: bytes, names: NameHashes) -> None:
        actor.require(RUN_CREATE, artifact)
        if scan_bytes(payload, artifact.suffix, names):
            raise ValueError("Calibration artifact failed the privacy scan")
        if not self._verified:
            self.verify_lifecycle()
        self.client.put_object(Bucket=self.bucket, Key=artifact.key, Body=payload, IfNoneMatch="*")

    def download_link(self, actor: Actor, artifact: Artifact, *, audit=None) -> str:
        actor.require(RUN_READ, artifact)
        if not self._verified:
            self.verify_lifecycle()
        self.client.head_object(Bucket=self.bucket, Key=artifact.key)
        link = self.client.generate_presigned_url("get_object", Params={
            "Bucket": self.bucket, "Key": artifact.key,
            "ResponseContentDisposition": f"attachment; filename=calibration-report{artifact.suffix}",
            "ResponseCacheControl": "no-store",
        }, ExpiresIn=LINK_SECONDS)
        callback = audit if audit is not None else self.audit
        callback(DownloadAudit(actor.id, actor.org_id, actor.site_id, artifact.id,
                               datetime.now(timezone.utc), LINK_SECONDS))
        return link
