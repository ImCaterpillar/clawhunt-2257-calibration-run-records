"""Ephemeral HTTPS S3 service using the same binary as the #2246 proof."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
from secrets import token_hex
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

from calibration_storage.object_storage import client_from_env


BUCKET = "calibration-proof-2257"


def free_ports(count):
    listeners = [socket.socket() for _ in range(count)]
    try:
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]
    finally:
        for listener in listeners:
            listener.close()


@contextmanager
def s3_fixture(monkeypatch):
    binary = Path(os.environ["CAL_S3_PROOF_SERVER"]).resolve(strict=True)
    version = subprocess.check_output([binary, "version"], timeout=10, text=True).splitlines()[0]
    with TemporaryDirectory(prefix="cal-run-s3-", dir="/tmp") as temp:
        work = Path(temp)
        cert, key = work / "cert.pem", work / "key.pem"
        conf = work / "test-tls.cnf"
        conf.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=127.0.0.1\n"
                        "[ext]\nsubjectAltName=IP:127.0.0.1\n", encoding="utf-8")
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                        "-config", conf, "-keyout", key, "-out", cert], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
        flags = ("s3.port", "s3.port.grpc", "master.port", "master.port.grpc", "volume.port", "volume.port.grpc",
                 "filer.port", "filer.port.grpc", "admin.port", "admin.port.grpc")
        ports = dict(zip(flags, free_ports(len(flags))))
        endpoint = f"https://127.0.0.1:{ports['s3.port']}"
        access, secret = token_hex(12), token_hex(24)
        settings = {"CAL_OBJECT_ENDPOINT_URL": endpoint, "CAL_OBJECT_REGION": "us-east-1", "CAL_OBJECT_BUCKET": BUCKET,
                    "CAL_OBJECT_ACCESS_KEY_ID": access, "CAL_OBJECT_SECRET_ACCESS_KEY": secret, "AWS_CA_BUNDLE": str(cert),
                    "NO_PROXY": "127.0.0.1,localhost"}
        for name, value in settings.items():
            monkeypatch.setenv(name, value)
        monkeypatch.delenv("CAL_OBJECT_SESSION_TOKEN", raising=False)
        identity = work / "identity.json"
        identity.write_text(json.dumps({"identities": [{"name": "fictional-s3-proof",
                            "credentials": [{"accessKey": access, "secretKey": secret}],
                            "actions": ["Admin", "Read", "List", "Write"]}]}), encoding="utf-8")
        identity.chmod(0o600)
        args = [str(binary), "mini", "-ip=127.0.0.1", "-ip.bind=127.0.0.1", f"-dir={work / 'storage'}",
                f"-s3.cert.file={cert}", f"-s3.key.file={key}", f"-s3.config={identity}", "-webdav=false",
                "-s3.port.iceberg=0", "-s3.port.lance=0", "-admin.ui=false", "-admin.port.legacy=0",
                *(f"-{k}={v}" for k, v in ports.items())]
        with (work / "seaweed.log").open("w", encoding="utf-8") as log:
            process = subprocess.Popen(args, cwd=work, stdout=log, stderr=subprocess.STDOUT)
            try:
                opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                deadline = monotonic() + 25
                while monotonic() < deadline and process.poll() is None:
                    try:
                        with opener.open(endpoint, timeout=1):
                            raise AssertionError("An unauthenticated S3 request was accepted")
                    except HTTPError as error:
                        assert error.code == 403, error.code
                        break
                    except (URLError, TimeoutError):
                        sleep(0.2)
                else:
                    raise RuntimeError("Isolated HTTPS S3 service did not start")
                client = client_from_env()
                try:
                    client.create_bucket(Bucket=BUCKET)
                    yield client, opener, version
                finally:
                    client.close()
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
