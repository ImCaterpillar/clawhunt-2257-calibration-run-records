"""Scan local calibration artifacts without copying source text into findings."""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from html.parser import HTMLParser
from io import BytesIO, TextIOWrapper
from pathlib import Path
from typing import BinaryIO, Iterator
import argparse
import csv
import hmac
import json
import os
import re
import unicodedata


FORMATS = frozenset({".csv", ".parquet", ".json", ".html"})
PATTERNS = {
    "mobile": re.compile(r"(?<![0-9])1[3-9][0-9]{9}(?![0-9])"),
    "credit_code": re.compile(r"(?<![0-9A-Z])[0123456789ABCDEFGHJKLMNPQRTUWXY]{18}(?![0-9A-Z])"),
    "email": re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}", re.IGNORECASE),
}
HEX_DIGEST = re.compile(r"[0-9a-f]{64}")


def normalized(value: str) -> str:
    return unicodedata.normalize("NFKC", value)


@dataclass(frozen=True)
class NameHashes:
    salt: bytes
    by_length: dict[int, frozenset[bytes]]

    @classmethod
    def load(cls, salt: bytes, roster: list[dict]):
        if not salt or not isinstance(roster, list):
            raise ValueError("Provide the name-hash key and a digest roster")
        grouped: dict[int, set[bytes]] = {}
        for entry in roster:
            length, digest = entry["length"], entry["hmac_sha256"]
            if type(length) is not int or length < 1 or not HEX_DIGEST.fullmatch(digest):
                raise ValueError("Invalid name-hash roster")
            grouped.setdefault(length, set()).add(bytes.fromhex(digest))
        return cls(salt, {size: frozenset(values) for size, values in grouped.items()})

    def matches(self, value: str) -> bool:
        for length, digests in self.by_length.items():
            for offset in range(len(value) - length + 1):
                candidate = value[offset:offset + length].encode("utf-8")
                if hmac.digest(self.salt, candidate, sha256) in digests:
                    return True
        return False


def nested_strings(value) -> Iterator[str]:
    if isinstance(value, dict):
        for key, nested in value.items():
            yield str(key)
            yield from nested_strings(nested)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from nested_strings(item)
    elif isinstance(value, bytes):
        yield value.decode("utf-8")
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        yield str(value)


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON report field")
    return result


class HTMLFields(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.fields: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.fields.append(tag)
        self.fields.extend(nested_strings(attrs))

    def handle_data(self, data):
        self.fields.append(data)

    handle_comment = handle_data


def contents(source: BinaryIO, suffix: str) -> Iterator[str]:
    if suffix == ".parquet":
        from pyarrow.parquet import ParquetFile

        with ParquetFile(source) as file:
            yield from file.schema.names
            for name, value in (file.metadata.metadata or {}).items():
                if name != b"ARROW:schema":
                    yield from nested_strings((name, value))
            for batch in file.iter_batches(batch_size=4096):
                yield from nested_strings(batch.to_pylist())
        return
    reader = TextIOWrapper(source, encoding="utf-8-sig", newline="")
    try:
        if suffix == ".csv":
            for row in csv.reader(reader, strict=True):
                yield from row
        elif suffix == ".json":
            yield from nested_strings(json.load(reader, object_pairs_hook=unique_keys))
        elif suffix == ".html":
            parser = HTMLFields()
            parser.feed(reader.read())
            parser.close()
            yield from parser.fields
        else:
            raise ValueError("Unsupported artifact format")
    finally:
        reader.detach()


def scan(source: BinaryIO, suffix: str, names: NameHashes) -> dict[str, int]:
    hits: Counter[str] = Counter()
    for field in contents(source, suffix.casefold()):
        value = normalized(field)
        hits.update(rule for rule, pattern in PATTERNS.items()
                    if pattern.search(value.upper() if rule == "credit_code" else value))
        if names.matches(value):
            hits["contact_name_hash"] += 1
    return dict(hits)


def scan_bytes(payload: bytes, suffix: str, names: NameHashes) -> dict[str, int]:
    return scan(BytesIO(payload), suffix, names)


def inventory(root: Path) -> list[Path]:
    def stop(error):
        raise error

    files = []
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Provide an ordinary artifact directory")
    for current, dirs, names in os.walk(root, onerror=stop):
        directory = Path(current)
        if any((directory / item).is_symlink() for item in dirs):
            raise ValueError("Directory contains a symbolic link")
        for name in names:
            file = directory / name
            if file.is_symlink() or not file.is_file() or file.suffix.casefold() not in FORMATS:
                raise ValueError("Unexpected file in artifact inventory")
            files.append(file)
    if not files:
        raise ValueError("No calibration artifacts found")
    return sorted(files, key=lambda item: item.relative_to(root).as_posix())


def inspect_directory(root: Path, names: NameHashes) -> dict:
    rows, failures = [], 0
    for index, file in enumerate(inventory(root), 1):
        row = {"file": index, "format": file.suffix.casefold()[1:]}
        try:
            with file.open("rb") as source:
                row["matches"] = scan(source, file.suffix, names)
        except Exception as error:
            row["read_error"] = type(error).__name__
            failures += 1
        rows.append(row)
    total: Counter[str] = Counter()
    for row in rows:
        total.update(row.get("matches", {}))
    return {"status": "incomplete" if failures else "alert" if total else "clear",
            "files": len(rows), "matches": dict(total), "results": rows}


def cli(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--name-hashes", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        roster = json.loads(args.name_hashes.read_text(encoding="utf-8"))
        names = NameHashes.load(os.environ["CAL_CONTACT_HASH_KEY"].encode("utf-8"), roster)
        result = inspect_directory(args.root, names)
    except Exception as error:
        result = {"status": "incomplete", "configuration_error": type(error).__name__}
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return {"incomplete": 2, "alert": 1, "clear": 0}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(cli())
