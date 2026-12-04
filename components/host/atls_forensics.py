import hashlib
import hmac
import ipaddress
import re
import ssl
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit


class ForensicVerificationError(Exception):
    pass


class S3Client(Protocol):
    def get_bucket_versioning(self, **kwargs: object) -> Mapping[str, object]: ...
    def get_object_lock_configuration(self, **kwargs: object) -> Mapping[str, object]: ...
    def put_object(self, **kwargs: object) -> Mapping[str, object]: ...
    def head_object(self, **kwargs: object) -> Mapping[str, object]: ...
    def get_object(self, **kwargs: object) -> Mapping[str, object]: ...


@runtime_checkable
class ReadableBody(Protocol):
    def read(self, size: int = -1) -> bytes: ...
    def close(self) -> None: ...


@dataclass(frozen=True)
class VerifiedObject:
    bucket: str
    key: str
    version_id: str
    sha256: str
    size: int
    retain_until: datetime


def destination(value: object) -> dict[str, str]:
    fields = {"endpoint", "region", "bucket", "access_key_id", "secret_access_key", "ca_pem"}
    if not isinstance(value, dict) or set(value) != fields or not all(isinstance(item, str) for item in value.values()):
        raise ForensicVerificationError("Provide the complete forensic destination configuration")
    endpoint = value["endpoint"]
    try:
        parsed = urlsplit(endpoint)
        port = parsed.port
    except ValueError as error:
        raise ForensicVerificationError("Forensic endpoint is invalid") from error
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or
            parsed.password is not None or parsed.path not in ("", "/") or parsed.query or parsed.fragment or
            len(endpoint) > 2048 or any(character.isspace() or ord(character) < 32 for character in endpoint) or
            (port is not None and not 1 <= port <= 65535)):
        raise ForensicVerificationError("Forensic endpoint must be an HTTPS origin without credentials or a path")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value["region"]):
        raise ForensicVerificationError("Forensic region is invalid")
    bucket = value["bucket"]
    if (not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{1,61}[a-z0-9])", bucket) or
            ".." in bucket or ".-" in bucket or "-." in bucket):
        raise ForensicVerificationError("Forensic bucket name is invalid")
    try:
        ipaddress.ip_address(bucket)
    except ValueError:
        pass
    else:
        raise ForensicVerificationError("Forensic bucket name is invalid")
    for field in ("access_key_id", "secret_access_key"):
        text = value[field]
        if not 1 <= len(text) <= 256 or any(ord(char) < 33 or ord(char) > 126 for char in text):
            raise ForensicVerificationError("Forensic credentials must be nonempty printable ASCII without spaces")
    ca = value["ca_pem"]
    if len(ca.encode("utf-8")) > 65536:
        raise ForensicVerificationError("Forensic CA bundle is too large")
    if ca:
        try:
            ssl.create_default_context(cadata=ca)
        except (ssl.SSLError, ValueError) as error:
            raise ForensicVerificationError("Forensic CA bundle is invalid") from error
    return {name: value[name] for name in fields}


def verify_destination(config: dict[str, str]) -> None:
    vendor = Path("/usr/libexec/atls-vendor")
    if vendor.is_dir() and str(vendor) not in sys.path:
        sys.path.insert(0, str(vendor))
    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as error:
        raise ForensicVerificationError("The bundled S3 client is unavailable") from error
    with tempfile.TemporaryDirectory(prefix="atls-forensic-ca-") as work:
        verify: str | bool = True
        if config["ca_pem"]:
            certificate = Path(work) / "ca.pem"
            certificate.write_text(config["ca_pem"])
            verify = str(certificate)
        try:
            client = boto3.client(
                "s3", endpoint_url=config["endpoint"], region_name=config["region"],
                aws_access_key_id=config["access_key_id"], aws_secret_access_key=config["secret_access_key"],
                verify=verify, config=Config(
                    s3={"addressing_style": "path"}, proxies={}, connect_timeout=5,
                    read_timeout=5, retries={"total_max_attempts": 1},
                ),
            )
            verify_bucket(client, config["bucket"])
        except (BotoCoreError, ClientError, OSError) as error:
            raise ForensicVerificationError(f"S3 destination verification failed ({type(error).__name__})") from error


def verify_bucket(client: S3Client, bucket: str) -> None:
    if not isinstance(bucket, str) or not bucket:
        raise ForensicVerificationError("A forensic bucket is required")
    if client.get_bucket_versioning(Bucket=bucket).get("Status") != "Enabled":
        raise ForensicVerificationError("Forensic bucket versioning is not enabled")
    config = client.get_object_lock_configuration(Bucket=bucket).get("ObjectLockConfiguration")
    if not isinstance(config, Mapping) or config.get("ObjectLockEnabled") != "Enabled":
        raise ForensicVerificationError("Forensic bucket Object Lock is not enabled")
    rule = config.get("Rule")
    retention = rule.get("DefaultRetention") if isinstance(rule, Mapping) else None
    if (not isinstance(retention, Mapping) or retention.get("Mode") != "COMPLIANCE" or
            type(retention.get("Days")) is not int or retention["Days"] != 30):
        raise ForensicVerificationError("Forensic bucket must default to 30-day COMPLIANCE retention")


def upload_verified(
    client: S3Client, bucket: str, key: str, payload: bytes, *, now: datetime,
) -> VerifiedObject:
    if not isinstance(key, str) or not key or not isinstance(payload, bytes):
        raise ForensicVerificationError("An object key and byte payload are required")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ForensicVerificationError("A timezone-aware upload time is required")
    minimum_retention = now.astimezone(timezone.utc).replace(microsecond=0) + timedelta(days=30)
    verify_bucket(client, bucket)
    result = client.put_object(Bucket=bucket, Key=key, Body=payload, IfNoneMatch="*")
    version = result.get("VersionId")
    if not isinstance(version, str) or not version or version == "null":
        raise ForensicVerificationError("Upload did not return a version ID")
    head = client.head_object(Bucket=bucket, Key=key, VersionId=version)
    if head.get("VersionId") != version or head.get("ObjectLockMode") != "COMPLIANCE":
        raise ForensicVerificationError("Stored object version or COMPLIANCE retention is invalid")
    retain_until = head.get("ObjectLockRetainUntilDate")
    if (not isinstance(retain_until, datetime) or retain_until.tzinfo is None or
            retain_until.utcoffset() is None or retain_until < minimum_retention):
        raise ForensicVerificationError("Stored object retention is shorter than 30 days")
    obj = client.get_object(Bucket=bucket, Key=key, VersionId=version)
    if obj.get("VersionId") != version:
        raise ForensicVerificationError("Retrieved object version does not match the upload")
    body = obj.get("Body")
    if not isinstance(body, ReadableBody):
        raise ForensicVerificationError("Retrieved object has no readable body")
    digest = hashlib.sha256()
    size = 0
    try:
        while True:
            chunk = body.read(1024 * 1024)
            if not isinstance(chunk, bytes):
                raise ForensicVerificationError("Retrieved object body is not bytes")
            if not chunk:
                break
            size += len(chunk)
            if size > len(payload):
                raise ForensicVerificationError("Stored object is larger than the uploaded batch")
            digest.update(chunk)
    finally:
        body.close()
    expected = hashlib.sha256(payload).hexdigest()
    if size != len(payload) or not hmac.compare_digest(digest.hexdigest(), expected):
        raise ForensicVerificationError("Stored object content does not match the uploaded batch")
    return VerifiedObject(bucket, key, version, expected, size, retain_until)
