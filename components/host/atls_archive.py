import base64
import binascii
import gzip
import hashlib
import io
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Protocol


class ArchiveError(Exception):
    pass


MAX_BATCH_COMPRESSED = 16 * 1024 * 1024
MAX_BATCH_UNCOMPRESSED = 64 * 1024 * 1024
MAX_BATCH_EVENTS = 100_000


class BucketClient(Protocol):
    def list_buckets(self, **kwargs: object) -> Mapping[str, object]: ...
    def create_bucket(self, **kwargs: object) -> Mapping[str, object]: ...
    def put_bucket_lifecycle_configuration(self, **kwargs: object) -> Mapping[str, object]: ...
    def get_bucket_lifecycle_configuration(self, **kwargs: object) -> Mapping[str, object]: ...


def bucket_name(value: str) -> str:
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])", value):
        raise ArchiveError("Invalid local archive bucket name")
    return value


def local_endpoint(endpoint: str) -> None:
    parsed = urllib.parse.urlsplit(endpoint)
    try:
        port = parsed.port
    except ValueError as error:
        raise ArchiveError("Invalid local archive endpoint") from error
    if (parsed.scheme != "https" or parsed.hostname != "127.0.0.1" or not port or
            parsed.username is not None or parsed.password is not None or
            parsed.path or parsed.query or parsed.fragment):
        raise ArchiveError("Archive administration requires a loopback HTTPS endpoint")


def load_sdk():
    vendor = Path("/usr/libexec/atls-vendor")
    if vendor.is_dir() and str(vendor) not in sys.path:
        sys.path.insert(0, str(vendor))
    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as error:
        raise ArchiveError("The bundled S3 client is unavailable") from error
    return boto3, Config, BotoCoreError, ClientError


@contextmanager
def s3_errors():
    _, _, boto_error, client_error = load_sdk()
    try:
        yield
    except (boto_error, client_error) as error:
        raise ArchiveError(f"Local S3 operation failed ({type(error).__name__})") from error


def local_client(endpoint: str, certificate: str, access: str, secret: str):
    local_endpoint(endpoint)
    boto3, config, _, _ = load_sdk()
    return boto3.client(
        "s3", endpoint_url=endpoint, region_name="us-east-1",
        aws_access_key_id=access, aws_secret_access_key=secret, verify=certificate,
        config=config(s3={"addressing_style": "path"}, proxies={}, connect_timeout=5,
                      read_timeout=10, retries={"total_max_attempts": 1}),
    )


def writer_policy(bucket: str) -> dict[str, object]:
    bucket = bucket_name(bucket)
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject"],
             "Resource": [f"arn:aws:s3:::{bucket}/ingest/*"]},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": [f"arn:aws:s3:::{bucket}"]},
        ],
    }


def create_bucket(client: BucketClient, bucket: str, retention_days: int) -> None:
    """Provision a fresh server; the caller must journal partial failures."""
    bucket = bucket_name(bucket)
    if type(retention_days) is not int or not 1 <= retention_days <= 30:
        raise ArchiveError("Local archive retention must be between 1 and 30 days")
    response = client.list_buckets()
    listing = response.get("Buckets")
    if not isinstance(listing, list) or not all(
        isinstance(entry, Mapping) and isinstance(entry.get("Name"), str) for entry in listing
    ):
        raise ArchiveError("Local S3 returned an invalid bucket list")
    if listing or response.get("ContinuationToken"):
        raise ArchiveError("Local S3 is not empty; inspect it before recovery")
    client.create_bucket(Bucket=bucket)
    rule = {"ID": "atls-operational-retention", "Status": "Enabled", "Filter": {"Prefix": ""},
            "Expiration": {"Days": retention_days},
            "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 1}}
    client.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [rule]})
    rules = client.get_bucket_lifecycle_configuration(Bucket=bucket).get("Rules")
    if not isinstance(rules, list) or len(rules) != 1 or not isinstance(rules[0], Mapping):
        raise ArchiveError("Local archive lifecycle configuration could not be verified")
    actual = rules[0]
    if any(actual.get(key) != value for key, value in rule.items()):
        raise ArchiveError("Local archive lifecycle configuration does not match the requested policy")


def admin_request(endpoint: str, certificate: str, access: str, secret: str,
                  action: str, query: dict[str, str], payload: dict[str, object]) -> None:
    local_endpoint(endpoint)
    if action not in ("add-canned-policy", "add-user", "set-user-or-group-policy"):
        raise ArchiveError("Unsupported local archive administration action")
    load_sdk()
    try:
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.credentials import Credentials
    except ImportError as error:
        raise ArchiveError("The bundled S3 client is unavailable") from error
    url = f"{endpoint}/rustfs/admin/v3/{action}?{urllib.parse.urlencode(query)}"
    body = json.dumps(payload, separators=(",", ":")).encode()
    request = AWSRequest(method="PUT", url=url, data=body, headers={
        "Content-Type": "application/json",
        "X-Amz-Content-SHA256": hashlib.sha256(body).hexdigest(),
    })
    SigV4Auth(Credentials(access, secret), "s3", "us-east-1").add_auth(request)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=certificate)),
    )
    try:
        with opener.open(urllib.request.Request(url, data=body, headers=dict(request.headers), method="PUT"),
                         timeout=10) as response:
            response.read()
    except urllib.error.HTTPError as error:
        raise ArchiveError(f"Local archive administration failed for {action} (HTTP {error.code})") from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise ArchiveError(f"Local archive administration failed for {action} ({type(error).__name__})") from error


def create_writer(endpoint: str, certificate: str, access: str, secret: str,
                  bucket: str, writer_access: str, writer_secret: str) -> None:
    policy = writer_policy(bucket)
    if (not re.fullmatch(r"[A-Za-z0-9]{3,64}", writer_access) or
            not re.fullmatch(r"[A-Za-z0-9]{8,128}", writer_secret) or writer_access == access):
        raise ArchiveError("Invalid local archive writer credentials")
    admin_request(endpoint, certificate, access, secret, "add-canned-policy",
                  {"name": "atls-writer"}, policy)
    admin_request(endpoint, certificate, access, secret, "add-user", {"accessKey": writer_access},
                  {"secretKey": writer_secret, "status": "enabled"})
    admin_request(endpoint, certificate, access, secret, "set-user-or-group-policy",
                  {"policyName": "atls-writer", "userOrGroup": writer_access, "isGroup": "false"}, {})


def decode_batch(compressed: bytes) -> list[dict[str, object]]:
    if not isinstance(compressed, bytes) or len(compressed) > MAX_BATCH_COMPRESSED:
        raise ArchiveError("Archive batch exceeds the compressed size limit")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as stream:
            data = stream.read(MAX_BATCH_UNCOMPRESSED + 1)
            if len(data) > MAX_BATCH_UNCOMPRESSED:
                raise ArchiveError("Archive batch exceeds the uncompressed size limit")
    except (OSError, EOFError, zlib.error) as error:
        raise ArchiveError("Archive batch failed gzip integrity validation") from error

    def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ArchiveError("Archive batch contains duplicate JSON fields")
            result[key] = value
        return result

    try:
        batch = json.loads(data, object_pairs_hook=unique_fields)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ArchiveError("Archive batch is not valid JSON") from error
    if not isinstance(batch, list) or not 1 <= len(batch) <= MAX_BATCH_EVENTS:
        raise ArchiveError("Archive batch has an invalid number of events")
    required = {"event_id", "received_at", "source_address", "transport",
                "original_payload_base64", "parse_status"}
    allowed = required | {"syslog", "timestamp"}
    events: list[dict[str, object]] = []
    seen: set[str] = set()
    for event in batch:
        if not isinstance(event, dict) or not required <= event.keys() or not event.keys() <= allowed:
            raise ArchiveError("Archive batch contains an invalid envelope")
        identity, received = event["event_id"], event["received_at"]
        if not isinstance(identity, str) or not isinstance(received, str):
            raise ArchiveError("Archive envelope identity or receive time is invalid")
        try:
            identifier = uuid.UUID(identity)
            timestamp = datetime.fromisoformat(received.replace("Z", "+00:00"))
        except ValueError as error:
            raise ArchiveError("Archive envelope identity or receive time is invalid") from error
        if str(identifier) != identity or timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ArchiveError("Archive envelope identity or receive time is invalid")
        if identity in seen:
            raise ArchiveError("Archive batch contains duplicate event IDs")
        seen.add(identity)
        payload = event["original_payload_base64"]
        if not isinstance(payload, str) or len(payload) > 90_000:
            raise ArchiveError("Archive envelope payload is invalid or too large")
        try:
            decoded = base64.b64decode(payload, validate=True)
        except (binascii.Error, ValueError) as error:
            raise ArchiveError("Archive envelope payload is not valid base64") from error
        if len(decoded) > 65_536:
            raise ArchiveError("Archive envelope payload is too large")
        if (event["source_address"] is not None and not isinstance(event["source_address"], str) or
                not isinstance(event["transport"], str) or not event["transport"] or
                event["parse_status"] not in ("parsed", "unparsed") or
                (event["parse_status"] == "parsed" and not isinstance(event.get("syslog"), dict)) or
                (event["parse_status"] == "unparsed" and "syslog" in event)):
            raise ArchiveError("Archive envelope metadata is invalid")
        if isinstance(event.get("syslog"), dict):
            syslog = event["syslog"]
            if not set(syslog) <= {"message", "hostname", "appname", "timestamp", "facility", "severity"}:
                raise ArchiveError("Archive envelope contains unsupported syslog fields")
        events.append({key: value for key, value in event.items() if key != "timestamp"})
    return events


def replay_batch(compressed: bytes, index: str, index_template: Mapping[str, object],
                 api: Callable[[str, str, object], object]) -> dict[str, object]:
    if not re.fullmatch(r"atls-replay-[0-9a-f]{32}", index):
        raise ArchiveError("Invalid isolated replay index name")
    events = decode_batch(compressed)
    template = index_template.get("template")
    if not isinstance(template, Mapping) or not isinstance(template.get("mappings"), Mapping):
        raise ArchiveError("Replay index mappings are unavailable")
    try:
        settings: dict[str, object] = {"number_of_shards": 1, "number_of_replicas": 0}
        template_settings = template.get("settings")
        if isinstance(template_settings, Mapping) and "index.default_pipeline" in template_settings:
            settings["index.default_pipeline"] = template_settings["index.default_pipeline"]
        created = api("PUT", index, {
            "settings": settings,
            "mappings": template["mappings"],
        })
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
        raise ArchiveError(f"Replay index creation was not confirmed; inspect {index}") from error
    if not isinstance(created, Mapping) or created.get("acknowledged") is not True:
        raise ArchiveError("Replay index creation was not acknowledged")
    completed = 0
    try:
        for event in events:
            result = api("PUT", f"{index}/_doc/{event['event_id']}?op_type=create", event)
            if not isinstance(result, Mapping) or result.get("result") != "created":
                raise ArchiveError(f"Replay was not confirmed; inspect partial index {index}")
            completed += 1
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
        raise ArchiveError(f"Replay failed after {completed} events; inspect partial index {index}") from error
    return {"index": index, "events": len(events),
            "batch_sha256": hashlib.sha256(compressed).hexdigest()}
