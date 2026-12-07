#!/usr/bin/env python3
import base64
import hashlib
import os
import platform
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, ConnectionClosedError, EndpointConnectionError

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from components.host import atls_archive


IMAGE = "docker.io/rustfs/rustfs@sha256:cbe0f3db10595b7b5a9020f80b31430e9d92f69db7914e2d11fc5c14add0c25d"
VECTOR_IMAGE = "docker.io/timberio/vector@sha256:454b277b44b40afde7441422dfd0c035c86ce122330c4cd60e8895f83af7bc25"
NAME = "atls-rustfs-qualification-" + uuid.uuid4().hex[:12]


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.PIPE).strip()


def client(endpoint, certificate, access, secret):
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access,
        aws_secret_access_key=secret,
        region_name="us-east-1",
        verify=certificate,
        config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 0}),
    )


def ready(s3):
    for _ in range(60):
        try:
            s3.list_buckets()
            return
        except (ConnectionClosedError, EndpointConnectionError):
            time.sleep(1)
    raise RuntimeError("RustFS S3 did not become ready in 60 seconds")


def expect_denied(action):
    try:
        action()
    except ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 403:
            raise
    else:
        raise AssertionError("Restricted archive credential was allowed a forbidden operation")


def check_vector_archive(work, endpoint, s3, writer_access, writer_secret):
    assets = Path(__file__).resolve().parents[2] / "components" / "vector"
    directory = Path(work) / "vector"
    directory.mkdir()
    data = directory / "data"
    data.mkdir()
    (directory / "global.yaml").write_text("data_dir: /data\n")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    (directory / "syslog-tcp.yaml").write_text(
        (assets / "syslog-tcp.yaml").read_text().replace("127.0.0.1:514", f"127.0.0.1:{port}"))
    (directory / "envelope.yaml").write_text((assets / "envelope.yaml").read_text())
    (directory / "archive-sink.yaml").write_text(
        (assets / "archive-sink.yaml").read_text()
        .replace("https://127.0.0.1:9000", endpoint)
        .replace("atls-operational", "operational")
        .replace("__APPLIANCE_ID__", "qualification")
        .replace("/run/atls/archive/ca.crt", "/work/rustfs_cert.pem"))
    credentials = directory / "credentials"
    credentials.write_text(f"[default]\naws_access_key_id={writer_access}\naws_secret_access_key={writer_secret}\n")
    credentials.chmod(0o600)
    container = NAME + "-vector"
    created = False

    def send(message):
        deadline = time.monotonic() + 30
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2) as connection:
                    connection.sendall(message + b"\n")
                return
            except ConnectionRefusedError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.5)

    def wait_for(message, parse_status):
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            objects = s3.list_objects_v2(Bucket="operational", Prefix="ingest/appliance=qualification/")
            for entry in objects.get("Contents", []):
                compressed = s3.get_object(Bucket="operational", Key=entry["Key"])["Body"].read()
                events = atls_archive.decode_batch(compressed)
                for event in events:
                    if base64.b64decode(event["original_payload_base64"]) == message:
                        if (event["transport"] != "syslog_tcp" or not event["event_id"] or
                                event["parse_status"] != parse_status):
                            raise AssertionError("Archived raw envelope is incomplete")
                        received = datetime.fromisoformat(event["received_at"].replace("Z", "+00:00"))
                        if f"/date={received.date().isoformat()}/" not in entry["Key"]:
                            raise AssertionError("Archive key does not use the envelope receive date")
                        return
            time.sleep(1)
        raise AssertionError("Vector did not deliver the expected raw envelope to RustFS")

    try:
        command(
            "podman", "run", "-d", "--pull=never", "--name", container,
            "--network=host", "--userns=keep-id", "--user", f"{os.getuid()}:{os.getgid()}",
            "--cap-drop=all", "--security-opt", "no-new-privileges", "--security-opt", "label=disable",
            "--memory=512m", "--pids-limit=256", "-v", f"{directory}:/work/vector:ro",
            "-v", f"{work}/rustfs_cert.pem:/work/rustfs_cert.pem:ro",
            "-v", f"{data}:/data:rw", "-e", "AWS_SHARED_CREDENTIALS_FILE=/work/vector/credentials",
            "-e", "AWS_EC2_METADATA_DISABLED=true", VECTOR_IMAGE,
            "--config-dir", "/work/vector",
        )
        created = True
        first = b"<34>1 2026-12-04T06:00:00Z host.example test 123 ID47 - archive-before-outage"
        send(first)
        wait_for(first, "parsed")
        unparsed = b"unparseable-message-archive-test"
        send(unparsed)
        wait_for(unparsed, "unparsed")
        print("PASS Vector stored a compressed raw envelope with restricted writer credentials", flush=True)

        command("podman", "stop", "-t", "10", NAME)
        second = b"<34>1 2026-12-04T06:00:00Z host.example test 123 ID47 - archive-during-outage"
        send(second)
        time.sleep(3)
        command("podman", "kill", "--signal", "KILL", container)
        command("podman", "start", NAME)
        ready(s3)
        command("podman", "start", container)
        wait_for(second, "parsed")
        print("PASS buffered archive delivery after RustFS outage and Vector crash", flush=True)
    finally:
        if created:
            if sys.exc_info()[0] is not None:
                logs = subprocess.run(
                    ["podman", "logs", "--tail", "60", container],
                    text=True, capture_output=True, check=False,
                )
                print((logs.stdout + logs.stderr).replace(writer_access, "[redacted]")
                      .replace(writer_secret, "[redacted]"), file=sys.stderr)
            subprocess.run(["podman", "rm", "-f", container], check=True, stdout=subprocess.DEVNULL)


def main():
    if not __debug__:
        raise RuntimeError("Run without Python optimization so qualification assertions are enforced")
    if os.geteuid() == 0 or platform.machine() not in ("aarch64", "arm64"):
        raise RuntimeError("Run as a non-root user on an ARM64 Podman host")
    access = "atls" + secrets.token_hex(8)
    secret = secrets.token_hex(24)
    writer_access = "writer" + secrets.token_hex(8)
    writer_secret = secrets.token_hex(24)
    container_created = False
    volume_created = False
    with tempfile.TemporaryDirectory(prefix="atls-rustfs-qualification-") as work:
        cert = os.path.join(work, "rustfs_cert.pem")
        key = os.path.join(work, "rustfs_key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", key, "-out", cert],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        Path(work, "access-key").write_text(access)
        Path(work, "secret-key").write_text(secret)
        os.chmod(Path(work, "access-key"), 0o600)
        os.chmod(Path(work, "secret-key"), 0o600)
        try:
            command("podman", "volume", "create", NAME)
            volume_created = True
            command(
                "podman", "run", "-d", "--pull=never", "--name", NAME,
                "--userns=keep-id", "--user", f"{os.getuid()}:{os.getgid()}",
                "--security-opt", "label=disable", "--read-only", "--cap-drop=all",
                "--security-opt", "no-new-privileges",
                "--tmpfs", "/logs:rw,size=16m,mode=0777",
                "--tmpfs", "/tmp:rw,size=16m,mode=1777",
                "-p", "127.0.0.1::9000",
                "-v", f"{NAME}:/data:U",
                "-v", f"{work}:/tls:ro",
                "-e", "RUSTFS_ACCESS_KEY_FILE=/tls/access-key",
                "-e", "RUSTFS_SECRET_KEY_FILE=/tls/secret-key",
                "-e", "RUSTFS_TLS_PATH=/tls",
                "-e", "RUSTFS_CONSOLE_ENABLE=false",
                "-e", "RUSTFS_OBS_LOGGER_LEVEL=error",
                IMAGE, "/data",
            )
            container_created = True
            port = command("podman", "port", NAME, "9000/tcp").rsplit(":", 1)[1]
            endpoint = f"https://127.0.0.1:{port}"
            s3 = client(endpoint, cert, access, secret)
            ready(s3)
            print("PASS TLS hostname/certificate verification and authenticated startup", flush=True)
            denied = client(endpoint, cert, access, "invalid-secret-key-for-test")
            try:
                denied.list_buckets()
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] != 403:
                    raise
            else:
                raise AssertionError("Invalid S3 credentials were accepted")
            print("PASS invalid credentials denied", flush=True)

            atls_archive.create_bucket(s3, "operational", 30)
            rules = s3.get_bucket_lifecycle_configuration(Bucket="operational")["Rules"]
            assert rules[0]["Expiration"]["Days"] == 30
            assert rules[0]["AbortIncompleteMultipartUpload"]["DaysAfterInitiation"] == 1
            payload = b"atls-rustfs-qualification-payload"
            s3.put_object(Bucket="operational", Key="test/object", Body=payload)
            assert s3.get_object(Bucket="operational", Key="test/object")["Body"].read() == payload
            etag = s3.head_object(Bucket="operational", Key="test/object")["ETag"]
            assert s3.get_object(Bucket="operational", Key="test/object", IfMatch=etag)["Body"].read() == payload
            try:
                s3.get_object(Bucket="operational", Key="test/object", IfMatch='"00000000000000000000000000000000"')
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] != 412:
                    raise
            else:
                raise AssertionError("Mismatched object ETag was not rejected")
            print("PASS operational upload/download and lifecycle configuration", flush=True)

            atls_archive.create_writer(endpoint, cert, access, secret, "operational",
                                       writer_access, writer_secret)
            writer = client(endpoint, cert, writer_access, writer_secret)
            writer.put_object(Bucket="operational", Key="ingest/test", Body=payload)
            assert s3.get_object(Bucket="operational", Key="ingest/test")["Body"].read() == payload
            expect_denied(lambda: writer.get_object(Bucket="operational", Key="ingest/test"))
            expect_denied(lambda: writer.delete_object(Bucket="operational", Key="ingest/test"))
            expect_denied(lambda: writer.put_object(Bucket="operational", Key="outside/test", Body=payload))
            print("PASS restricted archive writer and denied read, delete, and out-of-prefix writes", flush=True)
            check_vector_archive(work, endpoint, s3, writer_access, writer_secret)

            s3.create_bucket(Bucket="forensic", ObjectLockEnabledForBucket=True)
            lock = {"ObjectLockEnabled": "Enabled", "Rule": {
                "DefaultRetention": {"Mode": "COMPLIANCE", "Days": 30}}}
            s3.put_object_lock_configuration(Bucket="forensic", ObjectLockConfiguration=lock)
            result = s3.get_object_lock_configuration(Bucket="forensic")["ObjectLockConfiguration"]
            assert result["Rule"]["DefaultRetention"] == lock["Rule"]["DefaultRetention"]
            assert s3.get_bucket_versioning(Bucket="forensic")["Status"] == "Enabled"
            before_upload = datetime.now(timezone.utc)
            uploaded = s3.put_object(Bucket="forensic", Key="batch", Body=payload)
            version = uploaded["VersionId"]
            assert version and version != "null"
            head = s3.head_object(Bucket="forensic", Key="batch", VersionId=version)
            assert head["ObjectLockMode"] == "COMPLIANCE"
            retention = head["ObjectLockRetainUntilDate"]
            assert before_upload + timedelta(days=30, seconds=-5) <= retention
            assert retention <= datetime.now(timezone.utc) + timedelta(days=30, seconds=5)
            stored = s3.get_object(Bucket="forensic", Key="batch", VersionId=version)["Body"].read()
            assert hashlib.sha256(stored).digest() == hashlib.sha256(payload).digest()
            try:
                s3.delete_object(Bucket="forensic", Key="batch", VersionId=version)
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] != 403:
                    raise
            else:
                raise AssertionError("COMPLIANCE-locked object version was deleted")
            try:
                s3.put_object_retention(
                    Bucket="forensic", Key="batch", VersionId=version,
                    Retention={"Mode": "COMPLIANCE", "RetainUntilDate": datetime.now(timezone.utc)},
                    BypassGovernanceRetention=True,
                )
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] not in (400, 403):
                    raise
            else:
                raise AssertionError("COMPLIANCE retention was shortened")
            print("PASS version, content hash, 30-day COMPLIANCE and retention enforcement", flush=True)

            command("podman", "restart", "-t", "10", NAME)
            ready(s3)
            stored = s3.get_object(Bucket="forensic", Key="batch", VersionId=version)["Body"].read()
            assert stored == payload
            assert s3.head_object(Bucket="forensic", Key="batch", VersionId=version)["ObjectLockMode"] == "COMPLIANCE"
            assert s3.get_object(Bucket="operational", Key="test/object")["Body"].read() == payload
            print("PASS restart persistence", flush=True)
        finally:
            if container_created:
                if sys.exc_info()[0] is not None:
                    logs = subprocess.run(
                        ["podman", "logs", "--tail", "40", NAME],
                        text=True, capture_output=True, check=False,
                    )
                    output = logs.stdout + logs.stderr
                    for sensitive in (access, secret, writer_access, writer_secret):
                        output = output.replace(sensitive, "[redacted]")
                    print(output, file=sys.stderr)
                subprocess.run(["podman", "rm", "-f", NAME], check=True, stdout=subprocess.DEVNULL)
            if volume_created:
                subprocess.run(["podman", "volume", "rm", NAME], check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
