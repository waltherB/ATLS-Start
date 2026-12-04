#!/usr/bin/env python3
import hashlib
import os
import platform
import secrets
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, ConnectionClosedError, EndpointConnectionError


IMAGE = "docker.io/rustfs/rustfs@sha256:cbe0f3db10595b7b5a9020f80b31430e9d92f69db7914e2d11fc5c14add0c25d"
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


def main():
    if not __debug__:
        raise RuntimeError("Run without Python optimization so qualification assertions are enforced")
    if os.geteuid() == 0 or platform.machine() not in ("aarch64", "arm64"):
        raise RuntimeError("Run as a non-root user on an ARM64 Podman host")
    access = "atls" + secrets.token_hex(8)
    secret = secrets.token_hex(24)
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
        try:
            command("podman", "volume", "create", NAME)
            volume_created = True
            command(
                "podman", "run", "-d", "--pull=never", "--name", NAME,
                "--userns=keep-id", "--user", f"{os.getuid()}:{os.getgid()}",
                "--security-opt", "label=disable",
                "-p", "127.0.0.1::9000",
                "-v", f"{NAME}:/data:U",
                "-v", f"{work}:/tls:ro",
                "-e", f"RUSTFS_ACCESS_KEY={access}",
                "-e", f"RUSTFS_SECRET_KEY={secret}",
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

            s3.create_bucket(Bucket="operational")
            lifecycle = {"Rules": [{"ID": "expire", "Status": "Enabled",
                                    "Filter": {"Prefix": ""}, "Expiration": {"Days": 30}}]}
            s3.put_bucket_lifecycle_configuration(Bucket="operational", LifecycleConfiguration=lifecycle)
            rules = s3.get_bucket_lifecycle_configuration(Bucket="operational")["Rules"]
            assert rules[0]["Expiration"]["Days"] == 30
            payload = b"atls-rustfs-qualification-payload"
            s3.put_object(Bucket="operational", Key="test/object", Body=payload)
            assert s3.get_object(Bucket="operational", Key="test/object")["Body"].read() == payload
            print("PASS operational upload/download and lifecycle configuration", flush=True)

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
                    print((logs.stdout + logs.stderr).replace(access, "[redacted]").replace(secret, "[redacted]"),
                          file=sys.stderr)
                subprocess.run(["podman", "rm", "-f", NAME], check=True, stdout=subprocess.DEVNULL)
            if volume_created:
                subprocess.run(["podman", "volume", "rm", NAME], check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
