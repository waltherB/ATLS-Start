import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from components.host import atls_forensics as forensics
from components.host import atls_setup as setup


NOW = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
PAYLOAD = b"original raw envelope\n"


def destination():
    return {
        "endpoint": "https://192.0.2.10:9443", "region": "us-east-1",
        "bucket": "forensic-example", "access_key_id": "test-access",
        "secret_access_key": "test-secret", "ca_pem": "",
    }


def client():
    s3 = mock.Mock()
    s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
    s3.get_object_lock_configuration.return_value = {"ObjectLockConfiguration": {
        "ObjectLockEnabled": "Enabled",
        "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 30}},
    }}
    s3.put_object.return_value = {"VersionId": "version-1"}
    s3.head_object.return_value = {
        "VersionId": "version-1", "ObjectLockMode": "COMPLIANCE",
        "ObjectLockRetainUntilDate": NOW + timedelta(days=30),
    }
    s3.get_object.return_value = {"VersionId": "version-1", "Body": io.BytesIO(PAYLOAD)}
    return s3


class ForensicVerificationTests(unittest.TestCase):
    def test_v1_cli_rejects_forensics_before_reading_credentials_or_saving_state(self):
        for action in ("prepare-forensic", "forensic-status"):
            with self.subTest(action=action), contextlib.ExitStack() as stack:
                error = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                stack.enter_context(mock.patch.object(setup.sys, "argv", ["atls-setup", action]))
                stdin = stack.enter_context(mock.patch.object(setup.sys, "stdin"))
                prepare = stack.enter_context(mock.patch.object(setup, "prepare_forensic"))
                status = stack.enter_context(mock.patch.object(setup, "forensic_status"))
                self.assertEqual(setup.main(), 2)
                self.assertIn("deferred to version 2", error.getvalue())
                stdin.buffer.read.assert_not_called()
                prepare.assert_not_called()
                status.assert_not_called()

    def test_only_returns_after_version_retention_and_stored_bytes_are_verified(self):
        s3 = client()
        result = forensics.upload_verified(s3, "evidence", "batch-1", PAYLOAD, now=NOW)
        self.assertEqual(result.version_id, "version-1")
        self.assertEqual(result.sha256, hashlib.sha256(PAYLOAD).hexdigest())
        self.assertEqual(result.size, len(PAYLOAD))
        s3.put_object.assert_called_once_with(
            Bucket="evidence", Key="batch-1", Body=PAYLOAD, IfNoneMatch="*",
        )
        s3.head_object.assert_called_once_with(Bucket="evidence", Key="batch-1", VersionId="version-1")
        s3.get_object.assert_called_once_with(Bucket="evidence", Key="batch-1", VersionId="version-1")
        self.assertTrue(s3.get_object.return_value["Body"].closed)

    def test_inadequate_bucket_configuration_fails_before_upload(self):
        for versioning, lock in (
            ({"Status": "Suspended"}, {"ObjectLockEnabled": "Enabled"}),
            ({"Status": "Enabled"}, {"ObjectLockEnabled": "Disabled"}),
            ({"Status": "Enabled"}, {"ObjectLockEnabled": "Enabled", "Rule": {
                "DefaultRetention": {"Mode": "GOVERNANCE", "Days": 30}}}),
            ({"Status": "Enabled"}, {"ObjectLockEnabled": "Enabled", "Rule": {
                "DefaultRetention": {"Mode": "COMPLIANCE", "Days": 29}}}),
        ):
            with self.subTest(versioning=versioning, lock=lock):
                s3 = client()
                s3.get_bucket_versioning.return_value = versioning
                s3.get_object_lock_configuration.return_value = {"ObjectLockConfiguration": lock}
                with self.assertRaises(forensics.ForensicVerificationError):
                    forensics.upload_verified(s3, "evidence", "batch-1", PAYLOAD, now=NOW)
                s3.put_object.assert_not_called()

    def test_missing_version_short_retention_and_mismatched_bytes_are_not_verified(self):
        for fault in ("missing_version", "short_retention", "wrong_mode", "wrong_version",
                      "wrong_bytes", "oversized"):
            with self.subTest(fault=fault):
                s3 = client()
                if fault == "missing_version":
                    s3.put_object.return_value = {}
                elif fault == "short_retention":
                    s3.head_object.return_value["ObjectLockRetainUntilDate"] -= timedelta(seconds=1)
                elif fault == "wrong_mode":
                    s3.head_object.return_value["ObjectLockMode"] = "GOVERNANCE"
                elif fault == "wrong_version":
                    s3.get_object.return_value["VersionId"] = "different"
                elif fault == "oversized":
                    s3.get_object.return_value["Body"] = io.BytesIO(PAYLOAD + b"x")
                else:
                    s3.get_object.return_value["Body"] = io.BytesIO(b"x" * len(PAYLOAD))
                with self.assertRaises(forensics.ForensicVerificationError):
                    forensics.upload_verified(s3, "evidence", "batch-1", PAYLOAD, now=NOW)
                s3.delete_object.assert_not_called()

    def test_rejects_naive_clock_before_network_operations(self):
        s3 = client()
        with self.assertRaisesRegex(forensics.ForensicVerificationError, "timezone-aware"):
            forensics.upload_verified(s3, "evidence", "batch-1", PAYLOAD, now=NOW.replace(tzinfo=None))
        s3.get_bucket_versioning.assert_not_called()

    def test_destination_rejects_insecure_urls_and_invalid_configuration(self):
        for field, value in (
            ("endpoint", "http://192.0.2.10:9443"),
            ("endpoint", "https://user:password@192.0.2.10"),
            ("endpoint", "https://192.0.2.10/path"),
            ("endpoint", "https://192.0.2.10:0"),
            ("region", "../escape"), ("bucket", "UPPERCASE"),
            ("bucket", "192.0.2.1"), ("bucket", "two..dots"),
            ("secret_access_key", "test-secret\n"), ("ca_pem", "not a certificate"),
        ):
            with self.subTest(field=field, value=value):
                request = destination()
                request[field] = value
                with self.assertRaises(forensics.ForensicVerificationError) as error:
                    forensics.destination(request)
                self.assertNotIn("test-secret", str(error.exception))
        self.assertEqual(forensics.destination(destination()), destination())

    def test_verified_destination_is_private_and_never_reported_with_credentials(self):
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            directory = Path(work)
            path = directory / "destination.json"
            original_open = os.open

            def open_fixture(name, flags, mode=0o777):
                return original_open(directory / "lock" if name == "/run/atls-setup.lock" else name, flags, mode)

            stack.enter_context(mock.patch.object(setup, "FORENSIC_DESTINATION", path))
            stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(setup.os, "open", side_effect=open_fixture))
            verify = stack.enter_context(mock.patch.object(forensics, "verify_destination"))
            status = setup.prepare_forensic(destination())
            self.assertTrue(status["prepared"])
            self.assertFalse(status["delivery_enabled"])
            self.assertEqual(status["retention_mode"], "COMPLIANCE")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("test-secret", json.dumps(status))
            self.assertNotIn("test-access", json.dumps(status))
            verify.assert_called_once_with(destination())
            old = path.read_text()
            verify.side_effect = forensics.ForensicVerificationError("Destination is unavailable")
            with self.assertRaisesRegex(forensics.ForensicVerificationError, "unavailable"):
                setup.prepare_forensic({**destination(), "endpoint": "https://other.example"})
            self.assertEqual(path.read_text(), old)
            path.chmod(0o644)
            with self.assertRaisesRegex(setup.SetupError, "permissions"):
                setup.forensic_status()
            path.chmod(0o600)
            directory.chmod(0o755)
            verify.reset_mock()
            with self.assertRaisesRegex(setup.SetupError, "directory is not private"):
                setup.prepare_forensic(destination())
            verify.assert_not_called()
            directory.chmod(0o700)

    def test_build_host_and_redirected_destination_are_rejected(self):
        with mock.patch.object(setup, "appliance", return_value=False), \
                mock.patch.object(forensics, "verify_destination") as verify:
            with self.assertRaisesRegex(setup.SetupError, "never a build host"):
                setup.prepare_forensic(destination())
            verify.assert_not_called()
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "destination"
            path.symlink_to(Path(work) / "missing")
            with mock.patch.object(setup, "FORENSIC_DESTINATION", path):
                with self.assertRaisesRegex(setup.SetupError, "ownership or permissions"):
                    setup.forensic_status()


if __name__ == "__main__":
    unittest.main()
