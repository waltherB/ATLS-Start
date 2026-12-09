import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from components.host import atls_search as search
from components.host import atls_setup as setup


def credentials() -> dict[str, str]:
    return {"administrator_password": "test-only-admin-passphrase", "analyst_password": "test-only-analyst-passphrase"}


class SearchTests(unittest.TestCase):
    def test_password_validation_rejects_bad_requests_without_echoing_secrets(self) -> None:
        for value in (None, {}, {**credentials(), "extra": True},
                      {**credentials(), "administrator_password": True},
                      {**credentials(), "analyst_password": "short"},
                      {**credentials(), "analyst_password": "x" * 129},
                      {**credentials(), "analyst_password": "test-surrogate-\ud800-password"},
                      {**credentials(), "analyst_password": "bad\nsecret-password"},
                      dict.fromkeys(credentials(), "same-test-passphrase")):
            with self.assertRaises(ValueError) as raised:
                search.passwords(value)
            self.assertNotIn("secret-password", str(raised.exception))
        self.assertEqual(search.passwords(credentials())["administrator"], credentials()["administrator_password"])

    def test_orphaned_search_credentials_are_reported_as_requiring_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            bundle = directory / "bundle"
            bundle.mkdir()
            with (mock.patch.object(setup, "SEARCH", bundle),
                  mock.patch.object(setup, "SEARCH_STATE", directory / "search.json")):
                with self.assertRaisesRegex(setup.SetupError, "without a journal"):
                    setup.search_status()

    def test_native_build_host_and_unready_storage_cannot_generate_search_credentials(self) -> None:
        with mock.patch.object(setup, "appliance", return_value=False), mock.patch.object(search, "build_bundle") as build:
            with self.assertRaisesRegex(setup.SetupError, "never a build host"):
                setup.prepare_search(credentials())
            build.assert_not_called()
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            directory = Path(work)
            stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(setup, "SEARCH", directory / "bundle"))
            stack.enter_context(mock.patch.object(setup, "SEARCH_STATE", directory / "search.json"))
            stack.enter_context(mock.patch.object(setup, "storage_status", return_value={"ready": False}))
            stack.enter_context(mock.patch.object(setup.os, "open", return_value=37))
            stack.enter_context(mock.patch.object(setup.os, "close"))
            stack.enter_context(mock.patch.object(setup.fcntl, "flock"))
            build = stack.enter_context(mock.patch.object(search, "build_bundle"))
            with self.assertRaisesRegex(setup.SetupError, "verify dedicated storage"):
                setup.prepare_search(credentials())
            build.assert_not_called()

    def test_failed_search_setup_is_journaled_without_passwords_and_cannot_repeat(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            directory = Path(work)
            state = directory / "search.json"
            original_open = os.open

            def open_fixture(path, flags, mode=0o777):
                return original_open(directory / "lock" if path == "/run/atls-setup.lock" else path, flags, mode)

            stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(setup, "SEARCH", directory / "bundle"))
            stack.enter_context(mock.patch.object(setup, "SEARCH_STATE", state))
            stack.enter_context(mock.patch.object(setup, "storage_status", return_value={
                "ready": True, "configuration": {
                    "profile": "small", "data_disk": "/dev/vdb", "retention_days": 7,
                    "tcp514": False, "udp514": False, "ingest_address": "", "trusted_ingest_cidr": "",
                },
            }))
            stack.enter_context(mock.patch.object(setup.os, "open", side_effect=open_fixture))
            stack.enter_context(mock.patch.object(search, "build_bundle", side_effect=setup.SetupError("Certificate generation failed")))
            with self.assertRaisesRegex(setup.SetupError, "Certificate generation failed"):
                setup.prepare_search(credentials())
            self.assertEqual(json.loads(state.read_text())["phase"], "failed")
            for password in credentials().values():
                self.assertNotIn(password, state.read_text())
            self.assertEqual(setup.search_status()["recovery_required"], True)
            with self.assertRaisesRegex(setup.SetupError, "already exists"):
                setup.prepare_search(credentials())

    def test_drifted_missing_or_exposed_bundle_files_fail_verification(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work) / "bundle"
            directory.mkdir(mode=0o700)
            (directory / "tls").mkdir(mode=0o700)
            (directory / "security").mkdir(mode=0o700)
            for relative in search.FILES:
                search.write_file(directory / relative, "test-fixture\n")
            manifest = {relative: search.hashlib.sha256((directory / relative).read_bytes()).hexdigest()
                        for relative in search.FILES}
            run = mock.Mock(return_value="")
            search.verify_bundle(directory, manifest, run)
            legacy = {key: value for key, value in manifest.items() if key in search.LEGACY_FILES}
            search.verify_bundle(directory, legacy, run, legacy=True)
            retention = {key: value for key, value in manifest.items() if key in search.RETENTION_FILES}
            search.verify_bundle(directory, retention, run, retention_only=True)
            with self.assertRaisesRegex(ValueError, "manifest"):
                search.verify_bundle(directory, legacy, run)
            path = directory / "tls" / "node.key"
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "drifted"):
                search.verify_bundle(directory, manifest, run)
            path.chmod(0o600)
            path.write_text("changed-key")
            with self.assertRaisesRegex(ValueError, "drifted"):
                search.verify_bundle(directory, manifest, run)
            path.unlink()
            with self.assertRaises(OSError):
                search.verify_bundle(directory, manifest, run)

    def test_search_status_keeps_retention_only_bundles_compatible(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            state = root / "search.json"
            stack.enter_context(mock.patch.object(setup, "SEARCH_STATE", state))
            stack.enter_context(mock.patch.object(setup, "RUNTIME_STATE", root / "runtime.json"))
            stack.enter_context(mock.patch.object(setup, "storage_status", return_value={"ready": True, "configuration": {}}))
            stack.enter_context(mock.patch.object(setup, "configuration", return_value={"retention_days": 7}))
            stack.enter_context(mock.patch.object(setup, "retention_bytes", return_value=0))
            stack.enter_context(mock.patch.object(setup, "budgets", return_value={"search": 1}))
            verify = stack.enter_context(mock.patch.object(search, "verify_bundle"))
            for version in (2, 3):
                state.write_text(json.dumps({
                    "schema_version": version, "phase": "prepared", "files": {},
                    "ca_fingerprint_sha256": "test", "retention_days": 7,
                }))
                status = setup.search_status()
                self.assertTrue(status["retention_prepared"])
                self.assertEqual(status["enrichment_prepared"], version == 3)
                self.assertEqual(verify.call_args.kwargs["retention_only"], version == 2)

    def test_retention_uses_rollover_age_and_rejects_invalid_durations(self) -> None:
        for days in (1, 7, 3650):
            policy = search.retention_policy(days)["policy"]
            assert isinstance(policy, dict)
            states = policy["states"]
            assert isinstance(states, list)
            self.assertEqual(states[0]["transitions"][0], {
                "state_name": "delete", "conditions": {"min_rollover_age": f"{days}d"},
            })
            self.assertIn("rollover", states[0]["actions"][0])
            self.assertEqual(states[1]["actions"][0]["delete"], {})
        for invalid in (True, 0, 3651, "7", 7.5):
            with self.assertRaises(ValueError):
                search.retention_policy(invalid)
