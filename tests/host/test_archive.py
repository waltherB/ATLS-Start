import base64
import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error

from components.host import atls_archive as archive
from components.host import atls_setup as setup


class ArchiveTests(unittest.TestCase):
    def batch(self) -> bytes:
        return gzip.compress(json.dumps([
            {"event_id": "4cbb6934-a1a6-437b-95df-4107e9fd1710",
             "received_at": "2026-12-07T08:00:00Z", "timestamp": "2026-12-07T08:00:00Z",
             "source_address": "192.0.2.1", "transport": "syslog_tcp",
             "original_payload_base64": base64.b64encode(b"bad syslog").decode(),
             "parse_status": "unparsed"},
            {"event_id": "b9de751a-a449-444f-af45-9ad2d8d13746",
             "received_at": "2026-12-07T08:00:01Z", "source_address": "192.0.2.2",
             "transport": "syslog_tcp", "original_payload_base64": base64.b64encode(b"ok").decode(),
             "parse_status": "parsed", "syslog": {"message": "ok"}},
        ]).encode())

    def test_existing_or_incomplete_bucket_listing_is_never_modified(self) -> None:
        for listing in ({"Buckets": [{"Name": "existing"}]},
                        {"Buckets": [], "ContinuationToken": "more"}, {"Buckets": None}):
            with self.subTest(listing=listing):
                client = mock.Mock()
                client.list_buckets.return_value = listing
                with self.assertRaises(archive.ArchiveError):
                    archive.create_bucket(client, "atls-operational", 30)
                client.create_bucket.assert_not_called()
                client.put_bucket_lifecycle_configuration.assert_not_called()

    def test_invalid_retention_or_bucket_cannot_modify_server(self) -> None:
        for bucket, days in (("bad/bucket", 30), ("atls-operational", 0),
                             ("atls-operational", 31), ("atls-operational", True)):
            with self.subTest(bucket=bucket, days=days):
                client = mock.Mock()
                with self.assertRaises(archive.ArchiveError):
                    archive.create_bucket(client, bucket, days)
                client.list_buckets.assert_not_called()

    def test_lifecycle_drift_is_an_error(self) -> None:
        client = mock.Mock()
        client.list_buckets.return_value = {"Buckets": []}
        client.get_bucket_lifecycle_configuration.return_value = {"Rules": [{
            "ID": "atls-operational-retention", "Status": "Enabled", "Filter": {"Prefix": ""},
            "Expiration": {"Days": 29}, "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 1},
        }]}
        with self.assertRaisesRegex(archive.ArchiveError, "does not match"):
            archive.create_bucket(client, "atls-operational", 30)

    def test_writer_rejects_bad_credentials_before_admin_changes(self) -> None:
        with mock.patch.object(archive, "admin_request") as call:
            with self.assertRaises(archive.ArchiveError):
                archive.create_writer("https://127.0.0.1:9000", "/ca", "root", "secret",
                                      "atls-operational", "root", "secret")
            call.assert_not_called()

    def test_admin_rejects_remote_or_redirected_endpoints_before_signing(self) -> None:
        for endpoint in ("https://example.com:9000", "http://127.0.0.1:9000",
                         "https://127.0.0.1:9000/path", "https://127.0.0.1:9000@evil.test:9000"):
            with self.subTest(endpoint=endpoint):
                with self.assertRaisesRegex(archive.ArchiveError, "loopback HTTPS"):
                    archive.admin_request(endpoint, "/ca", "root", "secret", "add-user", {}, {})

    def test_replay_validates_and_writes_only_an_isolated_index(self) -> None:
        api = mock.Mock(side_effect=[{"acknowledged": True}, {"result": "created"}, {"result": "created"}])
        index = "atls-replay-" + "a" * 32
        result = archive.replay_batch(self.batch(), index, {"template": {
            "mappings": {}, "settings": {"plugins.index_state_management.rollover_alias": "atls-logs-write"},
        }}, api)
        self.assertEqual(result["events"], 2)
        self.assertEqual(result["index"], index)
        self.assertEqual(api.call_args_list[0], mock.call("PUT", index, {
            "settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": {},
        }))
        written = [call.args[2] for call in api.call_args_list[1:]]
        self.assertEqual([event["parse_status"] for event in written], ["unparsed", "parsed"])
        self.assertNotIn("timestamp", written[0])
        self.assertEqual(base64.b64decode(written[0]["original_payload_base64"]), b"bad syslog")

    def test_replay_uses_the_prepared_enrichment_pipeline(self) -> None:
        api = mock.Mock(side_effect=[{"acknowledged": True}, {"result": "created"}, {"result": "created"}])
        index = "atls-replay-" + "a" * 32
        archive.replay_batch(self.batch(), index, {"template": {
            "mappings": {}, "settings": {"index.default_pipeline": "atls-log-enrichment-v1"},
        }}, api)
        self.assertEqual(api.call_args_list[0].args[2]["settings"]["index.default_pipeline"],
                         "atls-log-enrichment-v1")

    def test_replay_rejects_corruption_invalid_input_and_duplicates_before_creating_index(self) -> None:
        content = json.loads(gzip.decompress(self.batch()))
        invalid = [self.batch()[:-1], gzip.compress(b'{"not":"a batch"}'),
                   gzip.compress(json.dumps([content[0], content[0]]).encode()),
                   gzip.compress(b'[{"event_id":"a","event_id":"b"}]')]
        for batch in invalid:
            with self.subTest(batch=batch), self.assertRaises(archive.ArchiveError):
                api = mock.Mock()
                try:
                    archive.replay_batch(batch, "atls-replay-" + "a" * 32, {"template": {"mappings": {}}}, api)
                finally:
                    api.assert_not_called()
        api = mock.Mock()
        with self.assertRaisesRegex(archive.ArchiveError, "isolated replay"):
            archive.replay_batch(self.batch(), "atls-logs-write", {"template": {"mappings": {}}}, api)
        api.assert_not_called()

    def test_replay_reports_partial_index_on_search_failure(self) -> None:
        index = "atls-replay-" + "b" * 32
        api = mock.Mock(side_effect=[{"acknowledged": True}, {"result": "created"},
                                     urllib.error.URLError("connection lost")])
        with self.assertRaisesRegex(archive.ArchiveError, f"after 1 events; inspect partial index {index}"):
            archive.replay_batch(self.batch(), index, {"template": {"mappings": {}}}, api)

    def test_batch_size_limits_are_enforced_before_index_creation(self) -> None:
        batch = self.batch()
        for limit, value, message in (
            ("MAX_BATCH_COMPRESSED", len(batch) - 1, "compressed size limit"),
            ("MAX_BATCH_UNCOMPRESSED", 100, "uncompressed size limit"),
            ("MAX_BATCH_EVENTS", 1, "number of events"),
        ):
            with self.subTest(limit=limit), mock.patch.object(archive, limit, value):
                api = mock.Mock()
                with self.assertRaisesRegex(archive.ArchiveError, message):
                    archive.replay_batch(batch, "atls-replay-" + "c" * 32,
                                         {"template": {"mappings": {}}}, api)
                api.assert_not_called()

    def test_unconfirmed_index_creation_identifies_index_for_inspection(self) -> None:
        index = "atls-replay-" + "d" * 32
        api = mock.Mock(side_effect=urllib.error.URLError("connection lost"))
        with self.assertRaisesRegex(archive.ArchiveError, f"creation was not confirmed; inspect {index}"):
            archive.replay_batch(self.batch(), index, {"template": {"mappings": {}}}, api)

    def test_install_failure_is_journaled_and_ingest_is_stopped(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            original_open = os.open

            def open_fixture(path, flags, mode=0o777):
                return original_open(root / "lock" if path == "/run/atls-setup.lock" else path, flags, mode)

            config = setup.Configuration(profile="small", data_disk="/dev/vdb", retention_days=7,
                                         tcp514=True, udp514=False, ingest_address="192.0.2.1",
                                         trusted_ingest_cidr="0.0.0.0/0")
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_SERVICE_STATE", root / "service.json"))
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_PRIVATE", root / "archive"))
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_VECTOR_OVERRIDE", root / "vector.conf"))
            stack.enter_context(mock.patch.object(setup, "ETC", root / "etc"))
            stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(setup, "archive_status", return_value={"installation_available": True}))
            stack.enter_context(mock.patch.object(setup, "runtime_record", return_value={}))
            stack.enter_context(mock.patch.object(setup, "runtime_configuration", return_value=config))
            stack.enter_context(mock.patch.object(setup.os, "open", side_effect=open_fixture))
            stack.enter_context(mock.patch.object(setup.socket, "socket"))
            ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
            original_read_text = Path.read_text

            def read_text(path, *args, **kwargs):
                if path == Path("/proc/self/loginuid"):
                    return "1000\n"
                return original_read_text(path, *args, **kwargs)

            stack.enter_context(mock.patch.object(Path, "read_text", read_text))

            def command(args, **kwargs):
                if args[0] == "/usr/bin/openssl":
                    raise setup.SetupError("Certificate generation failed")
                return ""

            run = stack.enter_context(mock.patch.object(setup, "command", side_effect=command))
            with self.assertRaisesRegex(setup.SetupError, "Certificate generation failed"):
                setup.install_archive({"confirmation": "INSTALL ARCHIVE", "retention_days": 30})
            state = json.loads((root / "service.json").read_text())
            self.assertEqual(state["phase"], "failed")
            self.assertEqual(state["step"], "creating-credentials")
            self.assertEqual(ingress.call_args_list, [mock.call(config, False), mock.call(config, False)])
            self.assertEqual(run.call_args_list.count(mock.call(["/usr/bin/systemctl", "stop", "atls-vector.service"])), 2)
            with self.assertRaisesRegex(setup.SetupError, "already exists"):
                setup.install_archive({"confirmation": "INSTALL ARCHIVE", "retention_days": 30})

    def test_standard_build_offers_archive_only_after_storage_and_logging_are_ready(self) -> None:
        config = {
            "profile": "small", "data_disk": "/dev/vdb", "retention_days": 7,
            "tcp514": True, "udp514": False, "ingest_address": "192.0.2.1",
            "trusted_ingest_cidr": "0.0.0.0/0",
        }
        runtime = {
            "enabled": True, "phase": "ready", "configuration": config,
            "services": {"vector": "active"},
        }
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_SERVICE_STATE", root / "service.json"))
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_PRIVATE", root / "archive"))
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_VECTOR_OVERRIDE", root / "vector.conf"))
            stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
            storage = stack.enter_context(mock.patch.object(
                setup, "archive_storage_status", return_value={"ready": False}))
            running = stack.enter_context(mock.patch.object(setup, "runtime_status", return_value=runtime))
            self.assertFalse(setup.archive_status()["installation_available"])
            running.assert_not_called()
            storage.return_value = {"ready": True}
            self.assertEqual(setup.archive_status(), {
                "enabled": False, "phase": "unconfigured", "installation_available": True,
            })
            for phase, active in (("preservation", "active"), ("ready", "inactive")):
                running.return_value = {**runtime, "phase": phase, "services": {"vector": active}}
                self.assertFalse(setup.archive_status()["installation_available"])

    def test_archive_cannot_install_without_confirmed_healthy_prerequisites(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_SERVICE_STATE", root / "service.json"))
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_PRIVATE", root / "archive"))
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_VECTOR_OVERRIDE", root / "vector.conf"))
            stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(setup, "archive_storage_status", return_value={"ready": False}))
            run = stack.enter_context(mock.patch.object(setup, "command"))
            self.assertEqual(setup.archive_status(), {
                "enabled": False, "phase": "unconfigured", "installation_available": False,
            })
            with self.assertRaisesRegex(setup.SetupError, "confirmation"):
                setup.install_archive({"confirmation": "", "retention_days": 30})
            run.assert_not_called()
            original_open = os.open
            stack.enter_context(mock.patch.object(setup.os, "open", side_effect=lambda path, flags, mode=0o777:
                original_open(root / "lock" if path == "/run/atls-setup.lock" else path, flags, mode)))
            with self.assertRaisesRegex(setup.SetupError, "Prepare archive storage and activate logging"):
                setup.install_archive({"confirmation": "INSTALL ARCHIVE", "retention_days": 30})
            run.assert_not_called()
            self.assertFalse((root / "service.json").exists())
            self.assertFalse((root / "archive").exists())

    def test_replay_checks_etag_and_journals_partial_failure(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            private = root / "archive"
            private.mkdir(mode=0o700)
            original_open = os.open

            def open_fixture(path, flags, mode=0o777):
                return original_open(root / "lock" if path == "/run/atls-setup.lock" else path, flags, mode)

            identity = "a" * 32
            key = f"ingest/appliance={identity}/date=2026-12-07/example.json.gz"
            payload = self.batch()
            client = mock.Mock()
            client.get_object.return_value = {"ContentLength": len(payload), "Body": io.BytesIO(payload)}
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_PRIVATE", private))
            stack.enter_context(mock.patch.object(setup, "SEARCH", root))
            stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(setup, "archive_status", return_value={
                "enabled": True, "service": "active", "appliance_id": identity,
            }))
            stack.enter_context(mock.patch.object(setup, "runtime_record", return_value={"phase": "ready"}))
            stack.enter_context(mock.patch.object(setup, "runtime_configuration", return_value={}))
            usage = stack.enter_context(mock.patch.object(setup, "usage_percent", return_value={"search": 85}))
            stack.enter_context(mock.patch.object(setup, "archive_client", return_value=client))
            stack.enter_context(mock.patch.object(setup.atls_archive, "s3_errors", side_effect=contextlib.nullcontext))
            stack.enter_context(mock.patch.object(setup.atls_archive, "replay_batch",
                                                  side_effect=archive.ArchiveError("injected replay failure")))
            stack.enter_context(mock.patch.object(setup.os, "open", side_effect=open_fixture))
            (root / "log-template.json").write_text('{"template":{"mappings":{}}}')
            request = {"key": key, "etag": '"abc"', "confirmation": "REPLAY ARCHIVE"}
            with self.assertRaisesRegex(setup.SetupError, "at least 85%"):
                setup.replay_archive(request)
            client.get_object.assert_not_called()
            usage.return_value = {"search": 10}
            client.get_object.side_effect = archive.ArchiveError("ETag mismatch")
            with self.assertRaisesRegex(archive.ArchiveError, "ETag mismatch"):
                setup.replay_archive(request)
            self.assertFalse((private / "replays").exists())
            client.get_object.reset_mock()
            client.get_object.side_effect = None
            with self.assertRaisesRegex(archive.ArchiveError, "injected replay failure"):
                setup.replay_archive(request)
            client.get_object.assert_called_once_with(Bucket="atls-operational", Key=key, IfMatch='"abc"')
            journals = list((private / "replays").glob("*.json"))
            self.assertEqual(len(journals), 1)
            self.assertEqual(json.loads(journals[0].read_text())["phase"], "failed")


if __name__ == "__main__":
    unittest.main()
