import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from components.host import atls_health as health


def samples(percent=0, errors=0, unparsed=0):
    return [
        ("vector_buffer_size_bytes", {"component_id": "search"}, percent),
        ("vector_buffer_max_size_bytes", {"component_id": "search"}, 100),
        ("vector_component_errors_total", {"component_id": "search"}, errors),
        ("atls_unparsed_events_total", {}, unparsed),
    ]


class HealthTests(unittest.TestCase):
    def test_management_address_loss_and_recovery(self):
        interface = {"name": "ens3", "up": True, "addresses": [
            {"address": "192.0.2.11/24", "family": 4, "scope": "global", "ready": True}]}
        with tempfile.TemporaryDirectory() as work, \
             mock.patch.object(health.setup, "ETC", Path(work)), \
             mock.patch.object(health.setup, "MANAGEMENT_ZONE", Path(work) / "public.xml"), \
             mock.patch.object(health.atls_dashboards, "management_endpoint", return_value=("192.0.2.10", "192.0.2.0/24")), \
             mock.patch.object(health.setup, "network_inventory", return_value=[interface]):
            (Path(work) / "console-enrolled").touch()
            health.setup.MANAGEMENT_ZONE.write_text("zone")
            first = health.Collector({}, 1)
            first.check("management", first.check_management)
            self.assertEqual(first.current["management.address"]["severity"], "critical")
            state = first.finish()
            interface["addresses"][0]["address"] = "192.0.2.10/24"
            second = health.Collector(state, 2)
            second.check("management", second.check_management)
            self.assertIsNotNone(second.finish()["incidents"][0]["recovered_at"])

    def test_management_check_failure_preserves_existing_alert(self):
        previous = {"incidents": [{"id": "management.address", "severity": "critical",
                                   "title": "Missing address", "detail": "Missing", "action": "Inspect",
                                   "first_seen": 1, "last_seen": 1, "recovered_at": None}]}
        collector = health.Collector(previous, 2)
        with tempfile.TemporaryDirectory() as work, \
             mock.patch.object(health.setup, "ETC", Path(work)), \
             mock.patch.object(health.setup, "MANAGEMENT_ZONE", Path(work) / "missing"):
            (Path(work) / "console-enrolled").touch()
            collector.check("management", collector.check_management)
        state = collector.finish()
        self.assertEqual({incident["id"] for incident in state["incidents"] if incident["recovered_at"] is None},
                         {"management.address", "management.unavailable"})

    def test_ingest_health_recognizes_ipv6_listener(self):
        collector = health.Collector({}, 10)
        with (mock.patch.object(collector, "service", return_value="active"),
              mock.patch.object(health.setup, "listener_endpoints", return_value=[("2001:db8::1", 6514, "tcp")]),
              mock.patch.object(health.setup, "command", side_effect=["[2001:db8::1]:6514", "invocation"]),
              mock.patch.object(health.setup, "archive_service_record", return_value=None),
              mock.patch.object(health, "metrics", return_value=[]),
              mock.patch.object(collector, "check_vector_metrics")):
            collector.check_ingest({}, {"files": {"vector/health-metrics.yaml": "hash"}})
            self.assertNotIn("ingest.listener.tcp.6514", collector.current)

    def test_prometheus_samples_are_read_and_sized(self):
        body = b'''# HELP vector_component_sent_events_total Events
vector_component_sent_events_total{component_id="syslog_tcp"} 4 1796826118779
vector_buffer_size_bytes{component_id="search",stage="0"} 512 1796826118779
vector_buffer_max_size_bytes{component_id="search",stage="0"} 1024 1796826118779
'''
        response = io.BytesIO(body)
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(health.urllib.request, "build_opener", return_value=opener):
            values = health.metrics()
        collector = health.Collector({}, 10)
        collector.check_vector_metrics(values, "one")
        self.assertNotIn("ingest.buffer-unknown.search", collector.current)
        self.assertEqual(collector.samples["buffers"]["search"]["percent"], 50)
        opener.open.assert_called_once_with(health.METRICS_URL, timeout=5)

    def test_queue_threshold_growth_counters_and_recovery(self):
        state = {}
        for now, percent in ((60, 10), (120, 11), (180, 12), (240, 13)):
            collector = health.Collector(state, now)
            collector.check_vector_metrics(samples(percent, errors=1, unparsed=1), "one")
            state = collector.finish()
        active = {item["id"]: item for item in state["incidents"] if item["recovered_at"] is None}
        self.assertIn("ingest.growth.search", active)
        self.assertIn("ingest.search-errors", active)
        self.assertIn("ingest.unparsed", active)
        self.assertEqual(active["ingest.search-errors"]["first_seen"], 60)
        collector = health.Collector(state, 300)
        collector.check_vector_metrics(samples(80, errors=1, unparsed=1), "one")
        state = collector.finish()
        self.assertEqual(next(item for item in state["incidents"] if item["id"] == "ingest.buffer.search")["severity"],
                         "critical")
        collector = health.Collector(state, 700)
        collector.check_vector_metrics(samples(5), "two")
        state = collector.finish()
        self.assertFalse(any(item["recovered_at"] is None for item in state["incidents"]))
        self.assertTrue(all(item["recovered_at"] is not None for item in state["incidents"]))

    def test_metric_reset_and_missing_queue_are_not_silently_healthy(self):
        state = {"samples": {"invocation": "first", "counters": {"search-errors": 40}, "buffers": {}}}
        collector = health.Collector(state, 10)
        collector.check_vector_metrics([("vector_component_errors_total", {"component_id": "search"}, 1)],
                                       "second")
        self.assertIn("ingest.search-errors", collector.current)
        self.assertIn("ingest.buffer-unknown.search", collector.current)
        collector = health.Collector({}, 10)
        collector.check_vector_metrics(samples() + [
            ("vector_component_errors_total", {"component_id": "syslog_tcp", "error_code": "decoder_frame"}, 1)
        ], "first")
        self.assertIn("ingest.syslog_tcp-receiver-errors", collector.current)

    def test_capacity_alerts_have_hysteresis_and_missing_data_preserves_alerts(self):
        collector = health.Collector({}, 1)
        collector.check_vector_metrics(samples(80), "one")
        state = collector.finish()
        collector = health.Collector(state, 2)
        collector.check_vector_metrics(samples(76), "one")
        self.assertEqual(collector.current["ingest.buffer.search"]["severity"], "critical")
        state = collector.finish()
        collector = health.Collector(state, 3)
        collector.check_vector_metrics([], "one")
        state = collector.finish()
        self.assertTrue(any(item["id"] == "ingest.buffer.search" and item["recovered_at"] is None
                            for item in state["incidents"]))
        collector = health.Collector(state, 4)
        collector.check_vector_metrics(samples(74), "one")
        self.assertEqual(collector.current["ingest.buffer.search"]["severity"], "warning")
        state = collector.finish()
        collector = health.Collector(state, 5)
        collector.check_vector_metrics(samples(64), "one")
        self.assertNotIn("ingest.buffer.search", collector.current)

    def test_failed_checks_preserve_previous_alert_and_stale_status_is_visible(self):
        previous = {"incidents": [{"id": "search.retention.index", "severity": "critical",
                                   "title": "Failed", "detail": "Failure", "action": "Inspect",
                                   "first_seen": 1, "last_seen": 1, "recovered_at": None}]}
        collector = health.Collector(previous, 20)
        collector.check("search", lambda: (_ for _ in ()).throw(ValueError("unavailable")))
        state = collector.finish()
        self.assertEqual({item["id"] for item in state["incidents"] if item["recovered_at"] is None},
                         {"search.retention.index", "search.unavailable"})
        with tempfile.TemporaryDirectory() as work, mock.patch.object(health, "STATE", Path(work) / "status.json"):
            self.assertFalse(health.status()["available"])
            health.STATE.write_text(json.dumps({**state, "checked_at": 1}))
            with mock.patch.object(health.time, "time", return_value=302):
                result = health.status()
            self.assertFalse(result["available"])
            self.assertEqual(len(result["incidents"]), 2)

    def test_retention_failures_and_certificate_thresholds(self):
        collector = health.Collector({}, 1)
        with tempfile.TemporaryDirectory() as work, \
             mock.patch.object(health.setup, "SEARCH", Path(work)), \
             mock.patch.object(collector, "service", return_value="active"), \
             mock.patch.object(health.atls_search, "api", side_effect=[
                 {"policy": {"states": ["expected"]}},
                 {"atls-logs-000001": {"policy_id": "atls-retention", "action": {"failed": True}},
                  "total_managed_indices": 1},
             ]):
            (Path(work) / "retention-policy.json").write_text(json.dumps({"policy": {"states": ["expected"]}}))
            collector.check_search()
        self.assertIn("search.retention.atls-logs-000001", collector.current)
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            path = Path(work)
            (path / "cockpit.crt").touch()
            for key, value in (("COCKPIT_CERT", path / "cockpit.crt"),
                               ("DASHBOARDS_STATE", path / "dashboards"),
                               ("SEARCH_STATE", path / "search"),
                               ("ARCHIVE_SERVICE_STATE", path / "archive")):
                stack.enter_context(mock.patch.object(health.setup, key, value))
            stack.enter_context(mock.patch.object(health.setup, "certificate_state",
                                                 return_value={"certificates": {"cockpit": {"source": "generated"}}}))
            details = stack.enter_context(mock.patch.object(health.setup, "certificate_details",
                                                           return_value={"days_remaining": 3}))
            collector.check_certificates()
            self.assertEqual(collector.current["certificates.cockpit"]["severity"], "warning")
            details.return_value = {"days_remaining": 1}
            collector.check_certificates()
            self.assertEqual(collector.current["certificates.cockpit"]["severity"], "critical")

    def test_unmanaged_retention_alert_waits_for_policy_assignment(self):
        with tempfile.TemporaryDirectory() as work, \
             mock.patch.object(health.setup, "SEARCH", Path(work)), \
             mock.patch.object(health.Collector, "service", return_value="active"), \
             mock.patch.object(health.atls_search, "api", side_effect=lambda *args: (
                 {"policy": {"states": ["expected"]}} if "policies" in args[2]
                 else {"atls-logs-000001": {"policy_id": None}, "total_managed_indices": 0})):
            (Path(work) / "retention-policy.json").write_text(json.dumps({"policy": {"states": ["expected"]}}))
            first = health.Collector({}, 100)
            first.check_search()
            self.assertNotIn("search.retention-unmanaged.atls-logs-000001", first.current)
            second = health.Collector(first.finish(), 1000)
            second.check_search()
            self.assertIn("search.retention-unmanaged.atls-logs-000001", second.current)

    def test_collector_writes_private_durable_state_and_reports_errors(self):
        with tempfile.TemporaryDirectory() as work, \
             mock.patch.object(health, "STATE", Path(work) / "health" / "status.json"), \
             mock.patch.object(health.Collector, "check_runtime", side_effect=ValueError("broken runtime")), \
             mock.patch.object(health.Collector, "check_certificates"):
            state = health.collect()
            self.assertTrue(health.STATE.is_file())
            self.assertEqual(health.STATE.stat().st_mode & 0o777, 0o600)
            self.assertEqual(state["incidents"][0]["id"], "runtime.unavailable")
            self.assertTrue(health.status()["available"])

    def test_setup_in_progress_is_not_reported_as_failure(self):
        with tempfile.TemporaryDirectory() as work, \
             mock.patch.object(health.setup, "RUNTIME_STATE", Path(work) / "runtime"):
            health.setup.RUNTIME_STATE.touch()
            with mock.patch.object(health.setup, "runtime_record",
                                   return_value={"phase": "activating", "updated_at": 95}):
                collector = health.Collector({}, 100)
                collector.check_runtime()
                self.assertNotIn("runtime.incomplete", collector.current)
            with mock.patch.object(health.setup, "runtime_record",
                                   return_value={"phase": "activating", "updated_at": 1}):
                collector = health.Collector({}, 901)
                collector.check_runtime()
                self.assertIn("runtime.incomplete", collector.current)
            with mock.patch.object(health.setup, "runtime_record",
                                   return_value={"phase": "ready", "configuration": {}}), \
                 mock.patch.object(health.setup, "configuration", return_value={}), \
                 mock.patch.object(health.setup, "archive_service_record",
                                   return_value={"phase": "installing", "updated_at": 99}), \
                 mock.patch.object(health.Collector, "check_storage"), \
                 mock.patch.object(health.Collector, "check_search"):
                collector = health.Collector({}, 100)
                collector.check_runtime()
                self.assertEqual(collector.current["archive.installing"]["severity"], "warning")
                self.assertIn("ingest", collector.failed)


if __name__ == "__main__":
    unittest.main()
