import contextlib
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from components.host import atls_listeners, atls_setup as setup


def configuration() -> setup.Configuration:
    return setup.Configuration(
        profile="small", data_disk="/dev/vdb", retention_days=7,
        tcp514=True, udp514=True, ingest_address="192.0.2.10", trusted_ingest_cidr="0.0.0.0/0",
    )


class RuntimeTests(unittest.TestCase):
    def processing_request(self, directory: Path, settings: object) -> dict[str, object]:
        record = json.loads((directory / "runtime.json").read_text())
        current = setup.search_processing(record.get("search_processing", {
            "labels": {"syslog_tcp": "", "syslog_udp": "", "syslog_tls": ""}, "cisco": True, "vrl": ""}))
        listeners, _ = setup.additional_listener_state(record)
        return {"confirmation": "CONFIGURE SEARCH PROCESSING", "settings": settings,
                "revision": setup.search_processing_revision(current, listeners)}

    def fixture(self, stack: contextlib.ExitStack) -> tuple[Path, mock.Mock]:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        original_open = os.open

        def open_fixture(path, flags, mode=0o777, *, dir_fd=None):
            return original_open(directory / "lock" if path == "/run/atls-setup.lock" else path,
                                 flags, mode, dir_fd=dir_fd)

        stack.enter_context(mock.patch.object(setup.os, "open", side_effect=open_fixture))
        stack.enter_context(mock.patch.object(setup, "RUNTIME_STATE", directory / "runtime.json"))
        stack.enter_context(mock.patch.object(setup, "ETC", directory / "etc"))
        stack.enter_context(mock.patch.object(setup, "DATA", directory / "data"))
        stack.enter_context(mock.patch.object(setup, "SYSLOG_TLS_STATE", directory / "syslog-tls.json"))
        stack.enter_context(mock.patch.object(setup, "SYSLOG_TLS_PRIVATE", directory / "syslog-tls"))
        stack.enter_context(mock.patch.object(setup, "SYSLOG_TLS_OVERRIDE", directory / "tls.conf"))
        for pool in ("search", "buffers"):
            (directory / "data" / pool / "data").mkdir(parents=True)
        stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
        command = stack.enter_context(mock.patch.object(setup, "command", return_value=""))
        return directory, command

    def test_search_processing_rejects_bad_settings(self) -> None:
        settings = {"labels": {"syslog_tcp": "edge", "syslog_udp": "", "syslog_tls": ""},
                    "cisco": True, "vrl": ""}
        converted = setup.search_processing(settings)
        self.assertEqual(converted["inputs"], {
            "syslog_tcp": {"label": "edge", "cisco": True, "vrl": ""},
            "syslog_udp": {"label": "", "cisco": True, "vrl": ""},
            "syslog_tls": {"label": "", "cisco": True, "vrl": ""},
        })
        self.assertEqual(converted["listeners"], {})
        self.assertEqual(setup.search_processing(converted), converted)
        for update in ({"labels": {"syslog_tcp": "edge"}},
                       {"cisco": "yes"}, {"vrl": "a" * 16385},
                       {"labels": {"syslog_tcp": "bad\nlabel", "syslog_udp": "", "syslog_tls": ""}}):
            with self.subTest(update=update), self.assertRaises(setup.SetupError):
                setup.search_processing({**settings, **update})
        with self.assertRaisesRegex(setup.SetupError, "each syslog transport"):
            setup.search_processing({"inputs": {"syslog_tcp": {"label": "", "cisco": True, "vrl": ""}}})

    def test_network_checkpoint_blocks_listener_changes_and_activation(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command = self.fixture(stack)
            pending = directory / "interface-change.json"
            pending.write_text("{}")
            stack.enter_context(mock.patch.object(setup, "NETWORK_INTERFACE_JOURNAL", pending))
            with self.assertRaisesRegex(setup.SetupError, "pending interface change"):
                setup.activate_runtime({"confirmation": "ACTIVATE LOGGING"})
            with self.assertRaisesRegex(setup.SetupError, "pending interface change"):
                setup.configure_additional_listeners({"confirmation": "CONFIGURE LISTENERS",
                                                      "listeners": [], "revision": "reviewed"})
            with self.assertRaisesRegex(setup.SetupError, "pending interface change"):
                setup.configure_syslog_tls({"confirmation": "CONFIGURE TLS SYSLOG", "address": "192.0.2.10",
                                            "trusted_cidr": "192.0.2.0/24", "certificate": "cert",
                                            "key": "key", "client_ca": "ca"})
            command.assert_not_called()

    def test_management_recovery_blocks_dependent_configuration(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command = self.fixture(stack)
            journal = directory / "network-change.json"
            journal.write_text("{}")
            stack.enter_context(mock.patch.object(setup, "NETWORK_CHANGE_JOURNAL", journal))
            actions = (
                lambda: setup.activate_runtime({"confirmation": "ACTIVATE LOGGING"}),
                lambda: setup.configure_additional_listeners({"confirmation": "CONFIGURE LISTENERS",
                                                               "listeners": [], "revision": "reviewed"}),
                lambda: setup.configure_syslog_tls({"confirmation": "CONFIGURE TLS SYSLOG", "address": "192.0.2.10",
                                                    "trusted_cidr": "192.0.2.0/24", "certificate": "cert",
                                                    "key": "key", "client_ca": "ca"}),
                lambda: setup.install_dashboards({"confirmation": "INSTALL PUBLIC DASHBOARDS",
                                                  "address": "192.0.2.10", "trusted_cidr": "192.0.2.0/24",
                                                  "public_hostname": "logs.example.org"}),
                lambda: setup.replace_certificate({"service": "cockpit", "certificate": "cert",
                                                    "private_key": "key"}),
                lambda: setup.renew_certificate({"service": "cockpit"}),
                setup.renew_certificates,
            )
            for action in actions:
                with self.subTest(action=action), self.assertRaisesRegex(setup.SetupError, "atls-network --rollback"):
                    action()
            self.assertTrue(journal.exists())
            command.assert_not_called()

    def processing_fixture(self, stack: contextlib.ExitStack) -> tuple[Path, mock.Mock, mock.Mock]:
        directory, command = self.fixture(stack)
        vector = directory / "etc/vector"
        vector.mkdir(parents=True)
        files = {
            "vector/search-sink.yaml": (Path(__file__).parents[2] / "components/vector/search-sink.yaml").read_text(),
            "vector/envelope.yaml": "transforms: {}\n",
            "vector/syslog-tcp.yaml": "sources: {}\n",
        }
        for name, text in files.items():
            (directory / "etc" / name).write_text(text)
        setup.save_runtime({"schema_version": 1, "phase": "ready", "configuration": configuration(),
                            "files": {name: "old" for name in files}})
        stack.enter_context(mock.patch.object(setup, "runtime_configuration", return_value=configuration()))
        stack.enter_context(mock.patch.object(setup, "listener_endpoints", return_value=[("192.0.2.10", 514, "tcp")]))
        stack.enter_context(mock.patch.object(setup, "usage_percent", return_value={"search": 10}))
        stack.enter_context(mock.patch.object(setup, "verify_search_processing_mapping"))
        stack.enter_context(mock.patch.object(setup, "wait_vector"))
        stack.enter_context(mock.patch.object(setup, "firewall_query", return_value=False))
        stack.enter_context(mock.patch.object(setup, "search_processing_status", return_value={"phase": "ready"}))
        original_temporary_directory = tempfile.TemporaryDirectory
        stack.enter_context(mock.patch.object(
            setup.tempfile, "TemporaryDirectory",
            side_effect=lambda **kwargs: original_temporary_directory(dir=directory)))
        ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
        return directory, command, ingress

    def test_additional_listeners_validate_and_resolve_dual_stack(self) -> None:
        specifications = atls_listeners.listeners([
            {"name": "edge", "interface": "ens224", "family": 6, "protocol": "tcp",
             "port": 5514, "trusted_cidr": "2001:db8:1::/48"},
        ])
        interfaces = [{"name": "ens224", "up": True, "addresses": [
            {"address": "2001:db8::1/64", "family": 6, "scope": "global", "ready": True},
            {"address": "2001:db8::2/64", "family": 6, "scope": "global", "ready": False},
            {"address": "fe80::1/64", "family": 6, "scope": "link", "ready": True},
        ]}]
        resolved = atls_listeners.resolve(specifications, interfaces)
        self.assertEqual(resolved, [{"name": "edge", "address": "2001:db8::1"}])
        assets = Path(__file__).parents[2] / "components/vector"
        text = next(iter(atls_listeners.render(specifications, resolved, assets).values()))
        self.assertIn('address: "[2001:db8::1]:5514"', text)
        self.assertIn('.atls_transport = "syslog_tcp"', text)
        with self.assertRaisesRegex(ValueError, "match"):
            atls_listeners.listeners([{**specifications[0], "trusted_cidr": "192.0.2.0/24"}])
        with self.assertRaisesRegex(ValueError, "reserved"):
            atls_listeners.listeners([{**specifications[0], "port": 9090}])

    def test_additional_listener_binding_limit(self) -> None:
        specifications = atls_listeners.listeners([
            {"name": name, "interface": "ens224", "family": 4, "protocol": "tcp",
             "port": 5514 + index, "trusted_cidr": "192.0.2.0/24"}
            for index, name in enumerate(("first", "second", "third"))
        ])
        addresses = [{"address": f"192.0.2.{index}/24", "family": 4, "scope": "global", "ready": True}
                     for index in range(1, 12)]
        interfaces = [{"name": "ens224", "up": True, "addresses": addresses}]
        interfaces[0]["addresses"] = [
            {"address": f"192.0.2.{index}/24", "family": 4, "scope": "global", "ready": True}
            for index in range(1, 17)
        ]
        self.assertEqual(len(atls_listeners.resolve(specifications[:2], interfaces)), 32)
        interfaces[0]["addresses"] = addresses
        with self.assertRaisesRegex(ValueError, "more than 32"):
            atls_listeners.resolve(specifications, interfaces)

    def test_additional_tls_requires_shared_credentials_and_matching_ip_sans(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command, ingress = self.processing_fixture(stack)
            stack.enter_context(mock.patch.object(setup, "VECTOR_ASSETS", Path(__file__).parents[2] / "components/vector"))
            spec = {"name": "edge", "interface": "ens224", "family": 6, "protocol": "tls",
                    "port": 6514, "trusted_cidr": "2001:db8::/32"}
            listeners = atls_listeners.listeners([spec])
            bindings = [{"name": "edge", "address": "2001:db8::10"}]
            record = setup.runtime_record()
            with self.assertRaisesRegex(setup.SetupError, "credentials first"):
                setup.apply_additional_listeners(record, configuration(), listeners, bindings, paused=False)
            stack.enter_context(mock.patch.object(setup, "syslog_tls_record", return_value={
                "phase": "ready", "address": "192.0.2.10", "trusted_cidr": "192.0.2.0/24"}))
            names = stack.enter_context(mock.patch.object(setup, "certificate_names", return_value=(set(), set())))
            with self.assertRaisesRegex(setup.SetupError, "does not cover.*2001:db8::10"):
                setup.apply_additional_listeners(record, configuration(), listeners, bindings, paused=False)
            command.assert_not_called()
            ingress.assert_not_called()
            names.return_value = (set(), {"2001:0db8:0:0:0:0:0:10"})
            candidate = {**record, "additional_listeners": {"listeners": listeners, "bindings": bindings}}
            self.assertEqual(setup.additional_endpoints(candidate), [("2001:db8::10", 6514, "tcp")])
            self.assertIn('protocol="tcp"', setup.additional_firewall_rules(candidate)[0])
            rendered = next(iter(atls_listeners.render(listeners, bindings, setup.VECTOR_ASSETS).values()))
            self.assertIn('address: "[2001:db8::10]:6514"', rendered)
            self.assertIn('verify_certificate: true', rendered)
            self.assertIn('%atls_listener = "edge"', rendered)

    def test_tls_and_plaintext_cannot_share_the_same_tcp_socket(self) -> None:
        with contextlib.ExitStack() as stack:
            _, command, ingress = self.processing_fixture(stack)
            stack.enter_context(mock.patch.object(setup, "syslog_tls_record", return_value={
                "phase": "ready", "address": "192.0.2.10", "trusted_cidr": "192.0.2.0/24"}))
            stack.enter_context(mock.patch.object(setup, "verify_additional_tls_certificate"))
            listeners = atls_listeners.listeners([
                {"name": name, "interface": "ens224", "family": 4, "protocol": protocol,
                 "port": 5514, "trusted_cidr": "192.0.2.0/24"}
                for name, protocol in (("plain", "tcp"), ("secure", "tls"))
            ])
            bindings = [{"name": item["name"], "address": "192.0.2.20"} for item in listeners]
            with self.assertRaisesRegex(setup.SetupError, "same address"):
                setup.apply_additional_listeners(setup.runtime_record(), configuration(), listeners, bindings, paused=False)
            command.assert_not_called()
            ingress.assert_not_called()

    def test_tls_address_change_without_certificate_coverage_stops_ingest(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command, ingress = self.processing_fixture(stack)
            stack.enter_context(mock.patch.object(setup, "VECTOR_ASSETS", Path(__file__).parents[2] / "components/vector"))
            stack.enter_context(mock.patch.object(setup, "syslog_tls_record", return_value={
                "phase": "ready", "address": "192.0.2.10", "trusted_cidr": "192.0.2.0/24"}))
            stack.enter_context(mock.patch.object(setup, "certificate_names", return_value=(set(), {"192.0.2.20"})))
            stack.enter_context(mock.patch.object(setup, "additional_listeners_status", return_value={"phase": "ready"}))
            stack.enter_context(mock.patch.object(setup, "runtime_status", return_value={}))
            stack.enter_context(mock.patch.object(setup, "inventory", return_value={"ingest_addresses": ["192.0.2.10"]}))
            network = stack.enter_context(mock.patch.object(setup, "network_inventory"))
            network.return_value = [{"name": "ens224", "up": True, "addresses": [
                {"address": "192.0.2.20/24", "family": 4, "scope": "global", "ready": True}]}]
            spec = {"name": "edge", "interface": "ens224", "family": 4, "protocol": "tls",
                    "port": 6514, "trusted_cidr": "198.51.100.0/24"}
            setup.configure_additional_listeners({"confirmation": "CONFIGURE LISTENERS",
                                                 "revision": setup.additional_listeners_revision([]),
                                                 "listeners": [spec]})
            network.return_value[0]["addresses"][0]["address"] = "192.0.2.21/24"
            command.reset_mock()
            ingress.reset_mock()
            with self.assertRaisesRegex(setup.SetupError, "does not cover.*192.0.2.21"):
                setup.guard_runtime()
            self.assertEqual(json.loads((directory / "runtime.json").read_text())["phase"], "failed")
            command.assert_called_with(["/usr/bin/systemctl", "stop", "atls-vector.service"])
            ingress.assert_called_with(configuration(), False)

    def test_additional_listener_tracks_changed_interface_address(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, _, ingress = self.processing_fixture(stack)
            stack.enter_context(mock.patch.object(setup, "VECTOR_ASSETS", Path(__file__).parents[2] / "components/vector"))
            stack.enter_context(mock.patch.object(setup, "additional_listeners_status", return_value={"phase": "ready"}))
            stack.enter_context(mock.patch.object(setup, "runtime_status", return_value={}))
            stack.enter_context(mock.patch.object(setup, "inventory", return_value={"ingest_addresses": ["192.0.2.10"]}))
            spec = {"name": "edge", "interface": "ens224", "family": 4, "protocol": "tcp",
                    "port": 5514, "trusted_cidr": "198.51.100.0/24"}
            def inventory(address):
                return [{"name": "ens224", "up": True, "addresses": [
                    {"address": f"{address}/24", "family": 4, "scope": "global", "ready": True}]}]
            network = stack.enter_context(mock.patch.object(setup, "network_inventory",
                                                            return_value=inventory("192.0.2.20")))
            setup.configure_additional_listeners({"confirmation": "CONFIGURE LISTENERS",
                                                 "revision": setup.additional_listeners_revision([]),
                                                 "listeners": [spec]})
            state = json.loads((directory / "runtime.json").read_text())
            old = next(name for name in state["files"] if name.startswith("vector/extra-"))
            self.assertIn("192.0.2.20:5514", (directory / "etc" / old).read_text())
            network.return_value = inventory("192.0.2.21")
            setup.guard_runtime()
            state = json.loads((directory / "runtime.json").read_text())
            new = next(name for name in state["files"] if name.startswith("vector/extra-"))
            self.assertNotEqual(old, new)
            self.assertFalse((directory / "etc" / old).exists())
            self.assertIn("192.0.2.21:5514", (directory / "etc" / new).read_text())
            self.assertEqual(state["additional_listeners"]["bindings"], [{"name": "edge", "address": "192.0.2.21"}])
            self.assertIn(mock.call(configuration(), False, permanent=True), ingress.call_args_list)

    def test_listener_changes_reject_stale_revision_and_unowned_firewall_rule(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command, ingress = self.processing_fixture(stack)
            stack.enter_context(mock.patch.object(setup, "network_inventory", return_value=[
                {"name": "ens224", "up": True, "addresses": [
                    {"address": "192.0.2.20/24", "family": 4, "scope": "global", "ready": True}]}]))
            spec = {"name": "edge", "interface": "ens224", "family": 4, "protocol": "tcp",
                    "port": 5514, "trusted_cidr": "198.51.100.0/24"}
            request = {"confirmation": "CONFIGURE LISTENERS", "listeners": [spec], "revision": "stale"}
            original = (directory / "runtime.json").read_text()
            with self.assertRaisesRegex(setup.SetupError, "changed since the last refresh"):
                setup.configure_additional_listeners(request)
            request["revision"] = setup.additional_listeners_revision([])
            setup.firewall_query.return_value = True
            with self.assertRaisesRegex(setup.SetupError, "firewall rule already exists"):
                setup.configure_additional_listeners(request)
            self.assertEqual((directory / "runtime.json").read_text(), original)
            command.assert_not_called()
            ingress.assert_not_called()

    def test_listener_processing_upgrades_sources_and_prevents_stale_or_orphaned_overrides(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command, ingress = self.processing_fixture(stack)
            stack.enter_context(mock.patch.object(setup, "VECTOR_ASSETS", Path(__file__).parents[2] / "components/vector"))
            stack.enter_context(mock.patch.object(setup, "additional_listeners_status", return_value={"phase": "ready"}))
            stack.enter_context(mock.patch.object(setup, "network_inventory", return_value=[
                {"name": "ens224", "up": True, "addresses": [
                    {"address": "192.0.2.20/24", "family": 4, "scope": "global", "ready": True}]}]))
            spec = {"name": "edge", "interface": "ens224", "family": 4, "protocol": "tcp",
                    "port": 5514, "trusted_cidr": "198.51.100.0/24"}
            setup.configure_additional_listeners({"confirmation": "CONFIGURE LISTENERS",
                                                 "revision": setup.additional_listeners_revision([]),
                                                 "listeners": [spec]})
            state = json.loads((directory / "runtime.json").read_text())
            source = next(name for name in state["files"] if name.startswith("vector/extra-"))
            path = directory / "etc" / source
            old = path.read_text().replace('; %atls_listener = "edge"', "")
            path.write_text(old)
            state["files"][source] = hashlib.sha256(old.encode()).hexdigest()
            setup.save_runtime(state)
            settings = {
                "inputs": {name: {"label": "", "cisco": True, "vrl": ""}
                           for name in ("syslog_tcp", "syslog_udp", "syslog_tls")},
                "listeners": {"edge": {"label": "branch", "cisco": False, "vrl": ".site = \"east\""}},
            }
            request = self.processing_request(directory, settings)
            setup.configure_search_processing(request)
            self.assertIn('%atls_listener = "edge"', path.read_text())
            saved = json.loads((directory / "runtime.json").read_text())
            self.assertEqual(saved["files"][source], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(saved["search_processing"]["listeners"], settings["listeners"])
            command.reset_mock()
            ingress.reset_mock()
            with self.assertRaisesRegex(setup.SetupError, "changed since the last refresh"):
                setup.configure_search_processing(request)
            with self.assertRaisesRegex(setup.SetupError, "override before removing"):
                setup.configure_additional_listeners({"confirmation": "CONFIGURE LISTENERS",
                                                     "revision": setup.additional_listeners_revision([spec]),
                                                     "listeners": []})
            command.assert_not_called()
            ingress.assert_not_called()
            settings["listeners"] = {"unknown": settings["listeners"]["edge"]}
            with self.assertRaisesRegex(setup.SetupError, "unknown additional listener"):
                setup.configure_search_processing(self.processing_request(directory, settings))
            settings["listeners"] = {}
            setup.configure_search_processing(self.processing_request(directory, settings))
            setup.configure_additional_listeners({"confirmation": "CONFIGURE LISTENERS",
                                                 "revision": setup.additional_listeners_revision([spec]),
                                                 "listeners": []})
            self.assertFalse(path.exists())

    def test_search_processing_requires_new_compatible_live_mappings(self) -> None:
        assets = Path(__file__).parents[2] / "components/opensearch"
        template = json.loads((assets / "log-template.json").read_text())
        pipeline = json.loads((assets / "log-enrichment-pipeline.json").read_text())
        mappings = template["template"]["mappings"]
        responses = {
            "_alias/atls-logs-write": {
                "atls-logs-000001": {"aliases": {"atls-logs-write": {"is_write_index": True}}}},
            "atls-logs-000001/_mapping": {"atls-logs-000001": {"mappings": mappings}},
            "atls-logs-000001/_settings?flat_settings=true": {
                "atls-logs-000001": {"settings": {"index.default_pipeline": "atls-log-enrichment-v1"}}},
            "_index_template/atls-logs": {"index_templates": [{"index_template": template}]},
            "_ingest/pipeline/atls-log-enrichment-v1": {"atls-log-enrichment-v1": pipeline},
        }
        with (mock.patch.object(setup, "SEARCH", assets),
              mock.patch.object(setup.atls_search, "api", side_effect=lambda _, method, path: responses[path])):
            setup.verify_search_processing_mapping()
            mappings["dynamic"] = "strict"
            with self.assertRaisesRegex(setup.SetupError, "new installation"):
                setup.verify_search_processing_mapping()

    def test_search_processing_validates_before_restarting_and_preserves_archive(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command, ingress = self.processing_fixture(stack)
            settings = {"labels": {"syslog_tcp": "edge", "syslog_udp": "", "syslog_tls": ""},
                        "cisco": True, "vrl": ""}
            self.assertEqual(setup.configure_search_processing(self.processing_request(directory, settings)),
                             {"phase": "ready"})
            calls = command.call_args_list
            self.assertIn("validate", calls[0].args[0])
            self.assertEqual(calls[1].args[0], ["/usr/bin/systemctl", "stop", "atls-vector.service"])
            self.assertEqual(calls[2].args[0], ["/usr/bin/systemctl", "start", "atls-vector.service"])
            self.assertEqual(ingress.call_args_list, [
                mock.call(configuration(), False), mock.call(configuration(), False, permanent=True),
                mock.call(configuration(), True, permanent=True), mock.call(configuration(), True),
            ])
            record = json.loads((directory / "runtime.json").read_text())
            self.assertEqual(record["phase"], "ready")
            self.assertEqual(record["search_processing"], setup.search_processing(settings))
            self.assertIn("vector/search-processing.yaml", record["files"])
            sink = (directory / "etc/vector/search-sink.yaml").read_text()
            self.assertIn("- search_custom_failed", sink)
            self.assertNotIn("- raw_envelope", sink)

    def test_search_processing_fails_closed_after_service_failure(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command, ingress = self.processing_fixture(stack)
            def execute(args, **kwargs):
                if args == ["/usr/bin/systemctl", "start", "atls-vector.service"]:
                    raise setup.SetupError("Vector start failed")
                return ""
            command.side_effect = execute
            with self.assertRaisesRegex(setup.SetupError, "Vector start failed"):
                setup.configure_search_processing(self.processing_request(directory, {
                    "labels": {"syslog_tcp": "", "syslog_udp": "", "syslog_tls": ""},
                    "cisco": False, "vrl": ""}))
            record = json.loads((directory / "runtime.json").read_text())
            self.assertEqual(record["phase"], "failed")
            self.assertIn("Vector start failed", record["error"])
            self.assertEqual(ingress.call_args_list[-2:], [
                mock.call(configuration(), False), mock.call(configuration(), False, permanent=True)])

    def test_invalid_search_processing_does_not_interrupt_ingest(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command, ingress = self.processing_fixture(stack)
            before = (directory / "runtime.json").read_text()
            command.side_effect = setup.SetupError("Invalid VRL")
            with self.assertRaisesRegex(setup.SetupError, "Invalid VRL"):
                setup.configure_search_processing(self.processing_request(directory, {
                    "labels": {"syslog_tcp": "", "syslog_udp": "", "syslog_tls": ""},
                    "cisco": True, "vrl": "invalid"}))
            self.assertEqual((directory / "runtime.json").read_text(), before)
            self.assertFalse((directory / "etc/vector/search-processing.yaml").exists())
            ingress.assert_not_called()
            self.assertEqual(command.call_count, 1)

    def test_search_processing_can_be_reconfigured_without_duplicate_sink_inputs(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, _, _ = self.processing_fixture(stack)
            settings = {"labels": {"syslog_tcp": "first", "syslog_udp": "", "syslog_tls": ""},
                        "cisco": True, "vrl": ""}
            request = self.processing_request(directory, settings)
            setup.configure_search_processing(request)
            settings["labels"]["syslog_tcp"] = "second"
            request = self.processing_request(directory, settings)
            setup.configure_search_processing(request)
            sink = (directory / "etc/vector/search-sink.yaml").read_text()
            self.assertEqual(sink.count("- search_custom\n"), 1)
            self.assertEqual(sink.count("- search_custom_failed\n"), 1)
            self.assertEqual(json.loads((directory / "runtime.json").read_text())
                             ["search_processing"]["inputs"]["syslog_tcp"]["label"], "second")

    def test_activation_refuses_build_hosts_unconfirmed_and_legacy_setup(self) -> None:
        with mock.patch.object(setup, "appliance", return_value=False), mock.patch.object(setup, "command") as command:
            with self.assertRaisesRegex(setup.SetupError, "never a build host"):
                setup.activate_runtime({"confirmation": "ACTIVATE LOGGING"})
            command.assert_not_called()
        with contextlib.ExitStack() as stack:
            self.fixture(stack)
            with self.assertRaisesRegex(setup.SetupError, "confirmation"):
                setup.activate_runtime({"confirmation": "activate logging"})
            stack.enter_context(mock.patch.object(setup, "search_status", return_value={"retention_prepared": False}))
            with self.assertRaisesRegex(setup.SetupError, "current-version"):
                setup.activate_runtime({"confirmation": "ACTIVATE LOGGING"})

    def test_failed_activation_stops_services_closes_only_its_rules_and_blocks_repeat(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command = self.fixture(stack)

            def execute(args, **kwargs):
                if "--get-default-zone" in args:
                    return "public\n"
                if "load" in args:
                    raise setup.SetupError("Offline image is missing")
                return ""

            command.side_effect = execute
            stack.enter_context(mock.patch.object(setup, "search_status", return_value={"retention_prepared": True}))
            stack.enter_context(mock.patch.object(setup, "storage_status", return_value={"ready": True, "configuration": configuration()}))
            stack.enter_context(mock.patch.object(setup, "inventory", return_value={
                "ingest_addresses": ["192.0.2.10"], "os_free_bytes": 30 * setup.GIB,
            }))
            stack.enter_context(mock.patch.object(setup, "firewall_query", return_value=False))
            ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
            with self.assertRaisesRegex(setup.SetupError, "Offline image"):
                setup.activate_runtime({"confirmation": "ACTIVATE LOGGING"})
            self.assertEqual(json.loads((directory / "runtime.json").read_text())["phase"], "failed")
            self.assertIn(mock.call(["/usr/bin/systemctl", "stop", "atls-vector.service", "atls-opensearch.service"]),
                          command.call_args_list)
            self.assertEqual(ingress.call_args_list, [
                mock.call(configuration(), False), mock.call(configuration(), False, permanent=True),
            ])
            with self.assertRaisesRegex(setup.SetupError, "already exists"):
                setup.activate_runtime({"confirmation": "ACTIVATE LOGGING"})

    def test_guardrails_enforce_exact_thresholds_and_resume_hysteresis(self) -> None:
        for phase, percent, expected in (
            ("ready", 69.99, "normal"), ("ready", 70, "warning"), ("ready", 80, "critical"),
            ("ready", 89.99, "critical"), ("ready", 90, "preservation"),
            ("preservation", 80, "preservation"), ("preservation", 75, "preservation"),
            ("preservation", 74.99, "warning"),
        ):
            with self.subTest(phase=phase, percent=percent), contextlib.ExitStack() as stack:
                directory, command = self.fixture(stack)
                setup.save_runtime({"schema_version": 1, "phase": phase})
                stack.enter_context(mock.patch.object(setup, "runtime_configuration", return_value=configuration()))
                stack.enter_context(mock.patch.object(setup, "usage_percent", return_value={"search": percent, "buffers": 1, "os": 20}))
                stack.enter_context(mock.patch.object(setup, "inventory", return_value={"ingest_addresses": ["192.0.2.10"]}))
                stack.enter_context(mock.patch.object(setup, "runtime_status", return_value={}))
                stack.enter_context(mock.patch.object(setup, "wait_vector"))
                ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
                setup.guard_runtime()
                record = json.loads((directory / "runtime.json").read_text())
                self.assertEqual(record["guardrail_level"], expected)
                paused = expected == "preservation"
                ingress.assert_called_once_with(configuration(), not paused)
                self.assertIn(mock.call(["/usr/bin/systemctl", "stop" if paused else "start", "atls-vector.service"]),
                              command.call_args_list)

    def test_storage_verification_failure_stops_ingest_and_is_durable(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command = self.fixture(stack)
            setup.save_runtime({"schema_version": 1, "phase": "ready", "configuration": configuration()})
            stack.enter_context(mock.patch.object(setup, "runtime_configuration", side_effect=setup.SetupError("Missing data disk")))
            ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
            with self.assertRaisesRegex(setup.SetupError, "Missing data disk"):
                setup.guard_runtime(boot=True)
            self.assertEqual(json.loads((directory / "runtime.json").read_text())["phase"], "failed")
            command.assert_called_once_with(["/usr/bin/systemctl", "stop", "atls-vector.service"])
            ingress.assert_called_once_with(configuration(), False)

    def test_guard_failure_closes_ingress_and_journals_even_if_stopping_vector_fails(self) -> None:
        with contextlib.ExitStack() as stack:
            directory, command = self.fixture(stack)
            setup.save_runtime({"schema_version": 1, "phase": "ready", "configuration": configuration()})
            stack.enter_context(mock.patch.object(
                setup, "runtime_configuration", side_effect=setup.SetupError("Archive storage is missing")))
            command.side_effect = setup.SetupError("Vector stop timed out")
            ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
            with self.assertRaisesRegex(setup.SetupError, "Archive storage is missing.*Vector stop timed out"):
                setup.guard_runtime()
            ingress.assert_called_once_with(configuration(), False)
            record = json.loads((directory / "runtime.json").read_text())
            self.assertEqual(record["phase"], "failed")
            self.assertIn("Vector stop timed out", record["error"])

    def test_bootstrap_is_nonroot_and_removes_temporary_admin_secrets_even_on_failure(self) -> None:
        for failed in (False, True):
            with self.subTest(failed=failed), contextlib.ExitStack() as stack:
                directory, _ = self.fixture(stack)
                search = directory / "search"
                search.mkdir()
                (search / "opensearch.yml").write_text("cluster.name: atls-start\n")
                stack.enter_context(mock.patch.object(setup, "SEARCH", search))
                calls = []

                def execute(args, **kwargs):
                    calls.append(args)
                    if failed and args[1] == "run":
                        raise setup.SetupError("Bootstrap rejected")
                    return ""

                stack.enter_context(mock.patch.object(setup, "command", side_effect=execute))
                if failed:
                    with self.assertRaisesRegex(setup.SetupError, "Bootstrap rejected"):
                        setup.bootstrap_search({})
                else:
                    setup.bootstrap_search({})
                bootstrap = next(args for args in calls if args[1] == "run")
                self.assertIn("--user=1000:1000", bootstrap)
                self.assertIn("--cap-drop=all", bootstrap)
                self.assertNotIn("--volume", bootstrap)
                self.assertFalse(any("ca.key" in argument for args in calls for argument in args))
                created = {args[3] for args in calls if args[1:3] == ["secret", "create"]}
                removed = {args[3] for args in calls if args[1:3] == ["secret", "rm"]}
                self.assertEqual(len(created), 12)
                self.assertEqual(created, removed)
                self.assertTrue(any(args[1:4] == ["rm", "--force", "--ignore"] for args in calls))

    def test_bootstrap_uses_the_prepared_legacy_or_current_cluster_name(self) -> None:
        for cluster in ("atls-simple", "atls-start"):
            with self.subTest(cluster=cluster), contextlib.ExitStack() as stack:
                directory, command = self.fixture(stack)
                search = directory / "search"
                search.mkdir()
                (search / "opensearch.yml").write_text(f"cluster.name: {cluster}\n")
                stack.enter_context(mock.patch.object(setup, "SEARCH", search))
                setup.bootstrap_search({})
                podman_run = next(call.args[0] for call in command.call_args_list if call.args[0][1] == "run")
                self.assertEqual(podman_run[podman_run.index("-cn") + 1], cluster)

    def test_readiness_waits_for_shard_recovery_not_just_an_http_response(self) -> None:
        with (mock.patch.object(setup.atls_search, "api", side_effect=[
                {"status": "red", "timed_out": True}, {"status": "yellow", "timed_out": False},
              ]) as api,
              mock.patch.object(setup.time, "sleep")):
            setup.wait_search(initialized=True)
            self.assertEqual(api.call_count, 2)
            self.assertIn("wait_for_status=yellow", api.call_args.args[2])

    def test_legacy_sender_restrictions_are_never_silently_widened(self) -> None:
        config = configuration()
        self.assertIn('source address="0.0.0.0/0"', setup.firewall_rule(config, "tcp"))
        config["trusted_ingest_cidr"] = "192.0.2.0/24"
        self.assertIn('source address="192.0.2.0/24"', setup.firewall_rule(config, "udp"))

    def tls_fixture(self, stack: contextlib.ExitStack, *, plaintext: bool = True):
        directory, command = self.fixture(stack)
        setup.ETC.mkdir()
        config = configuration()
        if not plaintext:
            config.update(tcp514=False, udp514=False, ingest_address="", trusted_ingest_cidr="")
        setup.save_runtime({"schema_version": 1, "phase": "ready", "configuration": config,
                            "files": {"opensearch/opensearch.yml": "existing"}})
        stack.enter_context(mock.patch.object(setup, "runtime_configuration", return_value=config))
        stack.enter_context(mock.patch.object(setup, "usage_percent", return_value={"search": 10}))
        stack.enter_context(mock.patch.object(setup, "inventory", return_value={"ingest_addresses": ["192.0.2.10"]}))
        stack.enter_context(mock.patch.object(setup, "firewall_query", return_value=False))
        stack.enter_context(mock.patch.object(setup, "validate_certificate_files"))
        stack.enter_context(mock.patch.object(setup, "syslog_tls_status", return_value={"enabled": True}))
        stack.enter_context(mock.patch.object(setup, "VECTOR_ASSETS", Path(setup.__file__).resolve().parents[1] / "vector"))
        command.side_effect = lambda args, **kwargs: "CA:TRUE" if "-text" in args else ""
        request = {
            "confirmation": "CONFIGURE TLS SYSLOG", "address": "192.0.2.10", "trusted_cidr": "192.0.2.0/24",
            "certificate": "server-pem", "key": "private-key",
            "client_ca": "-----BEGIN CERTIFICATE-----\nca-pem\n-----END CERTIFICATE-----\n",
        }
        return directory, command, config, request

    def test_tls_only_install_and_plaintext_upgrade_preserve_runtime_sinks_and_guardrails(self) -> None:
        for plaintext in (False, True):
            with self.subTest(plaintext=plaintext), contextlib.ExitStack() as stack:
                directory, command, config, request = self.tls_fixture(stack, plaintext=plaintext)
                ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
                wait = stack.enter_context(mock.patch.object(setup, "wait_vector"))
                self.assertEqual(setup.configure_syslog_tls(request), {"enabled": True})
                record = setup.syslog_tls_record()
                self.assertEqual(record["phase"], "ready")
                self.assertNotIn("private-key", setup.SYSLOG_TLS_STATE.read_text())
                installed = (setup.ETC / "vector/syslog-tls.yaml").read_text()
                self.assertIn("192.0.2.10:6514", installed)
                self.assertIn("verify_certificate: true", installed)
                runtime = setup.runtime_record()
                self.assertEqual(runtime["configuration"], config)
                self.assertEqual(runtime["files"]["opensearch/opensearch.yml"], "existing")
                self.assertIn("vector/syslog-tls.yaml", runtime["files"])
                if not plaintext:
                    self.assertIn("vector/search-sink.yaml", runtime["files"])
                    self.assertIn("vector/envelope.yaml", runtime["files"])
                self.assertEqual(setup.SYSLOG_TLS_PRIVATE.stat().st_mode & 0o777, 0o700)
                self.assertEqual((setup.SYSLOG_TLS_PRIVATE / "server.key").stat().st_mode & 0o777, 0o600)
                wait.assert_called_once_with(config)
                self.assertEqual(ingress.call_args_list, [
                    mock.call(config, False), mock.call(config, False, permanent=True),
                    mock.call(config, True, permanent=True), mock.call(config, True),
                ])
                created = [call.args[0] for call in command.call_args_list if call.args[0][1:3] == ["secret", "create"]]
                self.assertEqual(len(created), 3)
                self.assertIn(("192.0.2.10", 6514, "tcp"), setup.listener_endpoints(config))

    def test_tls_validation_failure_does_not_stop_existing_ingest_or_persist_keys(self) -> None:
        with contextlib.ExitStack() as stack:
            _, command, _, request = self.tls_fixture(stack)
            stack.enter_context(mock.patch.object(setup, "validate_certificate_files",
                                                 side_effect=setup.SetupError("Certificate and key do not match")))
            ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
            with self.assertRaisesRegex(setup.SetupError, "do not match"):
                setup.configure_syslog_tls(request)
            ingress.assert_not_called()
            self.assertFalse(setup.SYSLOG_TLS_STATE.exists())
            self.assertFalse(setup.SYSLOG_TLS_PRIVATE.exists())
            self.assertFalse(any("stop" in call.args[0] for call in command.call_args_list))

    def test_tls_replacement_requires_coverage_for_current_and_new_interface_addresses(self) -> None:
        with contextlib.ExitStack() as stack:
            _, command, _, request = self.tls_fixture(stack)
            spec = {"name": "edge", "interface": "ens224", "family": 4, "protocol": "tls",
                    "port": 6514, "trusted_cidr": "198.51.100.0/24"}
            record = setup.runtime_record()
            record["additional_listeners"] = {
                "listeners": [spec], "bindings": [{"name": "edge", "address": "192.0.2.20"}]}
            setup.save_runtime(record)
            setup.atomic_write(setup.SYSLOG_TLS_STATE, json.dumps({
                "schema_version": 1, "phase": "ready", "address": "192.0.2.10", "trusted_cidr": "192.0.2.0/24"}))
            stack.enter_context(mock.patch.object(setup, "network_inventory", return_value=[
                {"name": "ens224", "up": True, "addresses": [
                    {"address": "192.0.2.21/24", "family": 4, "scope": "global", "ready": True}]}]))
            names = stack.enter_context(mock.patch.object(setup, "certificate_names"))
            ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
            command.side_effect = lambda args, **kwargs: (
                "\n".join(setup.SYSLOG_TLS_SECRETS) if args[1:3] == ["secret", "ls"] else "")
            for covered, missing in (({"192.0.2.10", "192.0.2.20"}, "192.0.2.21"),
                                     ({"192.0.2.10", "192.0.2.21"}, "192.0.2.20")):
                names.return_value = (set(), covered)
                with self.subTest(missing=missing), self.assertRaisesRegex(setup.SetupError, f"does not cover.*{missing}"):
                    setup.configure_syslog_tls(request)
            ingress.assert_not_called()
            self.assertFalse(any("stop" in call.args[0] for call in command.call_args_list))

    def test_tls_secret_failure_is_durable_and_closes_all_ingress(self) -> None:
        with contextlib.ExitStack() as stack:
            _, command, config, request = self.tls_fixture(stack)

            def execute(args, **kwargs):
                if "-text" in args:
                    return "CA:TRUE"
                if args[1:3] == ["secret", "create"]:
                    raise setup.SetupError("secret creation failed")
                return ""

            command.side_effect = execute
            ingress = stack.enter_context(mock.patch.object(setup, "ingress"))
            with self.assertRaisesRegex(setup.SetupError, "secret creation failed"):
                setup.configure_syslog_tls(request)
            self.assertEqual(setup.syslog_tls_record()["phase"], "failed")
            self.assertEqual(ingress.call_args_list[-2:], [
                mock.call(config, False), mock.call(config, False, permanent=True),
            ])

    def test_tls_firewall_and_readiness_use_6514_not_plaintext_514(self) -> None:
        with contextlib.ExitStack() as stack:
            _, command = self.fixture(stack)
            setup.atomic_write(setup.SYSLOG_TLS_STATE, json.dumps({
                "schema_version": 1, "phase": "ready", "address": "192.0.2.11", "trusted_cidr": "192.0.2.0/24",
            }))
            config = configuration()
            stack.enter_context(mock.patch.object(setup, "firewall_query", return_value=False))
            setup.ingress(config, True)
            rules = [call.args[0][-1] for call in command.call_args_list]
            self.assertTrue(any('destination address="192.0.2.11" port port="6514" protocol="tcp"' in rule
                                for rule in rules))
            self.assertTrue(any('port port="514" protocol="udp"' in rule for rule in rules))
            outputs = iter(["192.0.2.10:514", "192.0.2.10:514", "",
                            "192.0.2.10:514", "192.0.2.10:514", "192.0.2.11:6514", ""])
            command.side_effect = lambda *args, **kwargs: next(outputs)
            sleep = stack.enter_context(mock.patch.object(setup.time, "sleep"))
            setup.wait_vector(config)
            sleep.assert_called_once_with(1)

    def test_vector_readiness_recognizes_ipv6_listener(self) -> None:
        with (mock.patch.object(setup, "listener_endpoints", return_value=[("2001:db8::1", 6514, "tcp")]),
              mock.patch.object(setup, "command", side_effect=["[2001:db8::1]:6514", ""]) as command,
              mock.patch.object(setup.time, "sleep") as sleep):
            setup.wait_vector(configuration())
            self.assertEqual(command.call_count, 2)
            sleep.assert_not_called()
