import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from components.host import atls_setup as setup


def configuration() -> setup.Configuration:
    return setup.Configuration(
        profile="small", data_disk="/dev/vdb", retention_days=7,
        tcp514=True, udp514=True, ingest_address="192.0.2.10", trusted_ingest_cidr="0.0.0.0/0",
    )


class RuntimeTests(unittest.TestCase):
    def fixture(self, stack: contextlib.ExitStack) -> tuple[Path, mock.Mock]:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        original_open = os.open

        def open_fixture(path, flags, mode=0o777):
            return original_open(directory / "lock" if path == "/run/atls-setup.lock" else path, flags, mode)

        stack.enter_context(mock.patch.object(setup.os, "open", side_effect=open_fixture))
        stack.enter_context(mock.patch.object(setup, "RUNTIME_STATE", directory / "runtime.json"))
        stack.enter_context(mock.patch.object(setup, "ETC", directory / "etc"))
        stack.enter_context(mock.patch.object(setup, "DATA", directory / "data"))
        for pool in ("search", "buffers"):
            (directory / "data" / pool / "data").mkdir(parents=True)
        stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
        command = stack.enter_context(mock.patch.object(setup, "command", return_value=""))
        return directory, command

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
