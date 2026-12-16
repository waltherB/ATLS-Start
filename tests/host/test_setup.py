import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from components.host import atls_setup as setup


def disk(**changes: object) -> dict[str, object]:
    result: dict[str, object] = {
        "path": "/dev/vdb", "type": "disk", "size": 1100 * setup.GB, "maj:min": "252:16",
        "fstype": None, "mountpoints": [None], "ro": False, "rm": False,
        "serial": "test-data",
    }
    result.update(changes)
    return result


def host(*, cpu: int = 4, memory: int = 16 * setup.GIB,
         free: int = 20 * setup.GIB, size: int = 1100 * setup.GB) -> setup.Inventory:
    return setup.Inventory(
        cpu_count=cpu, memory_bytes=memory, os_free_bytes=free,
        disks=[setup.Disk(path="/dev/vdb", size_bytes=size, serial="test-data", blockers=[],
                         major_minor="252:16", diskseq="7")],
        ingest_addresses=["192.0.2.10"],
        boot_id="12345678-1234-1234-1234-123456789abc",
    )


def request(**changes: object) -> dict[str, object]:
    value: dict[str, object] = {
        "profile": "small", "data_disk": "/dev/vdb", "retention_days": 7,
        "tcp514": False, "udp514": False, "ingest_address": "", "trusted_ingest_cidr": "",
    }
    value.update(changes)
    return value


class SetupTests(unittest.TestCase):
    def test_network_inventory_lists_ipv4_ipv6_and_down_interfaces(self) -> None:
        interfaces = [
            {"ifname": "lo", "flags": ["LOOPBACK", "UP"], "addr_info": []},
            {"ifname": "ens192", "flags": ["UP"], "addr_info": [
                {"family": "inet", "local": "192.0.2.10", "prefixlen": 24, "scope": "global"},
                {"family": "inet6", "local": "2001:db8::1", "prefixlen": 64, "scope": "global"},
                {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"},
            ]},
            {"ifname": "ens224", "flags": [], "addr_info": []},
        ]
        with mock.patch.object(setup, "run_json", return_value=interfaces) as query:
            self.assertEqual(setup.network_inventory(), [
                {"name": "ens192", "up": True, "addresses": [
                    {"address": "192.0.2.10/24", "family": 4, "scope": "global", "ready": True},
                    {"address": "2001:db8::1/64", "family": 6, "scope": "global", "ready": True},
                    {"address": "fe80::1/64", "family": 6, "scope": "link", "ready": True},
                ]},
                {"name": "ens224", "up": False, "addresses": []},
            ])
            query.assert_called_once_with(["/usr/sbin/ip", "-json", "address", "show"])

    def test_network_inventory_rejects_inconsistent_address_metadata(self) -> None:
        interfaces = [{"ifname": "ens192", "flags": ["UP"], "addr_info": [
            {"family": "inet", "local": "2001:db8::1", "prefixlen": 24, "scope": "global"},
        ]}]
        with mock.patch.object(setup, "run_json", return_value=interfaces):
            with self.assertRaises((ValueError, setup.SetupError)):
                setup.network_inventory()

    def test_archive_preview_accounts_for_filesystem_overhead_and_preserves_headroom(self) -> None:
        config = setup.configuration(request())
        pools = setup.budgets(config)
        minimum_free = setup.volume_bytes(pools["future_archive"]) + pools["headroom"]
        for free, is_appliance in ((minimum_free - 1, True), (minimum_free, True), (minimum_free, False)):
            with self.subTest(free=free, is_appliance=is_appliance), tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
                root = Path(work)
                state = root / "storage.json"
                state.write_text(json.dumps({"disk_identity": host()["disks"][0]}))
                fstab = root / "fstab"
                fstab.write_text("# existing mounts\n")
                stack.enter_context(mock.patch.object(setup, "STATE", state))
                stack.enter_context(mock.patch.object(setup, "ARCHIVE_STATE", root / "archive-storage.json"))
                stack.enter_context(mock.patch.object(setup, "FSTAB", fstab))
                stack.enter_context(mock.patch.object(setup, "DATA", root / "data"))
                stack.enter_context(mock.patch.object(setup, "storage_status", return_value={
                    "ready": True, "configuration": config,
                }))
                stack.enter_context(mock.patch.object(setup, "inventory", return_value=host()))
                stack.enter_context(mock.patch.object(setup, "appliance", return_value=is_appliance))
                stack.enter_context(mock.patch.object(setup, "named_volumes", return_value=set()))
                query = stack.enter_context(mock.patch.object(setup, "run_json", side_effect=[
                    {"report": [{"vg": [{
                        "vg_name": "atls_data", "vg_uuid": "test-vg-id", "vg_free": f"{free}.00",
                        "vg_extent_size": str(setup.EXTENT), "pv_count": "1",
                        "vg_missing_pv_count": "0", "vg_seqno": "4",
                    }]}]},
                    {"report": [{"pv": [{"pv_name": "/dev/vdb", "vg_name": "atls_data", "vg_uuid": "test-vg-id"}]}]},
                    {"report": [{"lv": [{"lv_name": "search", "vg_name": "atls_data"},
                                        {"lv_name": "buffers", "vg_name": "atls_data"}]}]},
                ]))
                plan = setup.archive_storage_plan()
                self.assertEqual(plan["resource_checks_passed"], free == minimum_free)
                self.assertEqual(plan["allocation_available"], free == minimum_free and is_appliance)
                self.assertEqual(plan["additional_bytes_required"], minimum_free - free)
                self.assertEqual(plan["archive_volume_bytes"], setup.volume_bytes(pools["future_archive"]))
                self.assertEqual(plan["headroom_bytes"], pools["headroom"])
                self.assertEqual([call.args[0][0] for call in query.call_args_list],
                                 ["/usr/sbin/vgs", "/usr/sbin/pvs", "/usr/sbin/lvs"])
                self.assertEqual(fstab.read_text(), "# existing mounts\n")

    def test_archive_preview_refuses_unprepared_or_changed_storage(self) -> None:
        with (mock.patch.object(setup, "storage_status", return_value={"ready": False}),
              mock.patch.object(setup, "run_json") as query):
            result = setup.archive_storage_plan()
            self.assertFalse(result["storage_ready"])
            self.assertFalse(result["allocation_available"])
            query.assert_not_called()
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            path = Path(work) / "storage.json"
            path.write_text(json.dumps({"disk_identity": {**host()["disks"][0], "serial": "different"}}))
            stack.enter_context(mock.patch.object(setup, "STATE", path))
            stack.enter_context(mock.patch.object(setup, "storage_status", return_value={
                "ready": True, "configuration": setup.configuration(request()),
            }))
            stack.enter_context(mock.patch.object(setup, "inventory", return_value=host()))
            query = stack.enter_context(mock.patch.object(setup, "run_json"))
            with self.assertRaisesRegex(setup.SetupError, "disk identity has changed"):
                setup.archive_storage_plan()
            query.assert_not_called()

    def test_archive_preview_rejects_multiple_physical_volumes(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            path = Path(work) / "storage.json"
            path.write_text(json.dumps({"disk_identity": host()["disks"][0]}))
            stack.enter_context(mock.patch.object(setup, "STATE", path))
            stack.enter_context(mock.patch.object(setup, "storage_status", return_value={
                "ready": True, "configuration": setup.configuration(request()),
            }))
            stack.enter_context(mock.patch.object(setup, "inventory", return_value=host()))
            stack.enter_context(mock.patch.object(setup, "run_json", return_value={"report": [{"vg": [{
                "vg_name": "atls_data", "vg_uuid": "test-vg-id", "vg_free": "1",
                "vg_extent_size": str(setup.EXTENT), "pv_count": "2",
                "vg_missing_pv_count": "0", "vg_seqno": "4",
            }]}]}))
            with self.assertRaisesRegex(setup.SetupError, "unsupported or incomplete layout"):
                setup.archive_storage_plan()

    def test_archive_preparation_refuses_build_hosts_and_stale_confirmations(self) -> None:
        with mock.patch.object(setup, "appliance", return_value=False), mock.patch.object(setup, "command") as command:
            with self.assertRaisesRegex(setup.SetupError, "never a build host"):
                setup.prepare_archive_storage({})
            command.assert_not_called()
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            original_open = os.open

            def open_fixture(path, flags, mode=0o777):
                return original_open(root / "lock" if path == "/run/atls-setup.lock" else path, flags, mode)

            stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(setup.os, "open", side_effect=open_fixture))
            stack.enter_context(mock.patch.object(setup, "archive_storage_plan", return_value={
                "allocation_available": True, "preview_id": "current",
                "confirmation_phrase": "PREPARE ARCHIVE /dev/vdb current",
            }))
            command = stack.enter_context(mock.patch.object(setup, "command"))
            with self.assertRaisesRegex(setup.SetupError, "stale"):
                setup.prepare_archive_storage({"preview_id": "old", "confirmation": "wrong"})
            command.assert_not_called()

    def test_failed_archive_allocation_is_journaled_and_not_retried(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            state = root / "archive.json"
            fstab = root / "fstab"
            fstab.write_text("# existing mounts\n")
            disk_file = root / "disk"
            disk_file.touch()
            original_open = os.open

            def open_fixture(path, flags, mode=0o777):
                if path == "/run/atls-setup.lock":
                    path = root / "lock"
                elif path == "/dev/vdb":
                    path = disk_file
                return original_open(path, flags, mode)

            snapshot = host()["disks"][0]
            plan = {
                "allocation_available": True, "preview_id": "current",
                "confirmation_phrase": "PREPARE ARCHIVE /dev/vdb current",
                "data_disk": "/dev/vdb", "disk_identity": snapshot,
            }
            stack.enter_context(mock.patch.object(setup, "ARCHIVE_STATE", state))
            stack.enter_context(mock.patch.object(setup, "FSTAB", fstab))
            stack.enter_context(mock.patch.object(setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(setup, "inventory", return_value=host()))
            stack.enter_context(mock.patch.object(
                setup, "archive_storage_plan",
                side_effect=lambda: {**plan, "allocation_available": not state.exists()},
            ))
            stack.enter_context(mock.patch.object(setup, "storage_status", return_value={
                "ready": True, "configuration": setup.configuration(request()),
            }))
            stack.enter_context(mock.patch.object(setup, "assert_disk_identity"))
            stack.enter_context(mock.patch.object(setup.os, "open", side_effect=open_fixture))
            command = stack.enter_context(mock.patch.object(
                setup, "command", side_effect=setup.SetupError("Injected LV failure"),
            ))
            with self.assertRaisesRegex(setup.SetupError, "Injected LV failure"):
                setup.prepare_archive_storage({
                    "preview_id": "current", "confirmation": "PREPARE ARCHIVE /dev/vdb current",
                })
            record = json.loads(state.read_text())
            self.assertEqual(record["phase"], "failed")
            self.assertEqual(record["step"], "creating-archive-volume")
            self.assertTrue(setup.archive_storage_status()["recovery_required"])
            self.assertEqual(fstab.read_text(), "# existing mounts\n")
            with self.assertRaisesRegex(setup.SetupError, "Blocked"):
                setup.prepare_archive_storage({
                    "preview_id": "current", "confirmation": "PREPARE ARCHIVE /dev/vdb current",
                })
            command.assert_called_once()

    def test_archive_journal_rejects_untrusted_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as work, mock.patch.object(setup, "ARCHIVE_STATE", Path(work) / "journal"):
            self.assertEqual(setup.archive_storage_status()["phase"], "unprepared")
            setup.ARCHIVE_STATE.write_text('{"schema_version": 1, "phase": "failed"}')
            setup.ARCHIVE_STATE.chmod(0o644)
            with self.assertRaisesRegex(setup.SetupError, "ownership or permissions"):
                setup.archive_storage_status()

    def test_existing_named_volumes_cannot_redirect_container_writes_to_the_os(self) -> None:
        for path in ("/var/lib/atls/data/search/data", "/var/lib/containers/storage/old-data"):
            metadata = [{"Driver": "local", "Options": {"type": "none", "o": "bind", "device": path}}]
            with (mock.patch.object(setup, "named_volumes", return_value={"atls-opensearch-data"}),
                  mock.patch.object(setup, "run_json", return_value=metadata)):
                if path == "/var/lib/atls/data/search/data":
                    setup.verify_volume_bindings()
                else:
                    with self.assertRaisesRegex(setup.SetupError, "does not bind"):
                        setup.verify_volume_bindings()

    def test_quota_verification_accepts_only_the_block_rounded_down_hard_limit(self) -> None:
        space = mock.Mock(f_frsize=4096)
        for hard_kib in (244140624, 244140628):
            outputs = [
                "Accounting: ON\nEnforcement: ON\n",
                f"#100 0 0 {hard_kib} 00 [--------]\n",
                "fsxattr.projid = 100\nfsxattr.xflags = 0x200\n",
            ]
            with (mock.patch.object(setup.os, "statvfs", return_value=space),
                  mock.patch.object(setup, "command", side_effect=outputs)):
                if hard_kib == 244140624:
                    setup.quota_valid("search", 250 * setup.GB, 100)
                else:
                    with self.assertRaisesRegex(setup.SetupError, "hard quota"):
                        setup.quota_valid("search", 250 * setup.GB, 100)

    def test_build_host_and_stale_device_plans_cannot_reach_storage_commands(self) -> None:
        with mock.patch.object(setup, "appliance", return_value=False), mock.patch.object(setup, "command") as command:
            with self.assertRaisesRegex(setup.SetupError, "never a build host"):
                setup.prepare_storage({})
            command.assert_not_called()
        state = mock.Mock()
        state.exists.return_value = False
        with (mock.patch.object(setup, "appliance", return_value=True),
              mock.patch.object(setup, "STATE", state),
              mock.patch.object(setup, "run_json", return_value={"signatures": []})):
            config = setup.configuration(request())
            snapshot = host()
            plan = setup.mapping(setup.preview(config, snapshot)["provisioning"], "Plan")
            snapshot["disks"][0]["diskseq"] = "8"
            payload = {"configuration": config, "preview_id": plan["preview_id"],
                       "confirmation": plan["confirmation_phrase"]}
            with (mock.patch.object(setup, "inventory", return_value=snapshot),
                  mock.patch.object(setup.os, "open", return_value=37) as opened,
                  mock.patch.object(setup.os, "close"),
                  mock.patch.object(setup.fcntl, "flock"),
                  mock.patch.object(setup, "command") as command):
                with self.assertRaisesRegex(setup.SetupError, "stale"):
                    setup.prepare_storage(payload)
                self.assertEqual(opened.call_count, 1)
                command.assert_not_called()

    def test_failed_preparation_is_journaled_and_cannot_be_repeated(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            (directory / "device").touch()
            fstab = directory / "fstab"
            fstab.write_text("# existing OS mounts\n")
            state = directory / "setup" / "storage.json"
            original_open = os.open

            def open_fixture(path, flags, mode=0o777):
                if path == "/dev/vdb":
                    path = directory / "device"
                elif path == "/run/atls-setup.lock":
                    path = directory / "lock"
                return original_open(path, flags, mode)

            def fail_pv(args, timeout=180):
                if args[0] == "/usr/sbin/vgs":
                    return ""
                if args[0] == "/usr/bin/podman":
                    return ""
                raise setup.SetupError("Injected physical-volume failure")

            with (mock.patch.object(setup, "STATE", state),
                  mock.patch.object(setup, "FSTAB", fstab),
                  mock.patch.object(setup, "DATA", directory / "data"),
                  mock.patch.object(setup, "appliance", return_value=True),
                  mock.patch.object(setup, "inventory", side_effect=host),
                  mock.patch.object(setup, "assert_disk_identity"),
                  mock.patch.object(setup, "run_json", return_value={"signatures": []}),
                  mock.patch.object(setup, "command", side_effect=fail_pv),
                  mock.patch.object(setup.os, "open", side_effect=open_fixture)):
                config = setup.configuration(request())
                plan = setup.mapping(setup.preview(config, host())["provisioning"], "Plan")
                payload = {"configuration": config, "preview_id": plan["preview_id"],
                           "confirmation": plan["confirmation_phrase"]}
                with self.assertRaisesRegex(setup.SetupError, "Injected"):
                    setup.prepare_storage(payload)
                record = json.loads(state.read_text())
                self.assertEqual(record["phase"], "failed")
                self.assertEqual(record["step"], "creating-physical-volume")
                self.assertEqual(fstab.read_text(), "# existing OS mounts\n")
                self.assertTrue(setup.storage_status()["recovery_required"])
                with self.assertRaisesRegex(setup.SetupError, "journal already exists"):
                    setup.prepare_storage(payload)

    def test_existing_partitions_filesystems_mounts_and_unsafe_devices_are_excluded(self) -> None:
        cases = [
            {"children": [{"type": "part", "children": [{"type": "lvm"}]}]},
            {"fstype": "xfs"}, {"mountpoints": ["/sysroot"]},
            {"mountpoints": ["[SWAP]"]}, {"ro": True}, {"rm": True},
        ]
        for changes in cases:
            with self.subTest(changes=changes):
                found = setup.disks_from_json({"blockdevices": [disk(**changes)]})
                current = host()
                current["disks"] = found
                with mock.patch.object(setup, "run_json") as command:
                    plan = setup.preview(setup.configuration(request()), current)
                self.assertFalse(plan["resource_checks_passed"])
                command.assert_not_called()
        with self.assertRaises(setup.SetupError):
            setup.disks_from_json({"blockdevices": [disk(ro=None)]})
        with self.assertRaises(setup.SetupError):
            setup.disks_from_json({"blockdevices": [disk(), disk()]})

    def test_capacity_limits_are_checked_at_exact_boundaries(self) -> None:
        expected_minimums = {
            "small": 1_021_299_547_136,
            "medium": 6_104_300_195_840,
            "large": 24_404_299_104_256,
        }
        for name, profile in setup.PROFILES.items():
            with self.subTest(profile=name):
                self.assertEqual(setup.minimum_raw_disk_bytes(profile), expected_minimums[name])

        config = setup.configuration(request())
        with mock.patch.object(setup, "run_json", return_value={"signatures": []}):
            minimum = setup.required_disk_bytes(config)
            pools = setup.budgets(config)
            self.assertEqual(minimum, sum(
                setup.volume_bytes(pools[name]) for name in ("search", "buffers", "future_archive")
            ) + pools["headroom"] + setup.GIB)
            valid = setup.preview(config, host(memory=15 * setup.GIB, size=minimum))
            self.assertTrue(valid["resource_checks_passed"])
            budgets = valid["storage_budget_bytes"]
            self.assertIsInstance(budgets, dict)
            self.assertEqual(sum(budgets.values()), 1000 * setup.GB)
            for insufficient in [
                host(cpu=3), host(memory=15 * setup.GIB - 1),
                host(free=20 * setup.GIB - 1), host(size=minimum - 1),
            ]:
                with self.subTest(host=insufficient):
                    self.assertFalse(setup.preview(config, insufficient)["resource_checks_passed"])
            self.assertFalse(setup.preview(
                setup.configuration(request(retention_days=13)), host(),
            )["resource_checks_passed"])
            self.assertTrue(setup.preview(
                setup.configuration(request(retention_days=11)), host(),
            )["resource_checks_passed"])
            self.assertFalse(setup.preview(
                setup.configuration(request(retention_days=12)), host(),
            )["resource_checks_passed"])

    def test_disk_signatures_are_checked_without_writes_and_fail_closed(self) -> None:
        config = setup.configuration(request())
        with mock.patch.object(setup, "run_json", return_value={"signatures": [{"type": "crypto_LUKS"}]}) as command:
            self.assertFalse(setup.preview(config, host())["resource_checks_passed"])
            command.assert_called_once_with([
                "/usr/sbin/wipefs", "--json", "--no-act", "--", "/dev/vdb",
            ])
        for result in [{}, {"signatures": None}]:
            with mock.patch.object(setup, "run_json", return_value=result):
                with self.assertRaises(setup.SetupError):
                    setup.preview(config, host())
        with mock.patch.object(setup, "run_json", side_effect=setup.SetupError("probe denied")):
            with self.assertRaisesRegex(setup.SetupError, "probe denied"):
                setup.preview(config, host())
        with mock.patch.object(setup, "run_json") as command:
            missing = setup.configuration(request(data_disk="/dev/no-longer-present"))
            self.assertFalse(setup.preview(missing, host())["resource_checks_passed"])
            command.assert_not_called()

    def test_listener_network_is_normalized_and_rechecked_against_live_inventory(self) -> None:
        config = setup.configuration(request(
            tcp514=True, ingest_address="192.0.2.10", trusted_ingest_cidr="198.51.100.27/24",
        ))
        self.assertEqual(config["trusted_ingest_cidr"], "198.51.100.0/24")
        with mock.patch.object(setup, "run_json", return_value={"signatures": []}):
            self.assertTrue(setup.preview(config, host())["resource_checks_passed"])
            config["ingest_address"] = "192.0.2.99"
            self.assertFalse(setup.preview(config, host())["resource_checks_passed"])
        for network in [
            "0.0.0.0/1", "128.0.0.0/1", "255.255.255.255/32",
            "::/0", "224.0.0.0/4", "127.0.0.0/8", "192.0.2.1",
        ]:
            with self.subTest(network=network):
                with self.assertRaises((setup.SetupError, ValueError)):
                    setup.configuration(request(
                        tcp514=True, ingest_address="192.0.2.10", trusted_ingest_cidr=network,
                    ))

    def test_optional_plaintext_listeners_accept_all_ipv4_senders(self) -> None:
        for tcp, udp in ((True, False), (False, True), (True, True)):
            config = setup.configuration(request(
                tcp514=tcp, udp514=udp, ingest_address="192.0.2.10", trusted_ingest_cidr="0.0.0.0/0",
            ))
            with mock.patch.object(setup, "run_json", return_value={"signatures": []}):
                plan = setup.preview(config, host())
            self.assertTrue(plan["resource_checks_passed"])
            self.assertEqual(config["trusted_ingest_cidr"], "0.0.0.0/0")
        with self.assertRaises(setup.SetupError):
            setup.configuration(request(trusted_ingest_cidr="0.0.0.0/0"))

    def test_invalid_configuration_cannot_smuggle_fields_or_coerce_types(self) -> None:
        for changes in [
            {"profile": "custom"}, {"retention_days": True}, {"retention_days": 7.5},
            {"retention_days": "7"}, {"retention_days": 0}, {"tcp514": 1},
            {"apply": True}, {"data_disk": "--all"}, {"ingest_address": "192.0.2.10"},
        ]:
            with self.subTest(changes=changes):
                with self.assertRaises(setup.SetupError):
                    setup.configuration(request(**changes))

    def test_cli_rejects_duplicate_oversized_and_unprivileged_requests_before_inventory(self) -> None:
        for payload, uid in [
            (b'{"profile":"small","profile":"large"}', 0),
            (b" " * 16385, 0), (json.dumps(request()).encode(), 1000),
        ]:
            stderr = io.StringIO()
            with (mock.patch("sys.argv", ["atls-setup", "preview"]),
                  mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(payload))),
                  mock.patch.object(setup.os, "geteuid", return_value=uid),
                  mock.patch.object(setup, "inventory") as inventory,
                  contextlib.redirect_stderr(stderr)):
                self.assertEqual(setup.main(), 2)
            self.assertIn("ATLS setup:", stderr.getvalue())
            inventory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
