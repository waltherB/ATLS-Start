import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from components.host import atls_network as network


ZONE = """<?xml version="1.0" encoding="utf-8"?>
<zone>
  <short>ATLS management</short>
  <service name="dhcpv6-client"/>
  <rule family="ipv4">
    <source address="192.0.2.0/24"/>
    <destination address="192.0.2.10"/>
    <port port="22" protocol="tcp"/><accept/>
  </rule>
  <rule family="ipv4">
    <source address="192.0.2.0/24"/>
    <destination address="192.0.2.10"/>
    <port port="9090" protocol="tcp"/><accept/>
  </rule>
</zone>
"""
UUID = "e4cbb751-97f8-33b5-b742-bfa8838d553e"


class NetworkTests(unittest.TestCase):
    def test_console_check_accepts_sudo_pty_but_rejects_ssh_pty(self) -> None:
        for parent_terminal, expected in (("/dev/ttyAMA0", True), ("/dev/ttyS0", True),
                                          ("/dev/pts/1", False)):
            with self.subTest(parent_terminal=parent_terminal):
                def link(path):
                    return {"/proc/100/fd/0": "/dev/pts/0", "/proc/99/fd/0": parent_terminal}[path]

                with (mock.patch.object(network.os, "isatty", return_value=True),
                      mock.patch.object(network.os, "getpid", return_value=100),
                      mock.patch.object(network.os, "readlink", side_effect=link),
                      mock.patch.object(network.Path, "read_text", return_value="100 (sudo) S 99 0") as read):
                    if not expected:
                        read.side_effect = ["100 (sudo) S 99 0", "99 (sshd) S 1 0"]
                    self.assertEqual(network.local_console(), expected)

    def test_address_validation(self) -> None:
        self.assertEqual(network.validated_settings("192.0.2.20/24", "192.0.2.1",
                                                   ["192.0.2.53"], None)[0], "192.0.2.20/24")
        for address, gateway in (("192.0.2.0/24", "192.0.2.1"),
                                 ("127.0.0.1/24", "127.0.0.2"),
                                 ("192.0.2.20/24", "198.51.100.1")):
            with self.subTest(address=address), self.assertRaises((ValueError, network.setup.SetupError)):
                network.validated_settings(address, gateway, ["192.0.2.53"], None)

    def test_multiple_interface_addresses_are_not_removed(self) -> None:
        interfaces = [{"ifname": "ens192", "addr_info": [
            {"local": "192.0.2.10", "scope": "global"},
            {"local": "192.0.2.11", "scope": "global"},
        ]}]
        with (mock.patch.object(network.setup, "run_json", return_value=interfaces),
              mock.patch.object(network.setup, "command") as command):
            with self.assertRaisesRegex(network.setup.SetupError, "additional global IPv4"):
                network.network_profile("192.0.2.10")
            command.assert_not_called()

    def exercise_change(self, fail_reload: bool = False) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            paths = {
                "MANAGEMENT_ZONE": root / "public.xml",
                "COCKPIT_CERT": root / "cockpit.cert",
                "COCKPIT_KEY": root / "cockpit.key",
                "CERTIFICATES_STATE": root / "certificates.json",
                "RUNTIME_STATE": root / "runtime.json",
                "DASHBOARDS_STATE": root / "dashboards.json",
                "SYSLOG_TLS_STATE": root / "syslog-tls.json",
            }
            for name, path in paths.items():
                stack.enter_context(mock.patch.object(network.setup, name, path))
            ssh, listen, issue, journal = (root / name for name in
                                           ("sshd.conf", "listen.conf", "issue", "journal"))
            for name, path in (("SSH_CONFIG", ssh), ("COCKPIT_LISTEN", listen),
                               ("ISSUE", issue), ("JOURNAL", journal)):
                stack.enter_context(mock.patch.object(network, name, path))
            paths["MANAGEMENT_ZONE"].write_text(ZONE)
            paths["COCKPIT_CERT"].write_text("old certificate")
            paths["COCKPIT_KEY"].write_text("old private key")
            paths["CERTIFICATES_STATE"].write_text(json.dumps({
                "schema_version": 1, "certificates": {
                    "cockpit": {"source": "generated", "address": "192.0.2.10"},
                },
            }))
            ssh.write_text("ListenAddress 127.0.0.1\nListenAddress ::1\nListenAddress 192.0.2.10\n")
            listen.write_text("[Container]\nExec=/container/label-run --address 192.0.2.10 --port 9090\n")
            issue.write_text("ATLS development: https://192.0.2.10:9090/\n")
            originals = {path: path.read_text() for path in
                         (paths["MANAGEMENT_ZONE"], paths["COCKPIT_CERT"], paths["COCKPIT_KEY"],
                          paths["CERTIFICATES_STATE"], ssh, listen, issue)}
            commands = []
            failed = False

            def command(args, timeout=180):
                nonlocal failed
                commands.append(args)
                if args[:4] == [network.NMCLI, "-g", "GENERAL.CON-UUID", "device"]:
                    return UUID + "\n"
                if args[:3] == [network.NMCLI, "-g", "connection.type"]:
                    return "802-3-ethernet\n"
                if args[:3] == [network.NMCLI, "-g", "ipv4.routes"]:
                    return ""
                if args[:3] == [network.NMCLI, "--escape", "no"]:
                    return {"ipv4.method": "auto", "ipv4.addresses": "", "ipv4.gateway": "",
                            "ipv4.dns": "", "ipv4.ignore-auto-dns": "no",
                            "ipv4.never-default": "no", "connection.autoconnect": "yes"}[args[4]]
                if args == ["/usr/sbin/ss", "-H", "-ltn"]:
                    return "LISTEN 0 128 192.0.2.20:22 0.0.0.0:*\nLISTEN 0 128 192.0.2.20:9090 0.0.0.0:*\n"
                if args == ["/usr/bin/firewall-cmd", "--reload"] and fail_reload and not failed:
                    failed = True
                    raise network.setup.SetupError("reload failed")
                return ""

            def write_certs(cert, key):
                paths["COCKPIT_CERT"].write_text(cert)
                paths["COCKPIT_KEY"].write_text(key)

            def save_source(service, source, details, *, address):
                paths["CERTIFICATES_STATE"].write_text(json.dumps({"address": address}))

            stack.enter_context(mock.patch.object(network.setup, "command", side_effect=command))
            stack.enter_context(mock.patch.object(network.setup, "run_json", side_effect=[
                [{"ifname": "ens192", "addr_info": [{"local": "192.0.2.10"}]}],
                [{"ifname": "ens192", "addr_info": [{"local": "192.0.2.20", "prefixlen": 24}]}],
            ]))
            stack.enter_context(mock.patch.object(network.setup, "validate_certificate_files"))
            stack.enter_context(mock.patch.object(network.setup, "create_self_signed_certificate",
                                                  return_value=("new certificate", "new key", {"fingerprint": "new"})))
            stack.enter_context(mock.patch.object(network.setup, "write_cockpit_material", side_effect=write_certs))
            stack.enter_context(mock.patch.object(network.setup, "save_certificate_source", side_effect=save_source))

            if fail_reload:
                with self.assertRaisesRegex(network.setup.SetupError, "rolled back"):
                    network.change("192.0.2.20/24", "192.0.2.1", ["192.0.2.53"], None)
                for path, content in originals.items():
                    self.assertEqual(path.read_text(), content)
                modify = [args for args in commands if args[:3] == [network.NMCLI, "connection", "modify"]]
                self.assertEqual(len(modify), 2)
                self.assertEqual(modify[-1][modify[-1].index("ipv4.method") + 1], "auto")
            else:
                self.assertEqual(network.change("192.0.2.20/24", "192.0.2.1", ["192.0.2.53"],
                                                "198.51.100.0/24"), "new")
                self.assertEqual(paths["MANAGEMENT_ZONE"].read_text().count('destination address="192.0.2.20"'), 2)
                self.assertEqual(paths["MANAGEMENT_ZONE"].read_text().count('source address="198.51.100.0/24"'), 2)
                self.assertIn("ListenAddress 192.0.2.20", ssh.read_text())
                self.assertIn("--address 192.0.2.20", listen.read_text())
                self.assertIn("https://192.0.2.20:9090/", issue.read_text())
                self.assertEqual(paths["COCKPIT_CERT"].read_text(), "new certificate")
                self.assertEqual(json.loads(paths["CERTIFICATES_STATE"].read_text())["address"], "192.0.2.20")
            self.assertFalse(journal.exists())

    def test_change_updates_network_and_management_configuration(self) -> None:
        self.exercise_change()

    def test_failure_restores_profile_and_management_files(self) -> None:
        self.exercise_change(fail_reload=True)

    def test_mismatched_firewall_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "public.xml"
            path.write_text(ZONE.replace('destination address="192.0.2.10"',
                                         'destination address="192.0.2.11"', 1))
            with mock.patch.object(network.setup, "MANAGEMENT_ZONE", path):
                with self.assertRaisesRegex(network.setup.SetupError, "do not match"):
                    network.management_files("192.0.2.10", "192.0.2.20", None)

    def test_unexpected_firewall_service_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "public.xml"
            path.write_text(ZONE.replace("</zone>", '<service name="ssh"/>\n</zone>'))
            with mock.patch.object(network.setup, "MANAGEMENT_ZONE", path):
                with self.assertRaisesRegex(network.setup.SetupError, "unexpected rules or services"):
                    network.management_files("192.0.2.10", "192.0.2.20", None)

    def test_existing_all_ipv4_management_network_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            zone, ssh, listen, issue = (root / name for name in ("zone", "ssh", "listen", "issue"))
            zone.write_text(ZONE.replace("192.0.2.0/24", "0.0.0.0/0"))
            ssh.write_text("ListenAddress 192.0.2.10\n")
            listen.write_text("[Container]\nExec=/container/label-run --address 192.0.2.10 --port 9090\n")
            issue.write_text("https://192.0.2.10:9090/")
            stack.enter_context(mock.patch.object(network.setup, "MANAGEMENT_ZONE", zone))
            for name, path in (("SSH_CONFIG", ssh), ("COCKPIT_LISTEN", listen), ("ISSUE", issue)):
                stack.enter_context(mock.patch.object(network, name, path))
            files, cidr = network.management_files("192.0.2.10", "192.0.2.20", None)
            self.assertEqual(cidr, "0.0.0.0/0")
            self.assertEqual(files[zone].count('<source address="0.0.0.0/0"/>'), 2)

    def test_confirmation_warns_if_existing_management_network_is_unrestricted(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            zone = Path(work) / "zone"
            zone.write_text(ZONE.replace("192.0.2.0/24", "0.0.0.0/0"))
            stack.enter_context(mock.patch.object(network.setup, "MANAGEMENT_ZONE", zone))
            stack.enter_context(mock.patch.object(network.sys, "argv", [
                "atls-network", "--address", "192.0.2.20/24", "--gateway", "192.0.2.1",
                "--dns", "192.0.2.53",
            ]))
            stack.enter_context(mock.patch.object(network.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(network, "local_console", return_value=True))
            stack.enter_context(mock.patch.object(network.setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(network.os, "open", return_value=123))
            stack.enter_context(mock.patch.object(network.os, "close"))
            stack.enter_context(mock.patch.object(network.fcntl, "flock"))
            stack.enter_context(mock.patch("builtins.input", return_value="CANCEL"))
            change = stack.enter_context(mock.patch.object(network, "change"))
            stdout = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            self.assertEqual(network.main(), 1)
            self.assertIn("Trusted management network: 0.0.0.0/0", stdout.getvalue())
            self.assertIn("Warning:", stdout.getvalue())
            change.assert_not_called()

    def test_existing_logging_configuration_is_refused_before_changes(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            runtime = root / "runtime.json"
            runtime.write_text("{}")
            with (mock.patch.object(network, "JOURNAL", root / "journal"),
                  mock.patch.object(network.setup, "RUNTIME_STATE", runtime),
                  mock.patch.object(network.setup, "command") as command):
                with self.assertRaisesRegex(network.setup.SetupError, "not supported"):
                    network.change("192.0.2.20/24", "192.0.2.1", ["192.0.2.53"], None)
                command.assert_not_called()

    def test_customer_certificate_is_never_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            for name in ("RUNTIME_STATE", "DASHBOARDS_STATE", "SYSLOG_TLS_STATE", "SYSLOG_TLS_OVERRIDE"):
                stack.enter_context(mock.patch.object(network.setup, name, root / name))
            stack.enter_context(mock.patch.object(network.setup, "ETC", root / "etc"))
            stack.enter_context(mock.patch.object(network, "JOURNAL", root / "journal"))
            stack.enter_context(mock.patch.object(network.setup, "certificate_state", return_value={
                "certificates": {"cockpit": {"source": "customer", "address": "192.0.2.10"}},
            }))
            command = stack.enter_context(mock.patch.object(network.setup, "command"))
            with self.assertRaisesRegex(network.setup.SetupError, "generated Cockpit certificate"):
                network.change("192.0.2.20/24", "192.0.2.1", ["192.0.2.53"], None)
            command.assert_not_called()

    def test_invalid_recovery_journal_does_not_restore_files(self) -> None:
        with mock.patch.object(network.setup, "atomic_write") as write:
            with self.assertRaisesRegex(network.setup.SetupError, "Invalid network recovery"):
                network.restore({"uuid": UUID, "network": {}, "files": {}})
            write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
