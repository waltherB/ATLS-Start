import contextlib
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import fcntl
import io
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
from unittest import mock

from components.host import atls_dashboards, atls_setup


class DashboardsSecurityTests(unittest.TestCase):
    def test_default_pattern_is_created_and_verified(self) -> None:
        api = mock.Mock(side_effect=[
            {"settings": {}},
            {"total": 0, "saved_objects": []},
            {"fields": [{"name": "received_at", "type": "date"}]},
            {"id": "atls-logs-default"},
            {},
            {"settings": {"defaultIndex": {"userValue": "atls-logs-default"}}},
        ])
        atls_dashboards.provision_default_pattern(api)
        api.assert_any_call("POST", "/api/saved_objects/index-pattern/atls-logs-default", {
            "attributes": {"title": "atls-logs-*", "displayName": "ATLS Logs", "timeFieldName": "received_at",
                           "fields": '[{"name": "received_at", "type": "date"}]'},
        })
        api.assert_any_call("POST", "/api/opensearch-dashboards/settings", {
            "changes": {"defaultIndex": "atls-logs-default"},
        })

    def test_default_pattern_preserves_operator_choice_and_reuses_matching_pattern(self) -> None:
        api = mock.Mock(side_effect=[
            {"settings": {"defaultIndex": {"userValue": "operator-choice"}}},
            {"total": 0, "saved_objects": []},
            {"fields": [{"name": "received_at", "type": "date"}]},
            {"id": "atls-logs-default"},
        ])
        atls_dashboards.provision_default_pattern(api)
        api.assert_any_call("POST", "/api/saved_objects/index-pattern/atls-logs-default", {
            "attributes": {"title": "atls-logs-*", "displayName": "ATLS Logs", "timeFieldName": "received_at",
                           "fields": '[{"name": "received_at", "type": "date"}]'},
        })
        self.assertFalse(any(call.args[1] == "/api/opensearch-dashboards/settings" and call.args[0] == "POST"
                             for call in api.call_args_list))

        api = mock.Mock(side_effect=[
            {"settings": {}},
            {"total": 1, "saved_objects": [{"id": "existing", "attributes": {
                "title": "atls-logs-*", "timeFieldName": "received_at",
            }}]},
            {},
            {"settings": {"defaultIndex": {"userValue": "existing"}}},
        ])
        atls_dashboards.provision_default_pattern(api)
        self.assertFalse(any(call.args[1].startswith("/api/saved_objects/index-pattern/")
                             for call in api.call_args_list))
        api.assert_any_call("POST", "/api/opensearch-dashboards/settings", {
            "changes": {"defaultIndex": "existing"},
        })

    def test_default_pattern_requires_a_discovered_date_field(self) -> None:
        api = mock.Mock(side_effect=[
            {"settings": {}},
            {"total": 0, "saved_objects": []},
            {"fields": [{"name": "received_at", "type": "keyword"}]},
        ])
        with self.assertRaisesRegex(ValueError, "received_at date field"):
            atls_dashboards.provision_default_pattern(api)
        self.assertFalse(any(call.args[0] == "POST" for call in api.call_args_list))

    def test_log_views_preserve_existing_objects_and_reference_the_selected_pattern(self) -> None:
        api = mock.Mock(side_effect=[
            {"total": 1, "saved_objects": [{"id": "atls-cisco-events"}]},
            {"total": 0, "saved_objects": []},
            {}, {}, {}, {}, {}, {},
        ])
        atls_dashboards.provision_log_views(api, "operator-pattern")
        self.assertFalse(any(call.args[1] == "/api/saved_objects/search/atls-cisco-events"
                             for call in api.call_args_list))
        searches = [call.args[2] for call in api.call_args_list
                    if call.args[0] == "POST" and call.args[1].startswith("/api/saved_objects/search/")]
        self.assertEqual(len(searches), 5)
        self.assertTrue(all(item["references"][0]["id"] == "operator-pattern" for item in searches))
        dashboard = next(call.args[2] for call in api.call_args_list
                         if call.args[1] == "/api/saved_objects/dashboard/atls-log-overview")
        self.assertEqual(len(dashboard["references"]), 6)

    def test_bootstrap_failure_removes_temporary_security_resources(self) -> None:
        def security_api(method, resource, body):
            if method == "GET":
                return {"kibana_user": {"users": ["searchadmin", "searchanalyst"]}}
            if method == "PUT" and resource == atls_dashboards.BOOTSTRAP_MAPPING:
                raise ValueError("mapping failed")
            return {}

        api = mock.Mock(side_effect=security_api)
        with mock.patch.object(atls_dashboards, "require_absent"), \
                mock.patch.object(atls_dashboards.ssl, "create_default_context"):
            with self.assertRaisesRegex(ValueError, "mapping failed"):
                atls_dashboards.bootstrap_default(api, "127.0.0.1", "localhost", "/certificate")
        self.assertEqual([call.args[1] for call in api.call_args_list if call.args[0] == "DELETE"], [
            atls_dashboards.BOOTSTRAP_USER, atls_dashboards.BOOTSTRAP_MAPPING, atls_dashboards.BOOTSTRAP_ROLE,
        ])

    def test_bootstrap_login_failure_restores_user_mapping(self) -> None:
        users = ["searchadmin", "searchanalyst"]
        def security_api(method, resource, body):
            if resource.endswith("/kibana_user"):
                if method == "GET":
                    return {"kibana_user": {"users": list(users)}}
                users[:] = body["users"]
            return {}

        with mock.patch.object(atls_dashboards, "require_absent"), \
                mock.patch.object(atls_dashboards.ssl, "create_default_context"), \
                mock.patch.object(atls_dashboards.http.client.HTTPSConnection, "request",
                                  side_effect=OSError("connection failed")):
            with self.assertRaisesRegex(OSError, "connection failed"):
                atls_dashboards.bootstrap_default(security_api, "127.0.0.1", "localhost", "/certificate")
        self.assertEqual(users, ["searchadmin", "searchanalyst"])

    def test_management_endpoint_requires_a_single_restricted_cockpit_rule(self) -> None:
        xml = """<zone><rule family="ipv4"><source address="192.0.2.0/24"/>
        <destination address="192.0.2.10"/><port port="9090" protocol="tcp"/><accept/></rule></zone>"""
        self.assertEqual(atls_dashboards.management_endpoint(xml), ("192.0.2.10", "192.0.2.0/24"))
        self.assertIn('source address="192.0.2.0/24"',
                      atls_dashboards.firewall_rule("192.0.2.10", "192.0.2.0/24", 5601))
        for invalid in ("<zone/>", "<broken", xml.replace("<accept/>", "<drop/>"),
                        xml.replace("</zone>", xml[6:-7] + "</zone>")):
            with self.subTest(xml=invalid), self.assertRaises(ValueError):
                atls_dashboards.management_endpoint(invalid)

    def test_configuration_requires_valid_secrets_and_verifies_both_tls_connections(self) -> None:
        config = json.loads(atls_dashboards.configuration(
            "192.0.2.10", "logs.example.com", "a" * 64, "b" * 64,
        ))
        self.assertEqual(config["server.host"], "0.0.0.0")
        self.assertNotIn("server.publicBaseUrl", config)
        self.assertTrue(config["server.ssl.enabled"])
        self.assertTrue(config["opensearch_security.cookie.secure"])
        self.assertEqual(config["opensearch_security.cookie.password"], "b" * 64)
        self.assertEqual(config["opensearch.ssl.verificationMode"], "full")
        with self.assertRaises(ValueError):
            atls_dashboards.configuration("192.0.2.10", "logs.example.com", "invalid", "b" * 64)

    def test_public_hostname_requires_a_fully_qualified_dns_name(self) -> None:
        self.assertEqual(atls_dashboards.public_hostname("Logs.Example.com."), "logs.example.com")
        for value in ("localhost", "192.0.2.10", "bad hostname.example.com", "-bad.example.com"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                atls_dashboards.public_hostname(value)

    def test_customer_certificates_are_never_automatically_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            directory = Path(temporary)
            certificate_state = directory / "certificates.json"
            certificate_state.write_text(json.dumps({
                "schema_version": 1, "certificates": {"cockpit": {"source": "customer"}},
            }))
            dashboards_state = directory / "dashboards.json"
            dashboards_state.write_text(json.dumps({
                "schema_version": 2, "phase": "ready", "address": "192.0.2.10",
                "public_hostname": "logs.example.com", "certificate_source": "customer",
            }))
            stack.enter_context(mock.patch.object(atls_setup, "CERTIFICATES_STATE", certificate_state))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_STATE", dashboards_state))
            generator = stack.enter_context(mock.patch.object(atls_setup, "create_self_signed_certificate"))
            for service in ("cockpit", "dashboards"):
                with self.subTest(service=service), self.assertRaisesRegex(atls_setup.SetupError, "generated|customer"):
                    atls_setup.renew_one_certificate(service)
            generator.assert_not_called()

    def test_certificate_replacement_rejects_a_mismatched_private_key(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            certificate, key = Path(temporary) / "certificate", Path(temporary) / "key"
            certificate.write_text("-----BEGIN CERTIFICATE-----\ncert\n-----END CERTIFICATE-----\n")
            key.write_text("-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n")

            def execute(args, **kwargs):
                if "pubkey" in args:
                    return "certificate-public-key"
                if args[1] == "pkey":
                    return "different-public-key"
                return ""

            stack.enter_context(mock.patch.object(atls_setup, "command", side_effect=execute))
            with self.assertRaisesRegex(atls_setup.SetupError, "do not match"):
                atls_setup.validate_certificate_files(certificate, key)

    def test_certificate_validation_checks_ip_and_wildcard_dns_names(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            certificate, key = Path(temporary) / "certificate", Path(temporary) / "key"
            certificate.write_text("-----BEGIN CERTIFICATE-----\ncert\n-----END CERTIFICATE-----\n")
            key.write_text("-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n")

            def execute(args, **kwargs):
                if args[1] == "pkey" or "-pubkey" in args:
                    return "matching-public-key"
                if "-text" in args:
                    return ("X509v3 Subject Alternative Name:\n"
                            "    DNS:*.example.com, IP Address:192.0.2.10\n"
                            "X509v3 Subject Key Identifier:\n")
                if "-fingerprint" in args:
                    return "SHA256 Fingerprint=AA"
                if "-enddate" in args:
                    return "notAfter=Jan  1 00:00:00 2030 GMT"
                if "-startdate" in args:
                    return "notBefore=Jan  1 00:00:00 2020 GMT"
                return ""

            stack.enter_context(mock.patch.object(atls_setup, "command", side_effect=execute))
            details = atls_setup.validate_certificate_files(
                certificate, key, address="192.0.2.10", hostname="logs.example.com",
            )
            self.assertEqual(details["fingerprint"], "SHA256 Fingerprint=AA")
            with self.assertRaisesRegex(atls_setup.SetupError, "public hostname"):
                atls_setup.validate_certificate_files(
                    certificate, key, address="192.0.2.10", hostname="nested.logs.example.com",
                )

    def test_automatic_renewal_uses_an_exact_seven_day_threshold(self) -> None:
        now = datetime(2030, 1, 1, tzinfo=timezone.utc)

        class FixedDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return now if tz else now.replace(tzinfo=None)

        generated = {"configured": True, "source": "generated",
                     "expires_at": (now + timedelta(days=7, seconds=1)).isoformat()}
        unconfigured = {"configured": False, "source": "unknown"}
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(atls_setup, "datetime", FixedDateTime))
            stack.enter_context(mock.patch.object(atls_setup.os, "open", return_value=123))
            stack.enter_context(mock.patch.object(atls_setup.fcntl, "flock"))
            stack.enter_context(mock.patch.object(atls_setup.os, "close"))
            status = stack.enter_context(mock.patch.object(
                atls_setup, "certificates_status",
                side_effect=({"cockpit": generated, "dashboards": unconfigured},
                             {"cockpit": {**generated, "expires_at": (now + timedelta(days=7)).isoformat()},
                              "dashboards": unconfigured}),
            ))
            renew = stack.enter_context(mock.patch.object(atls_setup, "renew_one_certificate"))

            self.assertEqual(atls_setup.renew_certificates(), {
                "renewed": [], "skipped": ["cockpit", "dashboards"],
            })
            renew.assert_not_called()
            self.assertEqual(atls_setup.renew_certificates(), {
                "renewed": ["cockpit"], "skipped": ["dashboards"],
            })
            renew.assert_called_once_with("cockpit")
            self.assertEqual(status.call_count, 2)

    def test_automatic_renewal_waits_for_an_in_progress_setup(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            lock_path = Path(temporary) / "setup.lock"
            held_lock = stack.enter_context(lock_path.open("w"))
            fcntl.flock(held_lock, fcntl.LOCK_EX)
            original_open, original_flock = os.open, fcntl.flock
            attempted = threading.Event()

            def open_lock(path, flags, mode):
                return original_open(lock_path if path == "/run/atls-setup.lock" else path, flags, mode)

            def acquire_lock(fd, operation):
                attempted.set()
                return original_flock(fd, operation)

            stack.enter_context(mock.patch.object(atls_setup.os, "open", side_effect=open_lock))
            stack.enter_context(mock.patch.object(atls_setup.fcntl, "flock", side_effect=acquire_lock))
            status = stack.enter_context(mock.patch.object(
                atls_setup, "certificates_status",
                return_value={"cockpit": {"configured": False}, "dashboards": {"configured": False}},
            ))
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(atls_setup.renew_certificates)
                try:
                    self.assertTrue(attempted.wait(2))
                    with self.assertRaises(TimeoutError):
                        future.result(timeout=0.2)
                    status.assert_not_called()
                finally:
                    original_flock(held_lock, fcntl.LOCK_UN)
                self.assertEqual(future.result(timeout=2), {
                    "renewed": [], "skipped": ["cockpit", "dashboards"],
                })

    def test_certificate_bundle_cannot_include_a_private_key(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            certificate, key = Path(temporary) / "certificate", Path(temporary) / "key"
            private_key = "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----"
            certificate.write_text(
                "-----BEGIN CERTIFICATE-----\ncert\n-----END CERTIFICATE-----\n" + private_key,
            )
            key.write_text(private_key)
            command = stack.enter_context(mock.patch.object(atls_setup, "command"))
            with self.assertRaisesRegex(atls_setup.SetupError, "only one or more PEM certificates"):
                atls_setup.validate_certificate_files(certificate, key)
            command.assert_not_called()

    def test_existing_resources_are_never_replaced(self) -> None:
        for existing in (atls_dashboards.USER, *atls_dashboards.MAPPINGS):
            with self.subTest(existing=existing):
                calls = []

                def api(method, resource, body):
                    calls.append((method, resource, body))
                    if resource == existing:
                        return {}
                    raise urllib.error.HTTPError(resource, 404, "Not Found", {}, io.BytesIO())

                with self.assertRaisesRegex(ValueError, "already exists"):
                    atls_dashboards.provision_security(api, "a" * 64)
                self.assertTrue(all(call[0] == "GET" for call in calls))

    def test_unexpected_api_failure_stops_before_writing(self) -> None:
        def api(method, resource, body):
            self.assertEqual(method, "GET")
            raise urllib.error.HTTPError(resource, 503, "Unavailable", {}, io.BytesIO())

        with self.assertRaises(urllib.error.HTTPError):
            atls_dashboards.provision_security(api, "a" * 64)

    def test_success_adds_only_the_new_identity_and_verified_role_mappings(self) -> None:
        resources = {}
        calls = []

        def api(method, resource, body):
            calls.append((method, resource))
            if method == "PUT":
                resources[resource] = body
                return {"status": "CREATED"}
            if resource not in resources:
                raise urllib.error.HTTPError(resource, 404, "Not Found", {}, io.BytesIO())
            role = resource.rsplit("/", 1)[-1]
            return {role: resources[resource]}

        atls_dashboards.provision_security(api, "a" * 64)
        self.assertEqual(resources[atls_dashboards.USER], {"password": "a" * 64})
        for resource, users in atls_dashboards.MAPPINGS.items():
            self.assertEqual(resources[resource], {"users": list(users)})
        self.assertEqual(sum(method == "PUT" for method, _ in calls), 3)

    def test_invalid_credentials_do_not_call_the_api(self) -> None:
        def api(method, resource, body):
            self.fail("Invalid credentials must be rejected before any API request")

        with self.assertRaisesRegex(ValueError, "credential"):
            atls_dashboards.provision_security(api, "not-a-generated-secret")

    def test_firewall_preflight_rejects_broader_existing_access(self) -> None:
        xml = """<zone><rule family="ipv4"><source address="192.0.2.0/24"/>
        <destination address="192.0.2.10"/><port port="9090" protocol="tcp"/><accept/></rule></zone>"""
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            path = Path(temporary) / "public.xml"
            path.write_text(xml)
            stack.enter_context(mock.patch.object(atls_setup, "MANAGEMENT_ZONE", path))
            stack.enter_context(mock.patch.object(atls_setup, "inventory", return_value={"ingest_addresses": ["192.0.2.10"]}))
            stack.enter_context(mock.patch.object(atls_setup, "firewall_query", return_value=True))

            def execute(args):
                if "--get-default-zone" in args:
                    return "public\n"
                if "--get-active-zones" in args:
                    return "public (default)\n  interfaces: eth0\n"
                if "--list-services" in args:
                    return "dhcpv6-client\n"
                return ""

            command = stack.enter_context(mock.patch.object(atls_setup, "command", side_effect=execute))
            self.assertEqual(atls_setup.dashboards_endpoint(), ("192.0.2.10", "192.0.2.0/24"))

            def broadened(args):
                if "--list-rich-rules" in args:
                    return 'rule family="ipv4" port port="5500-5700" protocol="tcp" accept\n'
                return execute(args)

            command.side_effect = broadened
            with self.assertRaisesRegex(atls_setup.SetupError, "already exists"):
                atls_setup.dashboards_endpoint()

    def test_install_requires_the_reviewed_plan_and_journals_partial_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            directory = Path(temporary)
            original_open = os.open

            def open_fixture(path, flags, mode=0o777, **kwargs):
                return original_open(directory / "lock" if path == "/run/atls-setup.lock" else path,
                                     flags, mode, **kwargs)

            original_read_text = Path.read_text

            def read_fixture(path, *args, **kwargs):
                if path == Path("/proc/self/loginuid"):
                    return "1000"
                return original_read_text(path, *args, **kwargs)

            stack.enter_context(mock.patch.object(Path, "read_text", read_fixture))
            stack.enter_context(mock.patch.object(atls_setup.os, "open", side_effect=open_fixture))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_STATE", directory / "dashboards.json"))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_CERT", directory / "dashboards.crt"))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_KEY", directory / "dashboards.key"))
            stack.enter_context(mock.patch.object(atls_setup, "ETC", directory / "etc"))
            stack.enter_context(mock.patch.object(atls_setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(atls_setup, "dashboards_status", return_value={
                "installation_available": True, "address": "192.0.2.10", "trusted_cidr": "192.0.2.0/24",
            }))
            stack.enter_context(mock.patch.object(atls_dashboards, "check_security"))
            command = stack.enter_context(mock.patch.object(atls_setup, "command"))
            request = {"confirmation": "INSTALL PUBLIC DASHBOARDS", "address": "192.0.2.10",
                       "trusted_cidr": "192.0.2.0/24", "public_hostname": "logs.example.com"}
            with self.assertRaisesRegex(atls_setup.SetupError, "network changed"):
                atls_setup.install_dashboards({**request, "trusted_cidr": "0.0.0.0/0"})
            command.assert_not_called()

            def execute(args, **kwargs):
                if args[1:3] == ["secret", "ls"]:
                    return "atls-search-ca\n"
                if args[1] == "load":
                    raise atls_setup.SetupError("Offline Dashboards image is missing")
                return ""

            command.side_effect = execute
            with self.assertRaisesRegex(atls_setup.SetupError, "Offline Dashboards image"):
                atls_setup.install_dashboards(request)
            record = json.loads((directory / "dashboards.json").read_text())
            self.assertEqual(record["phase"], "failed")
            self.assertNotIn("password", json.dumps(record))
            self.assertFalse(any("atls-opensearch.service" in call.args[0] and "stop" in call.args[0]
                                 for call in command.call_args_list))
            self.assertFalse(any("--remove-rich-rule" in " ".join(call.args[0]) for call in command.call_args_list))
            with self.assertRaisesRegex(atls_setup.SetupError, "already exists"):
                atls_setup.install_dashboards(request)

    def test_boot_start_requires_complete_journal_and_both_firewall_rules(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            directory = Path(temporary)
            journal, certificate, etc = directory / "journal", directory / "certificate", directory / "etc"
            (etc / "dashboards").mkdir(parents=True)
            (etc / "dashboards" / "ready").touch()
            certificate.touch()
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_STATE", journal))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_CERT", certificate))
            stack.enter_context(mock.patch.object(atls_setup, "ETC", etc))
            stack.enter_context(mock.patch.object(atls_setup, "appliance", return_value=True))
            command = stack.enter_context(mock.patch.object(atls_setup, "command"))
            firewall = stack.enter_context(mock.patch.object(atls_setup, "firewall_query", return_value=True))
            status = stack.enter_context(mock.patch.object(atls_setup, "dashboards_status", return_value={"enabled": True}))
            record = {"schema_version": 1, "phase": "installing", "address": "192.0.2.10",
                      "trusted_cidr": "192.0.2.0/24", "fingerprint": "test"}
            for phase in ("installing", "failed"):
                record["phase"] = phase
                journal.write_text(json.dumps(record))
                with self.assertRaisesRegex(atls_setup.SetupError, "incomplete"):
                    atls_setup.start_dashboards()
            command.assert_not_called()
            firewall.assert_not_called()

            record["phase"] = "ready"
            journal.write_text(json.dumps(record))
            firewall.side_effect = (True, False)
            with self.assertRaisesRegex(atls_setup.SetupError, "firewall rules"):
                atls_setup.start_dashboards()
            command.assert_not_called()

            firewall.side_effect = None
            self.assertEqual(atls_setup.start_dashboards(), {"enabled": True})
            command.assert_called_once_with(["/usr/bin/systemctl", "start", "atls-dashboards.service"], timeout=180)
            status.assert_called_once_with()

    def test_public_dashboards_boot_requires_the_global_https_port(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            directory = Path(temporary)
            journal, certificate, etc = directory / "journal", directory / "certificate", directory / "etc"
            (etc / "dashboards").mkdir(parents=True)
            (etc / "dashboards" / "ready").touch()
            certificate.touch()
            journal.write_text(json.dumps({
                "schema_version": 2, "phase": "ready", "address": "192.0.2.10",
                "trusted_cidr": "192.0.2.0/24", "public_hostname": "logs.example.com",
                "fingerprint": "test", "certificate_source": "generated",
            }))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_STATE", journal))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_CERT", certificate))
            stack.enter_context(mock.patch.object(atls_setup, "ETC", etc))
            stack.enter_context(mock.patch.object(atls_setup, "appliance", return_value=True))
            command = stack.enter_context(mock.patch.object(atls_setup, "command"))
            firewall = stack.enter_context(mock.patch.object(atls_setup, "firewall_port_query", return_value=True))
            status = stack.enter_context(mock.patch.object(atls_setup, "dashboards_status", return_value={"enabled": True}))
            self.assertEqual(atls_setup.start_dashboards(), {"enabled": True})
            self.assertEqual(firewall.call_args_list, [
                mock.call(5601), mock.call(5601, permanent=True),
            ])
            command.assert_called_once_with(["/usr/bin/systemctl", "start", "atls-dashboards.service"], timeout=180)
            status.assert_called_once_with()

    def test_late_install_failure_removes_start_marker_and_only_its_firewall_rule(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            directory = Path(temporary)
            etc = directory / "etc"
            etc.mkdir()
            original_open = os.open
            original_temporary_directory = tempfile.TemporaryDirectory

            def open_fixture(path, flags, mode=0o777, **kwargs):
                return original_open(directory / "lock" if path == "/run/atls-setup.lock" else path,
                                     flags, mode, **kwargs)

            def temporary_fixture(*args, **kwargs):
                kwargs["dir"] = directory
                return original_temporary_directory(*args, **kwargs)

            original_read_text = Path.read_text

            def read_fixture(path, *args, **kwargs):
                if path == Path("/proc/self/loginuid"):
                    return "1000"
                return original_read_text(path, *args, **kwargs)

            stack.enter_context(mock.patch.object(Path, "read_text", read_fixture))
            def execute(args, **kwargs):
                if args[1:3] == ["secret", "ls"]:
                    return "atls-search-ca\n"
                if "--add-port=5601/tcp" in args and "--permanent" not in args:
                    raise atls_setup.SetupError("runtime firewall update failed")
                return "fingerprint"

            stack.enter_context(mock.patch.object(atls_setup.os, "open", side_effect=open_fixture))
            stack.enter_context(mock.patch.object(atls_setup.tempfile, "TemporaryDirectory", side_effect=temporary_fixture))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_STATE", directory / "journal"))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_CERT", directory / "certificate"))
            stack.enter_context(mock.patch.object(atls_setup, "DASHBOARDS_KEY", directory / "key"))
            stack.enter_context(mock.patch.object(atls_setup, "ETC", etc))
            stack.enter_context(mock.patch.object(atls_setup, "appliance", return_value=True))
            stack.enter_context(mock.patch.object(atls_setup, "dashboards_status", return_value={
                "installation_available": True, "address": "192.0.2.10", "trusted_cidr": "192.0.2.0/24",
            }))
            stack.enter_context(mock.patch.object(atls_setup, "create_self_signed_certificate", return_value=(
                "certificate", "private-key", {"fingerprint": "fingerprint", "expires_at": "2030-01-01T00:00:00+00:00"},
            )))
            stack.enter_context(mock.patch.object(atls_setup, "wait_dashboards"))
            stack.enter_context(mock.patch.object(atls_setup, "search_status", return_value={"enrichment_prepared": True}))
            stack.enter_context(mock.patch.object(atls_dashboards, "bootstrap_default"))
            stack.enter_context(mock.patch.object(atls_setup, "firewall_port_query", return_value=True))
            stack.enter_context(mock.patch.object(atls_dashboards, "check_security"))
            stack.enter_context(mock.patch.object(atls_dashboards, "provision_security"))
            command = stack.enter_context(mock.patch.object(atls_setup, "command", side_effect=execute))

            with self.assertRaisesRegex(atls_setup.SetupError, "runtime firewall update failed"):
                atls_setup.install_dashboards({
                    "confirmation": "INSTALL PUBLIC DASHBOARDS", "address": "192.0.2.10",
                    "trusted_cidr": "192.0.2.0/24", "public_hostname": "logs.example.com",
                })
            self.assertFalse((etc / "dashboards" / "ready").exists())
            self.assertEqual(json.loads((directory / "journal").read_text())["phase"], "failed")
            removals = [call.args[0] for call in command.call_args_list
                        if "--remove-port=5601/tcp" in call.args[0]]
            self.assertEqual(len(removals), 1)
            self.assertIn("--permanent", removals[0])
            self.assertFalse(any("atls-opensearch.service" in call.args[0] and "stop" in call.args[0]
                                 for call in command.call_args_list))
