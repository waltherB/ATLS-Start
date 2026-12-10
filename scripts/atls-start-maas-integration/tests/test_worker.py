import importlib.util
import json
import os
import pathlib
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("worker", ROOT / "atls_maas_worker.py")
worker = importlib.util.module_from_spec(spec)
assert spec.loader
sys.modules[spec.name] = worker
spec.loader.exec_module(worker)

installer_spec = importlib.util.spec_from_file_location("installer", ROOT / "install-atls-start.py")
installer = importlib.util.module_from_spec(installer_spec)
assert installer_spec.loader
sys.modules[installer_spec.name] = installer
installer_spec.loader.exec_module(installer)


class State:
    os_updates = []
    maas_requests = []
    security_updates = []
    template = {
        "index_templates": [{
            "name": "blackbox-demo",
            "index_template": {
                "index_patterns": ["blackbox-demo-*"],
                "template": {"mappings": {"properties": {"event_id": {"type": "keyword"}}}},
            },
        }]
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def reply(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")

    def do_GET(self):
        if self.path == "/":
            return self.reply(200, {"cluster_name": "test", "version": {"number": "2.19.0"}})
        if self.path == "/_index_template/blackbox-demo":
            return self.reply(200, State.template)
        if self.path == "/_index_template":
            return self.reply(200, State.template)
        if self.path.startswith("/_cat/indices"):
            return self.reply(200, [{"index": "blackbox-demo-2026.12.09", "docs.count": "1", "store.size": "1kb", "status": "open"}])
        return self.reply(404, {"error": "not found"})

    def do_PUT(self):
        body = self.read_json()
        if self.path == "/_index_template/blackbox-demo":
            State.template = {"index_templates": [{"name": "blackbox-demo", "index_template": body}]}
            return self.reply(200, {"acknowledged": True})
        if self.path == "/blackbox-demo-*/_mapping":
            return self.reply(200, {"acknowledged": True})
        if self.path.startswith("/_plugins/_security/api/"):
            State.security_updates.append((self.path, body))
            return self.reply(200, {"status": "OK"})
        return self.reply(404, {"error": "not found"})

    def do_POST(self):
        body = self.read_json()
        if self.path == "/blackbox-demo-*/_search":
            return self.reply(200, {"hits": {"hits": [{
                "_index": "blackbox-demo-2026.12.09", "_id": "evt-1", "_seq_no": 4,
                "_primary_term": 1, "_source": {"event_id": "evt-1", "received_at": "2026-12-09T12:00:00Z", "severity": "err", "message": "login failed from 192.0.2.10"},
            }]}})
        if "/_update/" in self.path:
            State.os_updates.append(body)
            return self.reply(200, {"result": "updated"})
        if self.path == "/v1/chat/completions":
            State.maas_requests.append(body)
            result = {
                "scenario_id": "cisco_syslog_triage", "classification": "suspicious",
                "severity": "high", "confidence": 0.83,
                "summary": "Repeated failed administrative login was observed.",
                "observables": ["192.0.2.10"],
                "recommended_next_actions": ["Verify the account and source IP."],
                "missing_context": ["Authentication history"],
                "safety_note": "Advisory result; no automatic action.",
            }
            return self.reply(200, {
                "choices": [{"message": {"content": json.dumps(result)}}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 80, "total_tokens": 200},
            })
        return self.reply(404, {"error": "not found"})


class Server:
    def __enter__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        return self

    def __exit__(self, *args):
        self.httpd.shutdown()
        self.thread.join()
        self.httpd.server_close()


class Tests(unittest.TestCase):
    def setUp(self):
        State.os_updates = []
        State.maas_requests = []
        State.security_updates = []

    def env(self, url):
        return {
            "OPENSEARCH_URL": url,
            "OPENSEARCH_INDEX_PATTERN": "blackbox-demo-*",
            "OPENSEARCH_INDEX_TEMPLATE": "blackbox-demo",
            "MAAS_ENDPOINT": url + "/v1/chat/completions",
            "MAAS_API_KEY": "test-secret",
            "MAAS_MODEL": "Qwen 3.6",
            "MAAS_MAX_RETRIES": "0",
        }

    def test_redaction(self):
        value = worker.redact({"message": "snmp-server community public RO", "api_key": "abc"})
        self.assertNotIn("public", value["message"])
        self.assertEqual(value["api_key"], "[REDACTED]")

    def test_validate_result_rejects_extra_fields(self):
        with self.assertRaises(worker.ValidationError):
            worker.validate_result({"scenario_id": "x", "extra": True}, "x")

    def test_bootstrap_and_one_batch(self):
        with Server() as server, patch.dict(os.environ, self.env(server.url), clear=True):
            cfg = worker.Settings.from_env()
            opensearch = worker.OpenSearch(cfg)
            opensearch.bootstrap_mapping()
            self.assertIn("ai", State.template["index_templates"][0]["index_template"]["template"]["mappings"]["properties"])
            rc = worker.Worker(cfg).run(once=True)
            self.assertEqual(rc, 0)
            self.assertEqual(len(State.maas_requests), 1)
            self.assertEqual(len(State.os_updates), 2)  # claim + final enrichment
            self.assertEqual(State.os_updates[-1]["doc"]["ai"]["processing_status"], "complete")
            self.assertEqual(State.os_updates[-1]["doc"]["ai"]["total_tokens"], 200)
            request_text = json.dumps(State.maas_requests[0])
            self.assertNotIn("test-secret", request_text)

    def test_atls_start_discovery_and_security_configuration(self):
        with Server() as server:
            http = worker.JsonHttpClient("test", 5, verify_tls=False)
            found = installer.discover(http, server.url)
            self.assertEqual(found["indices"][0]["index"], "blackbox-demo-2026.12.09")
            selected = installer.select_template(found, "blackbox-demo-*", None)
            self.assertEqual(selected, "blackbox-demo")
            installer.configure_security(http, server.url, "blackbox-demo-*", "generated-password")
            self.assertEqual(len(State.security_updates), 3)
            role_body = State.security_updates[0][1]
            self.assertEqual(role_body["index_permissions"][0]["index_patterns"], ["blackbox-demo-*"])
            self.assertNotIn("generated-password", json.dumps(role_body))


if __name__ == "__main__":
    unittest.main()
