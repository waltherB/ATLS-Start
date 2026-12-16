#!/usr/bin/python3
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

if __package__:
    from . import atls_archive, atls_dashboards, atls_search, atls_setup as setup
else:
    import atls_archive
    import atls_dashboards
    import atls_search
    import atls_setup as setup


STATE = Path("/var/lib/atls/health/status.json")
MAX_AGE = 300
METRICS_URL = "http://127.0.0.1:9598/metrics"
CHECK_ERRORS = (setup.SetupError, atls_archive.ArchiveError, ValueError, OSError,
                urllib.error.URLError, TimeoutError)
METRIC_LINE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([0-9.eE+-]+)(?:\s+\d+)?$')
LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')


def read_state() -> dict:
    if not STATE.exists():
        return {}
    state = json.loads(STATE.read_text())
    if (not isinstance(state, dict) or state.get("schema_version") != 1 or
            not isinstance(state.get("incidents"), list) or not isinstance(state.get("samples"), dict) or
            not isinstance(state.get("recent"), dict)):
        raise ValueError("Invalid health collector state")
    return state


def status() -> dict:
    state = read_state()
    if not state:
        return {"available": False, "reason": "The health collector has not produced a report."}
    checked = state.get("checked_at")
    if type(checked) is not int or checked > time.time() + 60 or time.time() - checked > MAX_AGE:
        return {"available": False, "reason": "The health collector report is stale. Check atls-health.timer and atls-health.service.",
                "last_checked_at": checked, "incidents": state.get("incidents", [])}
    return {"available": True, **state}


def metrics() -> list[tuple[str, dict[str, str], float]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(METRICS_URL, timeout=5) as response:
        body = response.read(4_000_001)
    if len(body) > 4_000_000:
        raise ValueError("Vector metrics response is too large")
    result = []
    for line in body.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        match = METRIC_LINE.fullmatch(line)
        if not match:
            continue
        value = float(match[3])
        if math.isfinite(value):
            result.append((match[1], dict(LABEL.findall(match[2] or "")), value))
    if not any(name == "vector_component_sent_events_total" for name, _, _ in result):
        raise ValueError("Vector metrics are incomplete")
    return result


class Collector:
    def __init__(self, previous: dict, now: int):
        self.previous = previous
        self.now = now
        self.current: dict[str, dict] = {}
        self.failed: set[str] = set()
        self.unverified: set[str] = set()
        self.samples = previous.get("samples", {})
        self.recent = previous.get("recent", {})
        self.pending_retention = previous.get("pending_retention", {})
        if (not isinstance(self.samples, dict) or not isinstance(self.recent, dict) or
                not isinstance(self.pending_retention, dict)):
            raise ValueError("Invalid health collector samples")
        self.phase = "unconfigured"

    def alert(self, key: str, severity: str, title: str, detail: str, action: str) -> None:
        self.current[key] = {"id": key, "severity": severity, "title": title,
                             "detail": detail, "action": action}

    def capacity_severity(self, key: str, percent: float) -> str | None:
        old = next((item for item in self.previous.get("incidents", [])
                    if isinstance(item, dict) and item.get("id") == key and item.get("recovered_at") is None), {})
        if percent >= 80 or old.get("severity") == "critical" and percent >= 75:
            return "critical"
        if percent >= 70 or old and percent >= 65:
            return "warning"
        return None

    def check(self, group: str, operation) -> None:
        try:
            operation()
        except CHECK_ERRORS as error:
            self.failed.add(group)
            if group == "runtime":
                self.failed.update(("storage", "search", "ingest", "archive"))
            self.alert(f"{group}.unavailable", "critical", f"{group.capitalize()} check unavailable",
                       str(error), "Inspect the health collector journal and the affected service.")

    def service(self, name: str) -> str:
        value = setup.command(["/usr/bin/systemctl", "show", f"atls-{name}.service",
                               "--property=ActiveState", "--value"], timeout=10).strip()
        if not value:
            raise ValueError(f"No systemd status for {name}")
        return value

    def check_management(self) -> None:
        if not (setup.ETC / "console-enrolled").exists():
            return
        address, _ = atls_dashboards.management_endpoint(setup.MANAGEMENT_ZONE.read_text())
        interfaces = setup.network_inventory()
        if not any(
            interface["up"] is True and any(
                item["family"] == 4 and item["scope"] == "global" and item["ready"] is True and
                str(ipaddress.ip_interface(item["address"]).ip) == address
                for item in interface["addresses"]
            )
            for interface in interfaces
        ):
            self.alert("management.address", "critical", "Management address is unavailable",
                       f"The enrolled management address {address} is not assigned to an active interface.",
                       "Use the VM console to inspect DHCP and management network recovery.")

    def check_runtime(self) -> None:
        if not setup.RUNTIME_STATE.exists():
            if (setup.ETC / "runtime-ready").exists() or (setup.ETC / "enrolled").exists():
                raise ValueError("Runtime configuration exists without its journal")
            return
        record = setup.runtime_record()
        self.phase = str(record.get("phase", "unknown"))
        if self.phase not in ("ready", "preservation"):
            self.failed.update(("storage", "search", "ingest", "archive"))
            if self.phase == "activating":
                updated = record.get("updated_at")
                if type(updated) is int and self.now - updated < 900:
                    return
            self.alert("runtime.incomplete", "critical", "Logging requires recovery",
                       str(record.get("error") or self.phase),
                       "Inspect runtime status before attempting recovery.")
            return
        config = setup.configuration(record.get("configuration"))
        if self.phase == "preservation":
            self.alert("runtime.paused", "critical", "Ingest paused by disk guardrail",
                       "TCP senders are disconnected and UDP messages may be lost.",
                       "Free space safely and check disk guardrail status; ingest resumes below 75%.")
        self.check("storage", lambda: self.check_storage(config))
        self.check("search", lambda: self.check_search())
        archive = setup.archive_service_record()
        if archive and archive.get("phase") == "installing":
            self.failed.update(("ingest", "archive"))
            updated = archive.get("updated_at")
            stuck = type(updated) is not int or self.now - updated >= 900
            self.alert("archive.installing", "critical" if stuck else "warning",
                       "Archive installation is in progress" if not stuck else "Archive installation may be stuck",
                       "Ingest is stopped while the archive is being installed.",
                       "Check archive installation status before attempting recovery.")
            return
        if setup.listener_endpoints(config):
            self.check("ingest", lambda: self.check_ingest(config, record))
        if archive is not None:
            self.check("archive", self.check_archive)

    def check_storage(self, config: setup.Configuration) -> None:
        for name, percent in setup.usage_percent(config).items():
            severity = self.capacity_severity(f"storage.{name}", percent)
            if severity:
                self.alert(f"storage.{name}", severity,
                           f"{name.capitalize()} storage is filling", f"Usage is {percent:.1f}%.",
                           "Inspect storage and retention; the guardrail pauses ingest at 90%.")

    def check_search(self) -> None:
        state = self.service("opensearch")
        if state != "active":
            self.alert("search.service", "critical", "OpenSearch is not running", f"Systemd reports {state}.",
                       "Inspect atls-opensearch.service and storage.")
            self.failed.add("search")
            return
        installed = setup.mapping(
            atls_search.api(setup.SEARCH, "GET", "_plugins/_ism/policies/atls-retention"), "Retention policy")
        policy = setup.mapping(installed.get("policy"), "Installed retention policy")
        expected = setup.mapping(json.loads((setup.SEARCH / "retention-policy.json").read_text()).get("policy"),
                                 "Prepared retention policy")
        if policy.get("states") != expected.get("states"):
            self.alert("search.retention-policy", "critical", "Log retention policy has changed",
                       "The installed retention policy does not match the prepared configuration.",
                       "Inspect the installed policy and reconcile it with the approved retention plan.")
        result = setup.mapping(atls_search.api(setup.SEARCH, "GET", "_plugins/_ism/explain/atls-logs-*?size=1000"),
                               "Retention status")
        entries = [(name, value) for name, value in result.items() if name.startswith("atls-logs-")]
        if not entries:
            raise ValueError("No log indexes returned by the retention check")
        total = result.get("total_managed_indices")
        if len(entries) >= 1000 or type(total) is int and total > len(entries):
            raise ValueError("Retention check did not cover all managed log indexes")
        pending = {}
        for name, value in entries:
            item = setup.mapping(value, "Index retention")
            if item.get("policy_id") != "atls-retention":
                since = self.pending_retention.get(name, self.now)
                if type(since) is not int:
                    raise ValueError("Invalid pending retention timestamp")
                pending[name] = since
                if self.now - since >= 900:
                    self.alert(f"search.retention-unmanaged.{name}", "critical", "Log index has no expected retention policy",
                               f"{name} has not reported the expected policy for at least 15 minutes.",
                               "Inspect the index's ISM status and policy assignment.")
            action = item.get("action")
            if isinstance(action, dict) and action.get("failed") is True:
                self.alert(f"search.retention.{name}", "critical", "Log retention or rollover failed",
                           f"Index {name} has a failed ISM action.",
                           "Inspect the index's ISM status and resolve the failure.")
            if item.get("enabled") is False:
                self.alert(f"search.retention-disabled.{name}", "warning", "Log retention is disabled",
                           f"ISM is disabled for {name}.", "Inspect the index's ISM policy.")
        self.pending_retention = pending

    def check_archive(self) -> None:
        state = self.service("archive")
        if state != "active":
            self.alert("archive.service", "critical", "Local archive is not running", f"Systemd reports {state}.",
                       "Inspect atls-archive.service and archive storage.")
            return
        setup.archive_status()

    def check_ingest(self, config: setup.Configuration, record: dict) -> None:
        state = self.service("vector")
        if state != "active":
            if self.phase != "preservation":
                self.alert("ingest.service", "critical", "Ingest is not running", f"Vector is {state}.",
                           "Inspect atls-vector.service and the configured listeners.")
            self.failed.add("ingest")
            return
        endpoints = setup.listener_endpoints(config)
        additional, bindings = setup.additional_listener_state(record)
        bound_names = {item["name"] for item in bindings}
        for item in additional:
            if item["name"] not in bound_names:
                self.alert(f'ingest.listener-waiting.{item["name"]}', "warning",
                           "Additional listener is waiting for an address",
                           f'{item["name"]} has no ready global IPv{item["family"]} address on {item["interface"]}.',
                           "Check the interface and its address configuration.")
        for address, port, protocol in endpoints:
            addresses = setup.command(["/usr/sbin/ss", "--no-header", "--listening", "--numeric",
                                       f"--{protocol}"], timeout=10).split()
            if setup.listener_socket_address(address, port) not in addresses:
                duplicate = sum(1 for _, candidate_port, candidate_protocol in endpoints
                                if (candidate_port, candidate_protocol) == (port, protocol)) > 1
                suffix = f".{address}" if duplicate else ""
                self.alert(f"ingest.listener.{protocol}.{port}{suffix}", "critical", f"{protocol.upper()} {port} listener is not bound",
                           f"The configured syslog listener on {address} is not present.",
                           "Inspect Vector logs and the ingest address.")
        files = setup.mapping(record.get("files"), "Runtime manifest")
        if "vector/health-metrics.yaml" not in files:
            raise ValueError("This installation does not have Vector health metrics configured")
        invocation = setup.command(["/usr/bin/systemctl", "show", "atls-vector.service",
                                    "--property=InvocationID", "--value"], timeout=10).strip()
        if not invocation:
            raise ValueError("Vector invocation identity is unavailable")
        archive = setup.archive_service_record()
        expected = ("search", "archive") if archive and archive.get("phase") == "ready" else ("search",)
        self.check_vector_metrics(metrics(), invocation, expected)

    def check_vector_metrics(self, values: list[tuple[str, dict[str, str], float]], invocation: str,
                             expected: tuple[str, ...] = ("search",)) -> None:
        previous = self.samples if self.samples.get("invocation") == invocation else {}
        old = previous.get("counters", {})
        if not isinstance(old, dict):
            raise ValueError("Invalid previous Vector counters")
        previous_buffers = previous.get("buffers", {})
        if not isinstance(previous_buffers, dict):
            raise ValueError("Invalid previous Vector buffer samples")
        counters: dict[str, float] = {}
        buffers: dict[str, dict[str, float]] = {}
        buffer_samples: dict[str, dict[str, float | int]] = {}
        for name, labels, value in values:
            component = labels.get("component_id", "")
            if component in expected and name in ("vector_buffer_size_bytes", "vector_buffer_max_size_bytes"):
                buffers.setdefault(component, {})[name] = value
            kind = ""
            if name == "atls_unparsed_events_total":
                kind = "unparsed"
            elif name == "vector_component_errors_total" and component in ("search", "archive"):
                kind = f"{component}-errors"
            elif name == "vector_component_errors_total" and (
                    component in ("syslog_tcp", "syslog_udp", "syslog_tls") or component.startswith("extra_")):
                kind = f"{component}-receiver-errors"
            elif name == "vector_component_discarded_events_total" and component not in ("atls_health_metrics", "atls_internal_metrics"):
                kind = f"{component or 'unknown'}-discarded"
            if kind:
                counters[kind] = counters.get(kind, 0) + value
        for component in expected:
            values_by_name = buffers.get(component, {})
            size = values_by_name.get("vector_buffer_size_bytes")
            maximum = values_by_name.get("vector_buffer_max_size_bytes")
            if size is None or maximum is None or maximum <= 0:
                self.unverified.update((f"ingest.buffer.{component}", f"ingest.growth.{component}"))
                self.alert(f"ingest.buffer-unknown.{component}", "warning",
                           f"{component.capitalize()} queue usage unavailable",
                           "Vector has not reported both buffer usage and capacity.",
                           "Check Vector metrics; usage may appear after the first event.")
                continue
            percent = size * 100 / maximum
            previous_buffer = previous_buffers.get(component, {})
            if not isinstance(previous_buffer, dict):
                raise ValueError("Invalid previous Vector buffer sample")
            previous_percent = previous_buffer.get("percent", percent)
            growth = previous_buffer.get("growth", 0)
            if not isinstance(previous_percent, (int, float)) or type(growth) is not int:
                raise ValueError("Invalid previous Vector buffer growth")
            growth = growth + 1 if percent >= 10 and percent - previous_percent >= 0.1 else 0
            buffer_samples[component] = {"percent": percent, "growth": growth}
            if growth >= 3:
                self.alert(f"ingest.growth.{component}", "warning", f"{component.capitalize()} queue is growing",
                           f"Queue usage rose for {growth} consecutive checks and is now {percent:.1f}%.",
                           "Inspect destination health and delivery throughput.")
            severity = self.capacity_severity(f"ingest.buffer.{component}", percent)
            if severity:
                self.alert(f"ingest.buffer.{component}", severity,
                           f"{component.capitalize()} queue is filling", f"Buffer is {percent:.1f}% full.",
                           "Inspect destination health and delivery errors before the buffer fills.")
        for key, value in counters.items():
            before = old.get(key, 0)
            if not isinstance(before, (int, float)):
                raise ValueError("Invalid previous Vector counter")
            if value > before or value < before and value > 0:
                self.recent[key] = self.now
        self.samples = {"invocation": invocation, "counters": counters, "buffers": buffer_samples}
        for key, timestamp in list(self.recent.items()):
            if type(timestamp) is not int or self.now - timestamp > 300:
                del self.recent[key]
                continue
            if key == "unparsed":
                self.alert("ingest.unparsed", "warning", "Unparsed syslog received",
                           "Vector received messages it could not parse in the last five minutes; their original payload is retained.",
                           "Inspect the unparsed saved search and sender formats.")
            elif key.endswith("-receiver-errors"):
                receiver = key.removesuffix("-receiver-errors")
                self.alert(f"ingest.{key}", "warning", "Syslog receiver errors",
                           f"{receiver} reported errors in the last five minutes; some messages may have been rejected.",
                           "Inspect Vector logs and sender framing.")
            elif key.endswith("-errors"):
                destination = key.removesuffix("-errors")
                self.alert(f"ingest.{key}", "warning", f"{destination.capitalize()} delivery errors",
                           "Vector reported delivery errors in the last five minutes. Some errors may be retried.",
                           "Inspect Vector and destination logs and queue usage.")
            elif key.endswith("-discarded"):
                self.alert(f"ingest.{key}", "critical", "Vector discarded events",
                           f"Component {key.removesuffix('-discarded')} reported discarded events in the last five minutes.",
                           "Inspect Vector logs and sender framing; determine the affected records.")

    def check_certificates(self) -> None:
        files: list[tuple[str, Path, bool]] = []
        if setup.COCKPIT_CERT.exists():
            entries = setup.mapping(setup.certificate_state()["certificates"], "Certificate entries")
            source = setup.mapping(entries.get("cockpit", {}), "Cockpit certificate").get("source")
            files.append(("cockpit", setup.COCKPIT_CERT, source == "generated"))
        elif (setup.ETC / "console-enrolled").exists():
            self.alert("certificates.cockpit", "critical", "Cockpit certificate is missing",
                       "The enrolled appliance has no Cockpit certificate.",
                       "Inspect Cockpit certificate configuration and restore a valid certificate.")
        if setup.DASHBOARDS_STATE.exists():
            record = setup.mapping(json.loads(setup.DASHBOARDS_STATE.read_text()), "Dashboards journal")
            if record.get("phase") == "ready":
                files.append(("dashboards", setup.DASHBOARDS_CERT, record.get("certificate_source") == "generated"))
        if setup.SEARCH_STATE.exists():
            record = setup.mapping(json.loads(setup.SEARCH_STATE.read_text()), "Search journal")
            if record.get("phase") == "prepared":
                files.extend((f"search-{name}", setup.SEARCH / "tls" / f"{name}.crt", False)
                             for name in ("ca", "node", "admin", "vector"))
        if setup.ARCHIVE_SERVICE_STATE.exists():
            record = setup.archive_service_record()
            if record and record.get("phase") == "ready":
                files.append(("archive", setup.ARCHIVE_PRIVATE / "certificate.pem", False))
        tls = setup.syslog_tls_record()
        if tls and tls.get("phase") == "ready":
            files.extend((f"syslog-{name}", setup.SYSLOG_TLS_PRIVATE / filename, False)
                         for name, filename in (("server", "server.crt"), ("client-ca", "syslog-ca.crt")))
        for name, path, generated in files:
            try:
                days = setup.certificate_details(path)["days_remaining"]
                if not isinstance(days, int):
                    raise ValueError("Invalid certificate expiry")
                warning, critical = (3, 1) if generated else (30, 7)
                if days <= warning:
                    self.alert(f"certificates.{name}", "critical" if days <= critical else "warning",
                               f"{name.capitalize()} certificate is expiring", f"{days} days remaining.",
                               "Check renewal or replace the certificate before expiry.")
            except CHECK_ERRORS as error:
                self.alert(f"certificates.{name}", "critical", f"{name.capitalize()} certificate check failed",
                           str(error), "Inspect the certificate and renewal configuration.")

    def finish(self) -> dict:
        previous = {item["id"]: item for item in self.previous.get("incidents", [])
                    if isinstance(item, dict) and isinstance(item.get("id"), str)}
        for key, old in previous.items():
            if (old.get("recovered_at") is None and key not in self.current and
                    (key.split(".", 1)[0] in self.failed or key in self.unverified)):
                self.current[key] = old
        result = []
        for key, incident in self.current.items():
            old = previous.get(key, {})
            incident["first_seen"] = old.get("first_seen", self.now) if old.get("recovered_at") is None else self.now
            incident["last_seen"] = self.now
            incident["recovered_at"] = None
            result.append(incident)
            if not old or old.get("recovered_at") is not None or old.get("severity") != incident["severity"]:
                print(f"ATLS health: {incident['severity']}: {incident['title']}", file=sys.stderr)
        for key, old in previous.items():
            if key not in self.current:
                if old.get("recovered_at") is None:
                    old["recovered_at"] = self.now
                    print(f"ATLS health: recovered: {old.get('title', key)}", file=sys.stderr)
                result.append(old)
        active = [item for item in result if item.get("recovered_at") is None]
        recovered = sorted((item for item in result if item.get("recovered_at") is not None),
                           key=lambda item: item["recovered_at"], reverse=True)[:100]
        return {"schema_version": 1, "checked_at": self.now, "phase": self.phase,
                "incidents": active + recovered, "samples": self.samples, "recent": self.recent,
                "pending_retention": self.pending_retention}


def collect() -> dict:
    collector = Collector(read_state(), int(time.time()))
    collector.check("management", collector.check_management)
    collector.check("runtime", collector.check_runtime)
    collector.check("certificates", collector.check_certificates)
    state = collector.finish()
    STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    setup.atomic_write(STATE, json.dumps(state, sort_keys=True, indent=2) + "\n")
    return state


def main() -> int:
    try:
        if os.geteuid() != 0:
            raise ValueError("Administrative access is required for health monitoring")
        if sys.argv[1:] == ["collect"]:
            response = collect()
        elif sys.argv[1:] == ["status"]:
            response = status()
        else:
            raise ValueError("Usage: atls-health collect|status")
        print(json.dumps(response))
        return 0
    except CHECK_ERRORS as error:
        print(f"ATLS health: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
