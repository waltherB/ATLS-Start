#!/usr/bin/python3
import ipaddress
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import uuid
import urllib.error
import urllib.request
import socket
from datetime import datetime, timezone
from dataclasses import asdict, dataclass
from typing import TypedDict

if __package__:
    from . import atls_archive, atls_dashboards, atls_forensics, atls_listeners, atls_platform, atls_search
else:
    import atls_archive
    import atls_dashboards
    import atls_forensics
    import atls_listeners
    import atls_platform
    import atls_search


GIB = 1024**3
GB = 1000**3
EXTENT = 4 * 1024**2
STATE = Path("/var/lib/atls/setup/storage.json")
ARCHIVE_STATE = Path("/var/lib/atls/setup/archive-storage.json")
ARCHIVE_SERVICE_STATE = Path("/var/lib/atls/setup/archive-service.json")
ARCHIVE_PRIVATE = Path("/var/lib/atls/setup/archive")
ARCHIVE_VECTOR_OVERRIDE = Path("/etc/containers/systemd/atls-vector.container.d/50-atls-archive.conf")
FSTAB = Path("/etc/fstab")
DATA = Path("/var/lib/atls/data")
VG = "atls_data"
SEARCH_STATE = Path("/var/lib/atls/setup/search.json")
SEARCH = Path("/var/lib/atls/setup/search")
SEARCH_ASSETS = Path("/usr/share/atls/opensearch")
RUNTIME_STATE = Path("/var/lib/atls/setup/runtime.json")
DASHBOARDS_STATE = Path("/var/lib/atls/setup/dashboards.json")
DASHBOARDS_CERT = Path("/var/lib/atls/setup/dashboards.crt")
DASHBOARDS_KEY = Path("/var/lib/atls/setup/dashboards.key")
CERTIFICATES_STATE = Path("/var/lib/atls/setup/certificates.json")
FORENSIC_DESTINATION = Path("/var/lib/atls/setup/forensic-destination.json")
COCKPIT_CERT = Path("/etc/atls/cockpit/ws-certs.d/50-atls.cert")
COCKPIT_KEY = Path("/etc/atls/cockpit/ws-certs.d/50-atls.key")
MANAGEMENT_ZONE = Path("/etc/firewalld/zones/public.xml")
NETWORK_CHANGE_JOURNAL = Path("/var/lib/atls/network-change.json")
NETWORK_INTERFACE_JOURNAL = Path("/var/lib/atls/setup/interface-change.json")
LEGACY_NETWORK_INTERFACE_JOURNAL = Path("/run/atls/interface-change.json")
ETC = Path("/etc/atls")
VECTOR_ASSETS = Path("/usr/share/atls/vector")
SYSLOG_TLS_STATE = Path("/var/lib/atls/setup/syslog-tls.json")
SYSLOG_TLS_PRIVATE = Path("/var/lib/atls/setup/syslog-tls")
SYSLOG_TLS_OVERRIDE = Path("/etc/containers/systemd/atls-vector.container.d/40-atls-syslog-tls.conf")
SYSLOG_TLS_SECRETS = {
    "atls-syslog-ca": "syslog-ca.crt",
    "atls-syslog-server-cert": "server.crt",
    "atls-syslog-server-key": "server.key",
}
IMAGES = {
    name: atls_platform.IMAGE_IDS[atls_platform.architecture()][name]
    for name in ("opensearch", "vector")
}
SECRETS = {
    "atls-search-ca": "ca.crt", "atls-search-node-cert": "node.crt",
    "atls-search-node-key": "node.key", "atls-vector-cert": "vector.crt",
    "atls-vector-key": "vector.key",
}
DASHBOARDS_IMAGE = atls_platform.IMAGE_IDS[atls_platform.architecture()]["dashboards"]
ARCHIVE_IMAGE = atls_platform.IMAGE_IDS[atls_platform.architecture()]["rustfs"]
ARCHIVE_BUCKET = "atls-operational"
ARCHIVE_ENDPOINT = "https://127.0.0.1:9000"
ARCHIVE_SECRETS = {
    "atls-archive-root-access": "access-key", "atls-archive-root-secret": "secret-key",
    "atls-archive-cert": "certificate.pem", "atls-archive-key": "private-key.pem",
    "atls-archive-writer": "writer-credentials",
}
DASHBOARDS_SECRETS = ("atls-dashboards-config", "atls-dashboards-cert", "atls-dashboards-key")
CERTIFICATE_VALID_DAYS = 30
CERTIFICATE_RENEW_BEFORE = 7 * 24 * 60 * 60


class SetupError(Exception):
    pass


def require_network_recovery_complete() -> None:
    if NETWORK_CHANGE_JOURNAL.exists():
        raise SetupError("An unfinished management network change requires atls-network --rollback from the VM console")


def interface_change_pending() -> bool:
    return NETWORK_INTERFACE_JOURNAL.exists() or LEGACY_NETWORK_INTERFACE_JOURNAL.exists()


@dataclass(frozen=True)
class Profile:
    cpu_count: int
    memory_gib: int
    retention_days: int
    raw_gb_day: int
    search_gb: int
    archive_gb: int
    buffer_gb: int
    reserve_gb: int


PROFILES = {
    "small": Profile(4, 16, 7, 10, 250, 500, 100, 150),
    "medium": Profile(8, 32, 14, 50, 2000, 2500, 500, 1000),
    "large": Profile(16, 64, 14, 200, 8000, 10000, 2000, 4000),
}


class Disk(TypedDict):
    path: str
    size_bytes: int
    serial: str
    blockers: list[str]
    major_minor: str
    diskseq: str


class Inventory(TypedDict):
    cpu_count: int
    memory_bytes: int
    os_free_bytes: int
    disks: list[Disk]
    ingest_addresses: list[str]
    boot_id: str


class Configuration(TypedDict):
    profile: str
    data_disk: str
    retention_days: int
    tcp514: bool
    udp514: bool
    ingest_address: str
    trusted_ingest_cidr: str


def mapping(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise SetupError(f"{label} must be a JSON object")
    return {key: item for key, item in value.items()}


def run_json(args: list[str]) -> object:
    return json.loads(command(args, timeout=15))


def command(args: list[str], timeout: int = 180) -> str:
    try:
        result = subprocess.run(
            args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            check=True, timeout=timeout, env={**os.environ, "LC_ALL": "C"},
        )
    except subprocess.CalledProcessError as error:
        raise SetupError(f"{args[0]} failed: {error.stderr.strip()}") from error
    except subprocess.TimeoutExpired as error:
        raise SetupError(f"{args[0]} timed out") from error
    return result.stdout


def disks_from_json(value: object) -> list[Disk]:
    disks: list[Disk] = []

    def walk(nodes: object) -> None:
        if not isinstance(nodes, list):
            raise SetupError("lsblk returned an invalid device list")
        for value in nodes:
            node = mapping(value, "Block device")
            if not isinstance(node.get("type"), str):
                raise SetupError("lsblk returned an unknown device type")
            children = node.get("children", [])
            if not isinstance(children, list):
                raise SetupError("lsblk returned invalid child devices")
            if node.get("type") == "disk":
                path, size, serial = node.get("path"), node.get("size"), node.get("serial")
                major_minor = node.get("maj:min")
                mountpoints = node.get("mountpoints")
                if (not isinstance(path, str) or not path.startswith("/dev/") or
                        type(size) is not int or size <= 0 or
                        not isinstance(node.get("ro"), bool) or
                        not isinstance(node.get("rm"), bool) or
                        not isinstance(mountpoints, list) or
                        not all(point is None or isinstance(point, str) for point in mountpoints) or
                        "fstype" not in node or
                        not (node["fstype"] is None or isinstance(node["fstype"], str)) or
                        not isinstance(major_minor, str) or not re.fullmatch(r"[0-9]+:[0-9]+", major_minor) or
                        not (serial is None or isinstance(serial, str))):
                    raise SetupError("lsblk returned incomplete disk metadata")
                blockers = []
                if node["ro"]:
                    blockers.append("Disk is read-only")
                if node["rm"]:
                    blockers.append("Disk is removable")
                if children:
                    blockers.append("Disk contains partitions or mapped devices")
                if node.get("fstype"):
                    blockers.append("Disk contains a filesystem or storage signature")
                if any(point is not None for point in mountpoints):
                    blockers.append("Disk is mounted or in use as swap")
                disks.append(Disk(
                    path=path, size_bytes=size, serial=serial or "", blockers=blockers,
                    major_minor=major_minor, diskseq="",
                ))
            walk(children)

    walk(mapping(value, "lsblk output").get("blockdevices"))
    paths = [disk["path"] for disk in disks]
    if len(set(paths)) != len(paths):
        raise SetupError("Ambiguous duplicate disks in lsblk output")
    return disks


def inventory() -> Inventory:
    disks = disks_from_json(run_json([
        "/usr/bin/lsblk", "--json", "--tree", "--bytes",
        "--output", "PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS,RO,RM,SERIAL,MAJ:MIN",
    ]))
    for disk in disks:
        disk["diskseq"] = Path(f"/sys/dev/block/{disk['major_minor']}/diskseq").read_text().strip()
        if not disk["diskseq"].isdigit():
            raise SetupError("Could not establish disk generation identity")
    addresses = []
    interfaces = run_json(["/usr/sbin/ip", "-json", "-4", "address", "show", "up"])
    if not isinstance(interfaces, list):
        raise SetupError("ip returned an invalid interface list")
    for value in interfaces:
        interface = mapping(value, "Interface")
        entries = interface.get("addr_info")
        if not isinstance(entries, list):
            raise SetupError("ip returned incomplete interface metadata")
        for value in entries:
            address = mapping(value, "Interface address")
            if address.get("scope") == "global":
                local = address.get("local")
                if not isinstance(local, str):
                    raise SetupError("ip returned an invalid IPv4 address")
                ip = ipaddress.IPv4Address(local)
                if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                    addresses.append(str(ip))
    memory = re.search(r"^MemTotal:\s+([0-9]+)\s+kB$", Path("/proc/meminfo").read_text(), re.M)
    cpu_count = os.cpu_count()
    if memory is None or cpu_count is None:
        raise SetupError("Could not determine host CPU or memory capacity")
    space = os.statvfs("/var")
    return Inventory(
        cpu_count=cpu_count, memory_bytes=int(memory[1]) * 1024,
        os_free_bytes=space.f_bavail * space.f_frsize,
        disks=disks, ingest_addresses=sorted(set(addresses)),
        boot_id=str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip())),
    )


def network_inventory() -> list[dict[str, object]]:
    interfaces = run_json(["/usr/sbin/ip", "-json", "address", "show"])
    if not isinstance(interfaces, list):
        raise SetupError("ip returned an invalid interface list")
    result = []
    for value in interfaces:
        interface = mapping(value, "Interface")
        name, flags, entries = interface.get("ifname"), interface.get("flags"), interface.get("addr_info")
        if (not isinstance(name, str) or not name or not isinstance(flags, list) or
                not all(isinstance(flag, str) for flag in flags) or not isinstance(entries, list)):
            raise SetupError("ip returned incomplete interface metadata")
        if "LOOPBACK" in flags:
            continue
        addresses = []
        for value in entries:
            entry = mapping(value, "Interface address")
            family = entry.get("family")
            if family not in ("inet", "inet6"):
                continue
            address, prefix, scope = entry.get("local"), entry.get("prefixlen"), entry.get("scope")
            address_flags = entry.get("flags", [])
            if not isinstance(address, str) or type(prefix) is not int or not isinstance(scope, str):
                raise SetupError("ip returned incomplete interface address metadata")
            if not isinstance(address_flags, list) or not all(isinstance(flag, str) for flag in address_flags):
                raise SetupError("ip returned invalid interface address flags")
            parsed = ipaddress.ip_interface(f"{address}/{prefix}")
            if parsed.version != (4 if family == "inet" else 6):
                raise SetupError("ip returned an inconsistent interface address family")
            flags_lower = {flag.lower() for flag in address_flags}
            ready = not ({"tentative", "dadfailed"} & flags_lower or
                         entry.get("tentative") is True or entry.get("dadfailed") is True)
            addresses.append({"address": str(parsed), "family": parsed.version, "scope": scope, "ready": ready})
        result.append({"name": name, "up": "UP" in flags, "addresses": addresses})
    return sorted(result, key=lambda item: str(item["name"]))


def ingest_network(address: object, cidr: object) -> tuple[str, str]:
    if not isinstance(address, str) or not isinstance(cidr, str):
        raise SetupError("Ingest address and trusted network must be strings")
    ip = ipaddress.IPv4Address(address)
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        raise SetupError("Ingest must bind an assigned, non-loopback unicast IPv4 address")
    if "/" not in cidr:
        raise SetupError("Trusted ingest network must include an IPv4 CIDR prefix")
    network = ipaddress.IPv4Network(cidr, strict=False)
    if network.prefixlen != 0 and any(network.overlaps(ipaddress.IPv4Network(reserved)) for reserved in
                                     ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3")):
        raise SetupError("Select all IPv4 senders or a valid legacy unicast sender network")
    return str(ip), str(network)


def configuration(value: object) -> Configuration:
    request = mapping(value, "Configuration")
    if set(request) != set(Configuration.__annotations__):
        raise SetupError("Configuration has missing or unknown fields")
    profile, disk = request["profile"], request["data_disk"]
    retention = request["retention_days"]
    if not isinstance(profile, str) or profile not in PROFILES:
        raise SetupError("Select a supported sizing profile")
    if not isinstance(disk, str) or not disk.startswith("/dev/"):
        raise SetupError("Select a dedicated data disk")
    if type(retention) is not int or not 1 <= retention <= 3650:
        raise SetupError("Retention must be a whole number from 1 to 3650 days")
    tcp, udp = request["tcp514"], request["udp514"]
    if not isinstance(tcp, bool) or not isinstance(udp, bool):
        raise SetupError("Listener choices must be booleans")
    address, cidr = request["ingest_address"], request["trusted_ingest_cidr"]
    if not isinstance(address, str) or not isinstance(cidr, str):
        raise SetupError("Ingest address and trusted network must be strings")
    if tcp or udp:
        address, cidr = ingest_network(address, cidr)
    elif address or cidr:
        raise SetupError("Leave ingest address and network empty when all listeners are disabled")
    return Configuration(
        profile=profile, data_disk=disk, retention_days=retention, tcp514=tcp,
        udp514=udp, ingest_address=address, trusted_ingest_cidr=cidr,
    )


def budgets(config: Configuration) -> dict[str, int]:
    profile = PROFILES[config["profile"]]
    return {
        "search": profile.search_gb * GB, "future_archive": profile.archive_gb * GB,
        "buffers": profile.buffer_gb * GB, "headroom": profile.reserve_gb * GB,
    }


def volume_bytes(budget: int) -> int:
    required = budget + budget // 50 + GIB
    return ((required + EXTENT - 1) // EXTENT) * EXTENT


def minimum_raw_disk_bytes(profile: Profile) -> int:
    return (volume_bytes(profile.search_gb * GB) + volume_bytes(profile.buffer_gb * GB) +
            volume_bytes(profile.archive_gb * GB) + profile.reserve_gb * GB + GIB)


def retention_bytes(config: Configuration) -> int:
    return PROFILES[config["profile"]].raw_gb_day * GB * (config["retention_days"] + 1) * 2


def required_disk_bytes(config: Configuration) -> int:
    return minimum_raw_disk_bytes(PROFILES[config["profile"]])


def appliance() -> bool:
    return Path("/run/ostree-booted").exists() and Path("/etc/atls/console-enrolled").is_file()


def preview(config: Configuration, host: Inventory) -> dict[str, object]:
    profile = PROFILES[config["profile"]]
    blockers = []
    if host["cpu_count"] < profile.cpu_count:
        blockers.append(f"Profile requires at least {profile.cpu_count} vCPUs")
    # MemTotal excludes firmware/kernel reservations; allow 1 GiB of configured RAM.
    if host["memory_bytes"] < (profile.memory_gib - 1) * GIB:
        blockers.append(f"Profile requires {profile.memory_gib} GiB configured RAM")
    if host["os_free_bytes"] < 20 * GIB:
        blockers.append("At least 20 GiB must remain free on the OS /var filesystem")
    pools = budgets(config)
    disk = next((disk for disk in host["disks"] if disk["path"] == config["data_disk"]), None)
    if disk is None:
        blockers.append("Selected data disk is no longer present")
    else:
        blockers.extend(disk["blockers"])
        if disk["size_bytes"] < required_disk_bytes(config):
            blockers.append(f"Raw data disk needs at least {required_disk_bytes(config)} bytes, including formatting overhead")
        if not disk["diskseq"]:
            blockers.append("Disk generation identity is unavailable")
        if not disk["blockers"]:
            signatures = mapping(run_json([
                "/usr/sbin/wipefs", "--json", "--no-act", "--", disk["path"],
            ]), "Disk signatures").get("signatures")
            if not isinstance(signatures, list):
                raise SetupError("Could not verify disk signatures")
            if signatures:
                blockers.append("Disk has existing storage signatures; it will not be used")
    if retention_bytes(config) > pools["search"]:
        blockers.append("Search budget cannot cover retention plus one active-index day at the profile rate and 2x sizing estimate")
    if (config["tcp514"] or config["udp514"]) and config["ingest_address"] not in host["ingest_addresses"]:
        blockers.append("Selected ingest address is not currently assigned to an active interface")
    digest = hashlib.sha256(json.dumps(
        {"configuration": config, "disk": disk, "boot_id": host["boot_id"]},
        sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()
    return {
        "schema_version": 1, "mode": "preview-only", "configuration": config,
        "resource_checks_passed": not blockers, "blockers": blockers,
        "storage_budget_bytes": pools,
        "selected_disk": disk,
        "required_disk_bytes": required_disk_bytes(config),
        "provisioning": {
            "available": not blockers and appliance() and not STATE.exists(),
            "preview_id": digest,
            "confirmation_phrase": f"ERASE {config['data_disk']} {digest[:12]}",
        },
        "guardrails_percent": {"warning": 70, "critical": 80, "pause_optional": 85,
                               "preservation": 90, "resume_below": 75},
        "not_applied": [
            "No disk is formatted, partitioned, mounted, or written",
            "Budgets are proposed allocations, not enforced quotas",
            "No configuration is saved and no services or firewall ports are enabled",
            "TLS ingest listeners are unavailable; search credentials require separate preparation",
            "Disk preparation and application activation require separate explicit confirmations",
        ],
    }


def atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    temporary = ""
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as output:
            temporary = output.name
            os.fchmod(output.fileno(), mode)
            output.write(text)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        temporary = ""
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary:
            os.unlink(temporary)


def certificate_state() -> dict[str, object]:
    if not CERTIFICATES_STATE.exists():
        return {"schema_version": 1, "certificates": {}}
    state = mapping(json.loads(CERTIFICATES_STATE.read_text()), "Certificate journal")
    certificates = mapping(state.get("certificates"), "Certificate entries")
    if state.get("schema_version") != 1:
        raise SetupError("Unsupported certificate journal version")
    return {"schema_version": 1, "certificates": certificates}


def save_certificate_state(state: dict[str, object]) -> None:
    CERTIFICATES_STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write(CERTIFICATES_STATE, json.dumps(state, sort_keys=True, indent=2) + "\n")


def certificate_details(certificate: Path) -> dict[str, object]:
    fingerprint = command([
        "/usr/bin/openssl", "x509", "-in", str(certificate), "-noout", "-fingerprint", "-sha256",
    ]).strip()
    end_date = command([
        "/usr/bin/openssl", "x509", "-in", str(certificate), "-noout", "-enddate",
    ]).strip()
    if not end_date.startswith("notAfter="):
        raise SetupError("OpenSSL returned an invalid certificate expiry")
    try:
        expires = datetime.strptime(end_date.removeprefix("notAfter="), "%b %d %H:%M:%S %Y %Z")
        start_date = command([
            "/usr/bin/openssl", "x509", "-in", str(certificate), "-noout", "-startdate",
        ]).strip()
        if not start_date.startswith("notBefore="):
            raise ValueError("invalid certificate start date")
        starts = datetime.strptime(start_date.removeprefix("notBefore="), "%b %d %H:%M:%S %Y %Z")
    except ValueError as error:
        raise SetupError("OpenSSL returned an invalid certificate expiry") from error
    now = datetime.now(timezone.utc)
    if starts.replace(tzinfo=timezone.utc) > now:
        raise SetupError("Certificate is not valid yet")
    expires = expires.replace(tzinfo=timezone.utc)
    return {
        "fingerprint": fingerprint,
        "expires_at": expires.isoformat(),
        "days_remaining": int((expires - datetime.now(timezone.utc)).total_seconds() // 86400),
    }


def certificate_names(certificate: Path) -> tuple[set[str], set[str]]:
    details = command(["/usr/bin/openssl", "x509", "-in", str(certificate), "-noout", "-text"])
    lines = details.splitlines()
    for index, line in enumerate(lines):
        if "X509v3 Subject Alternative Name:" not in line:
            continue
        values = []
        for value in lines[index + 1:]:
            if not value.strip() or value.lstrip().startswith("X509v3 "):
                break
            values.append(value)
        section = " ".join(values)
        return set(re.findall(r"DNS:([^,\s]+)", section, re.IGNORECASE)), \
            set(re.findall(r"IP Address:([^,\s]+)", section, re.IGNORECASE))
    raise SetupError("Certificate must contain a Subject Alternative Name extension")


def validate_certificate_files(
    certificate: Path, key: Path, *, address: str | None = None, hostname: str | None = None,
) -> dict[str, object]:
    for path in (certificate, key):
        if not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise SetupError("Certificate and private key must be regular files no larger than 1 MiB")
    certificate_text, key_text = certificate.read_text(), key.read_text()
    pem_pattern = r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----"
    certificate_labels = re.findall(pem_pattern, certificate_text, flags=re.DOTALL)
    key_labels = re.findall(pem_pattern, key_text, flags=re.DOTALL)
    if (not certificate_labels or any(label != "CERTIFICATE" for label in certificate_labels) or
            re.sub(pem_pattern, "", certificate_text, flags=re.DOTALL).strip()):
        raise SetupError("Certificate must contain only one or more PEM certificates")
    if (len(key_labels) != 1 or key_labels[0] not in ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY") or
            "ENCRYPTED" in key_text or re.sub(pem_pattern, "", key_text, flags=re.DOTALL).strip()):
        raise SetupError("Private key must be one unencrypted PEM key")
    command(["/usr/bin/openssl", "x509", "-in", str(certificate), "-noout"])
    certificate_key = command([
        "/usr/bin/openssl", "x509", "-in", str(certificate), "-pubkey", "-noout",
    ]).strip()
    private_key = command([
        "/usr/bin/openssl", "pkey", "-in", str(key), "-passin", "pass:", "-pubout",
    ]).strip()
    if not certificate_key or certificate_key != private_key:
        raise SetupError("Certificate and private key do not match or the private key is encrypted")
    dns_names, ip_names = certificate_names(certificate)
    if address is not None:
        expected_ip = str(ipaddress.ip_address(address))
        try:
            certificate_ips = {str(ipaddress.ip_address(name)) for name in ip_names}
        except ValueError as error:
            raise SetupError("Certificate contains an invalid IP subject alternative name") from error
        if expected_ip not in certificate_ips:
            raise SetupError(f"Certificate does not cover the management IP {expected_ip}")
    if hostname is not None:
        normalized_hostname = atls_dashboards.public_hostname(hostname)

        def matches(pattern: str) -> bool:
            pattern = pattern.lower()
            if pattern.startswith("*."):
                suffix = pattern[2:]
                return normalized_hostname.endswith(f".{suffix}") and \
                    normalized_hostname.count(".") == suffix.count(".") + 1
            return pattern == normalized_hostname

        if not any(matches(name) for name in dns_names):
            raise SetupError(f"Certificate does not cover the public hostname {normalized_hostname}")
    command([
        "/usr/bin/openssl", "x509", "-in", str(certificate), "-noout",
        "-checkend", str(CERTIFICATE_RENEW_BEFORE),
    ])
    return certificate_details(certificate)


def create_self_signed_certificate(
    common_name: str, address: str, *, hostname: str | None = None,
) -> tuple[str, str, dict[str, object]]:
    with tempfile.TemporaryDirectory(prefix="atls-certificate-", dir="/run") as temporary:
        key, certificate = (Path(temporary) / name for name in ("server.key", "server.crt"))
        names = [f"IP:{address}", f"DNS:{hostname or 'localhost'}"]
        command([
            "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
            "-days", str(CERTIFICATE_VALID_DAYS), "-subj", f"/CN={common_name}",
            "-addext", f"subjectAltName={','.join(names)}",
            "-keyout", str(key), "-out", str(certificate),
        ])
        details = validate_certificate_files(certificate, key, address=address, hostname=hostname)
        return certificate.read_text(), key.read_text(), details


def save_certificate_source(
    service: str, source: str, details: dict[str, object], *, address: str, hostname: str | None = None,
) -> None:
    state = certificate_state()
    certificates = mapping(state["certificates"], "Certificate entries")
    certificates[service] = {
        "source": source, "address": address, "hostname": hostname,
        "fingerprint": details["fingerprint"], "expires_at": details["expires_at"],
    }
    state["certificates"] = certificates
    save_certificate_state(state)


def register_cockpit_certificate(value: object) -> dict[str, object]:
    request = mapping(value, "Cockpit certificate registration")
    if set(request) != {"address"} or not isinstance(request["address"], str):
        raise SetupError("Cockpit certificate registration requires its management address")
    address = str(ipaddress.IPv4Address(request["address"]))
    details = validate_certificate_files(COCKPIT_CERT, COCKPIT_KEY, address=address)
    save_certificate_source("cockpit", "generated", details, address=address)
    return {"registered": True, **details}


def certificates_status() -> dict[str, object]:
    state = certificate_state()
    entries = mapping(state["certificates"], "Certificate entries")
    result: dict[str, object] = {}
    if COCKPIT_CERT.is_file():
        details = certificate_details(COCKPIT_CERT)
        entry = mapping(entries.get("cockpit", {}), "Cockpit certificate entry")
        result["cockpit"] = {
            "configured": True, "replaceable": COCKPIT_KEY.is_file(),
            "source": entry.get("source", "unknown"),
            **details,
        }
    else:
        result["cockpit"] = {"configured": False, "replaceable": False, "source": "unknown"}
    if DASHBOARDS_STATE.is_file():
        record = mapping(json.loads(DASHBOARDS_STATE.read_text()), "Dashboards journal")
        if record.get("phase") == "ready" and DASHBOARDS_CERT.is_file():
            result["dashboards"] = {
                "configured": True, "replaceable": record.get("schema_version") == 2 and DASHBOARDS_KEY.is_file(),
                "source": record.get("certificate_source", "unknown"),
                **certificate_details(DASHBOARDS_CERT),
            }
        else:
            result["dashboards"] = {"configured": False, "replaceable": False, "source": "unknown"}
    else:
        result["dashboards"] = {"configured": False, "replaceable": False, "source": "unknown"}
    return result


def save_state(state: dict[str, object]) -> None:
    state["updated_at"] = int(time.time())
    atomic_write(STATE, json.dumps(state, sort_keys=True, indent=2) + "\n")


def pool_path(pool: str) -> Path:
    return DATA / pool


def fstab_block(uuids: dict[str, str]) -> str:
    lines = ["# BEGIN ATLS STORAGE"]
    for pool in ("search", "buffers"):
        filesystem_uuid = str(uuid.UUID(uuids[pool]))
        lines.append(
            f"UUID={filesystem_uuid} {pool_path(pool)} xfs "
            "defaults,nodev,nosuid,noexec,prjquota,nofail,x-systemd.device-timeout=10s 0 0"
        )
    return "\n".join([*lines, "# END ATLS STORAGE"]) + "\n"


def quota_valid(pool: str, budget: int, project: int) -> None:
    mount = str(pool_path(pool))
    block_size = os.statvfs(mount).f_frsize
    expected_limit = budget // block_size * block_size
    state = command(["/usr/sbin/xfs_quota", "-x", "-c", "state -p", mount])
    if not re.search(r"Accounting:\s+ON\b", state) or not re.search(r"Enforcement:\s+ON\b", state):
        raise SetupError(f"{pool}: project quota enforcement is not active")
    report = command(["/usr/sbin/xfs_quota", "-x", "-c", "report -p -b -n -N", mount])
    entries = [line.split() for line in report.splitlines() if line.split() and line.split()[0] == f"#{project}"]
    if len(entries) != 1 or len(entries[0]) < 4 or int(entries[0][3]) * 1024 != expected_limit:
        raise SetupError(f"{pool}: hard quota does not match {expected_limit} bytes: {report!r}")
    attributes = command(["/usr/sbin/xfs_io", "-r", "-c", "stat", str(pool_path(pool) / "data")])
    projid = re.search(r"fsxattr.projid\s*=\s*([0-9]+)", attributes)
    flags = re.search(r"fsxattr.xflags\s*=\s*(0x[0-9a-fA-F]+)", attributes)
    if projid is None or int(projid[1]) != project or flags is None or not int(flags[1], 16) & 0x200:
        raise SetupError(f"{pool}: project ID or quota inheritance is missing")


def named_volumes() -> set[str]:
    return set(command(["/usr/bin/podman", "volume", "ls", "--format", "{{.Name}}"]).splitlines())


def verify_volume_bindings() -> None:
    existing = named_volumes()
    for name, pool in (("atls-opensearch-data", "search"), ("atls-vector-data", "buffers")):
        if name not in existing:
            continue
        result = run_json(["/usr/bin/podman", "volume", "inspect", name])
        if not isinstance(result, list) or len(result) != 1:
            raise SetupError(f"{name}: ambiguous volume metadata")
        volume = mapping(result[0], "Volume")
        options = mapping(volume.get("Options"), "Volume options")
        if (volume.get("Driver") != "local" or options.get("device") != str(pool_path(pool) / "data") or
                options.get("type") != "none" or options.get("o") != "bind"):
            raise SetupError(f"{name}: existing volume does not bind the dedicated data filesystem")


def storage_status() -> dict[str, object]:
    if not STATE.exists():
        return {"ready": False, "phase": "unprepared"}
    record = mapping(json.loads(STATE.read_text()), "Storage journal")
    if record.get("schema_version") != 1:
        raise SetupError("Unsupported storage journal version")
    if record.get("phase") != "ready":
        return {"ready": False, "phase": record.get("phase"), "step": record.get("step"),
                "error": record.get("error"), "recovery_required": True}
    config = configuration(record.get("configuration"))
    raw_uuids = mapping(record.get("filesystem_uuids"), "Filesystem UUIDs")
    uuids: dict[str, str] = {}
    for pool in ("search", "buffers"):
        value = raw_uuids.get(pool)
        if not isinstance(value, str):
            raise SetupError("Incomplete filesystem identity in storage journal")
        uuids[pool] = str(uuid.UUID(value))
    if fstab_block(uuids) not in FSTAB.read_text():
        raise SetupError("Managed storage mount configuration has drifted")
    for pool, project in (("search", 100), ("buffers", 101)):
        result = mapping(run_json([
            "/usr/bin/findmnt", "--json", "--output", "TARGET,FSTYPE,OPTIONS,UUID",
            "--target", str(pool_path(pool)),
        ]), "Mount information").get("filesystems")
        if not isinstance(result, list) or len(result) != 1:
            raise SetupError(f"{pool}: dedicated filesystem is unavailable")
        mount = mapping(result[0], "Mount")
        options = mount.get("options")
        if (mount.get("target") != str(pool_path(pool)) or mount.get("fstype") != "xfs" or
                mount.get("uuid") != uuids[pool] or not isinstance(options, str) or
                not {"rw", "prjquota", "nodev", "nosuid", "noexec"} <= set(options.split(","))):
            raise SetupError(f"{pool}: expected filesystem identity or mount protections are missing")
        quota_valid(pool, budgets(config)[pool], project)
    verify_volume_bindings()
    return {"ready": True, "phase": "ready", "configuration": config,
            "filesystem_uuids": uuids, "storage_budget_bytes": budgets(config),
            "applications_enabled": RUNTIME_STATE.is_file() and runtime_record().get("phase") in ("ready", "preservation")}


def assert_disk_identity(disk: Disk, fd: int) -> None:
    current = os.stat(disk["path"], follow_symlinks=False)
    opened = os.fstat(fd)
    major, minor = (int(value) for value in disk["major_minor"].split(":"))
    generation = Path(f"/sys/dev/block/{disk['major_minor']}/diskseq").read_text().strip()
    if (not stat.S_ISBLK(current.st_mode) or current.st_rdev != os.makedev(major, minor) or
            current.st_rdev != opened.st_rdev or generation != disk["diskseq"]):
        raise SetupError("Disk identity changed; no further storage commands will run")


def lvm_rows(value: object, section: str) -> list[dict[str, object]]:
    reports = mapping(value, "LVM report").get("report")
    if not isinstance(reports, list) or len(reports) != 1:
        raise SetupError("LVM returned an ambiguous report")
    rows = mapping(reports[0], "LVM report section").get(section)
    if not isinstance(rows, list):
        raise SetupError(f"LVM returned incomplete {section} information")
    return [mapping(row, "LVM record") for row in rows]


def lvm_integer(value: object, label: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:\.0+)?", value.strip()):
        raise SetupError(f"LVM returned an invalid {label}")
    return int(value.strip().split(".")[0])


def archive_storage_plan() -> dict[str, object]:
    storage = storage_status()
    if not storage["ready"]:
        return {
            "schema_version": 1, "mode": "preview-only", "storage_ready": False,
            "allocation_available": False, "blockers": ["Prepare and verify dedicated storage first"],
        }
    config = configuration(storage.get("configuration"))
    record = mapping(json.loads(STATE.read_text()), "Storage journal")
    saved_disk = mapping(record.get("disk_identity"), "Saved data disk")
    host = inventory()
    matches = [disk for disk in host["disks"] if disk["path"] == config["data_disk"]]
    if len(matches) != 1 or any(matches[0][field] != saved_disk.get(field)
                                for field in ("path", "size_bytes", "serial", "major_minor")):
        raise SetupError("Prepared data disk identity has changed; archive allocation requires inspection")
    disk = config["data_disk"]
    groups = lvm_rows(run_json([
        "/usr/sbin/vgs", "--devices", disk, "--units", "b", "--nosuffix", "--reportformat", "json",
        "-o", "vg_name,vg_uuid,vg_free,vg_extent_size,pv_count,vg_missing_pv_count,vg_seqno", VG,
    ]), "vg")
    if len(groups) != 1 or groups[0].get("vg_name") != VG:
        raise SetupError("Prepared volume group is missing or ambiguous")
    group = groups[0]
    group_uuid = group.get("vg_uuid")
    if (not isinstance(group_uuid, str) or not group_uuid.strip() or
            lvm_integer(group.get("pv_count"), "physical-volume count") != 1 or
            lvm_integer(group.get("vg_missing_pv_count"), "missing physical-volume count") != 0 or
            lvm_integer(group.get("vg_extent_size"), "extent size") != EXTENT):
        raise SetupError("Prepared volume group has an unsupported or incomplete layout")
    pvs = lvm_rows(run_json([
        "/usr/sbin/pvs", "--devices", disk, "--reportformat", "json",
        "-o", "pv_name,vg_name,vg_uuid", disk,
    ]), "pv")
    if (len(pvs) != 1 or pvs[0].get("pv_name") != disk or pvs[0].get("vg_name") != VG or
            pvs[0].get("vg_uuid") != group_uuid):
        raise SetupError("Prepared volume group does not exclusively use the expected data disk")
    lvs = lvm_rows(run_json([
        "/usr/sbin/lvs", "--devices", disk, "--reportformat", "json",
        "-o", "lv_name,vg_name", VG,
    ]), "lv")
    if (not all(row.get("vg_name") == VG and isinstance(row.get("lv_name"), str) for row in lvs) or
            not {"search", "buffers"} <= {row["lv_name"] for row in lvs}):
        raise SetupError("Prepared volume group does not contain the expected logical volumes")
    free = lvm_integer(group.get("vg_free"), "free space")
    seqno = lvm_integer(group.get("vg_seqno"), "volume-group revision")
    pools = budgets(config)
    volume = volume_bytes(pools["future_archive"])
    required = volume + pools["headroom"]
    blockers = []
    if free < required:
        blockers.append("Insufficient unallocated space for the archive filesystem and reserved headroom")
    path = pool_path("archive")
    fstab = FSTAB.read_text()
    if (ARCHIVE_STATE.exists() or ARCHIVE_STATE.is_symlink() or
            path.exists() or path.is_symlink() or str(path) in fstab or
            any(row["lv_name"] == "archive" for row in lvs) or "atls-archive-data" in named_volumes()):
        blockers.append("Existing archive storage or a conflicting destination requires inspection")
    digest = hashlib.sha256(json.dumps({
        "configuration": config, "disk": matches[0], "boot_id": host["boot_id"],
        "filesystem_uuids": storage.get("filesystem_uuids"),
        "vg_uuid": group_uuid, "vg_revision": seqno, "vg_free_bytes": free,
        "archive_volume_bytes": volume, "headroom_bytes": pools["headroom"],
    }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {
        "schema_version": 1, "mode": "preview-only", "storage_ready": True,
        "allocation_available": not blockers and appliance(), "resource_checks_passed": not blockers,
        "blockers": blockers, "preview_id": digest,
        "confirmation_phrase": f"PREPARE ARCHIVE {disk} {digest[:12]}",
        "data_disk": disk, "disk_serial": matches[0]["serial"], "vg_free_bytes": free,
        "disk_identity": matches[0],
        "archive_budget_bytes": pools["future_archive"], "archive_volume_bytes": volume,
        "headroom_bytes": pools["headroom"], "additional_bytes_required": max(0, required - free),
        "vg_revision": seqno,
    }


def archive_fstab_block(filesystem_uuid: str) -> str:
    return (
        "# BEGIN ATLS ARCHIVE\n"
        f"UUID={uuid.UUID(filesystem_uuid)} {pool_path('archive')} xfs "
        "defaults,nodev,nosuid,noexec,prjquota,nofail,x-systemd.device-timeout=10s 0 0\n"
        "# END ATLS ARCHIVE\n"
    )


def save_archive_storage(record: dict[str, object]) -> None:
    record["updated_at"] = int(time.time())
    atomic_write(ARCHIVE_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")


def archive_service_record() -> dict[str, object] | None:
    if not ARCHIVE_SERVICE_STATE.exists() and not ARCHIVE_SERVICE_STATE.is_symlink():
        return None
    info = ARCHIVE_SERVICE_STATE.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o600):
        raise SetupError("Archive service journal ownership or permissions have drifted")
    record = mapping(json.loads(ARCHIVE_SERVICE_STATE.read_text()), "Archive service journal")
    if type(record.get("schema_version")) is not int or record["schema_version"] != 1:
        raise SetupError("Unsupported archive service journal version")
    return record


def save_archive_service(record: dict[str, object]) -> None:
    record["updated_at"] = int(time.time())
    atomic_write(ARCHIVE_SERVICE_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")


def archive_storage_status() -> dict[str, object]:
    if not ARCHIVE_STATE.exists() and not ARCHIVE_STATE.is_symlink():
        return {"ready": False, "phase": "unprepared"}
    info = ARCHIVE_STATE.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o600):
        raise SetupError("Archive storage journal ownership or permissions have drifted")
    record = mapping(json.loads(ARCHIVE_STATE.read_text()), "Archive storage journal")
    if type(record.get("schema_version")) is not int or record["schema_version"] != 1:
        raise SetupError("Unsupported archive storage journal version")
    if record.get("phase") != "ready":
        return {"ready": False, "phase": record.get("phase"), "step": record.get("step"),
                "error": record.get("error"), "recovery_required": True}
    config = configuration(record.get("configuration"))
    storage = storage_status()
    if not storage["ready"] or storage.get("configuration") != config:
        raise SetupError("Archive plan does not match healthy dedicated storage")
    value = record.get("filesystem_uuid")
    if not isinstance(value, str):
        raise SetupError("Archive storage journal lacks a filesystem UUID")
    filesystem_uuid = str(uuid.UUID(value))
    if archive_fstab_block(filesystem_uuid) not in FSTAB.read_text():
        raise SetupError("Managed archive mount configuration has drifted")
    filesystems = mapping(run_json([
        "/usr/bin/findmnt", "--json", "--output", "TARGET,FSTYPE,OPTIONS,UUID",
        "--target", str(pool_path("archive")),
    ]), "Archive mount information").get("filesystems")
    if not isinstance(filesystems, list) or len(filesystems) != 1:
        raise SetupError("Archive dedicated filesystem is unavailable")
    mounted = mapping(filesystems[0], "Archive mount")
    options = mounted.get("options")
    if (mounted.get("target") != str(pool_path("archive")) or mounted.get("fstype") != "xfs" or
            mounted.get("uuid") != filesystem_uuid or not isinstance(options, str) or
            not {"rw", "prjquota", "nodev", "nosuid", "noexec"} <= set(options.split(","))):
        raise SetupError("Archive filesystem identity or mount protections are missing")
    quota_valid("archive", budgets(config)["future_archive"], 102)
    data = (pool_path("archive") / "data").lstat()
    if (not stat.S_ISDIR(data.st_mode) or data.st_uid != 10001 or data.st_gid != 10001 or
            stat.S_IMODE(data.st_mode) != 0o750):
        raise SetupError("Archive data directory ownership or permissions have drifted")
    if "atls-archive-data" in named_volumes():
        result = run_json(["/usr/bin/podman", "volume", "inspect", "atls-archive-data"])
        if not isinstance(result, list) or len(result) != 1:
            raise SetupError("Archive container volume metadata is ambiguous")
        volume = mapping(result[0], "Archive container volume")
        options = mapping(volume.get("Options"), "Archive container volume options")
        if (volume.get("Driver") != "local" or options.get("device") != str(pool_path("archive") / "data") or
                options.get("type") != "none" or options.get("o") != "bind"):
            raise SetupError("Archive container volume does not bind the dedicated archive filesystem")
    service = archive_service_record()
    return {"ready": True, "phase": "ready", "filesystem_uuid": filesystem_uuid,
            "archive_budget_bytes": budgets(config)["future_archive"],
            "service_enabled": service is not None and service.get("phase") == "ready"}


def prepare_archive_storage(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Archive preparation is allowed only on an enrolled bootc appliance, never a build host")
    request = mapping(value, "Archive storage preparation")
    if set(request) != {"preview_id", "confirmation"}:
        raise SetupError("Archive storage preparation has missing or unknown fields")
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        plan = archive_storage_plan()
        if (not plan["allocation_available"] or request["preview_id"] != plan.get("preview_id") or
                request["confirmation"] != plan.get("confirmation_phrase")):
            raise SetupError("Blocked, stale, or unconfirmed archive plan; preview and explicitly confirm again")
        snapshot = mapping(plan.get("disk_identity"), "Archive disk identity")
        disk = next((item for item in inventory()["disks"] if item["path"] == plan["data_disk"]), None)
        if disk is None or disk != snapshot:
            raise SetupError("Data disk identity changed; preview archive storage again")
        fd = os.open(disk["path"], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert_disk_identity(disk, fd)
            refreshed = archive_storage_plan()
            if (not refreshed["allocation_available"] or refreshed.get("preview_id") != request["preview_id"] or
                    refreshed.get("confirmation_phrase") != request["confirmation"]):
                raise SetupError("Archive plan changed after disk locking; preview again")
            directory = ARCHIVE_STATE.parent.lstat()
            if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid() or
                    stat.S_IMODE(directory.st_mode) != 0o700):
                raise SetupError("Archive storage journal directory is not private")
            config = configuration(storage_status().get("configuration"))
            original_fstab = FSTAB.read_text()
            if FSTAB.is_symlink() or "# BEGIN ATLS ARCHIVE" in original_fstab:
                raise SetupError("Existing or redirected archive mount configuration requires review")
            record: dict[str, object] = {
                "schema_version": 1, "phase": "preparing", "configuration": config,
                "disk_identity": disk, "preview_id": request["preview_id"],
                "audit_uid": Path("/proc/self/loginuid").read_text().strip(),
            }
            save_archive_storage(record)

            def step(name: str, args: list[str]) -> str:
                assert_disk_identity(disk, fd)
                record["step"] = name
                save_archive_storage(record)
                return command(args)

            try:
                device = f"/dev/{VG}/archive"
                budget = budgets(config)["future_archive"]
                step("creating-archive-volume", [
                    "/usr/sbin/lvcreate", "--name", "archive", "--size", f"{volume_bytes(budget)}B",
                    "--devices", disk["path"], "--wipesignatures", "n", VG, disk["path"],
                ])
                step("formatting-archive", ["/usr/sbin/mkfs.xfs", device])
                filesystem_uuid = str(uuid.UUID(command([
                    "/usr/sbin/blkid", "-p", "-s", "UUID", "-o", "value", device,
                ]).strip()))
                mount = pool_path("archive")
                mount.mkdir(mode=0o755)
                step("mounting-archive", [
                    "/usr/bin/mount", "-t", "xfs", "-o", "nodev,nosuid,noexec,prjquota", device, str(mount),
                ])
                data = mount / "data"
                data.mkdir(mode=0o750)
                step("assigning-archive-project", [
                    "/usr/sbin/xfs_quota", "-x", "-c", f"project -s -p {data} 102", str(mount),
                ])
                block_size = os.statvfs(mount).f_frsize
                hard_limit_kib = budget // block_size * block_size // 1024
                step("limiting-archive", [
                    "/usr/sbin/xfs_quota", "-x", "-c", f"limit -p bhard={hard_limit_kib}k 102", str(mount),
                ])
                quota_valid("archive", budget, 102)
                space = os.statvfs(mount)
                if space.f_bavail * space.f_frsize < budget:
                    raise SetupError("Archive formatted filesystem has insufficient usable capacity")
                os.chown(data, 10001, 10001)
                record["filesystem_uuid"] = filesystem_uuid
                record["step"] = "persisting-archive-mount"
                save_archive_storage(record)
                if FSTAB.read_text() != original_fstab:
                    raise SetupError("fstab changed during archive preparation; refusing to overwrite concurrent edits")
                atomic_write(FSTAB, original_fstab.rstrip() + "\n\n" + archive_fstab_block(filesystem_uuid),
                             stat.S_IMODE(FSTAB.stat().st_mode))
                command(["/usr/sbin/restorecon", str(FSTAB)])
                command(["/usr/bin/systemctl", "daemon-reload"])
                record["phase"] = "ready"
                save_archive_storage(record)
                return archive_storage_status()
            except (SetupError, ValueError, OSError) as error:
                record["phase"] = "failed"
                record["error"] = str(error)
                try:
                    save_archive_storage(record)
                except OSError as journal_error:
                    raise SetupError(f"{error}; also failed to persist archive failure journal: {journal_error}") from error
                raise
        finally:
            os.close(fd)
    finally:
        os.close(lock)


def archive_credentials() -> tuple[str, str, str]:
    directory = ARCHIVE_PRIVATE.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid() or
            stat.S_IMODE(directory.st_mode) != 0o700):
        raise SetupError("Archive credential directory ownership or permissions have drifted")
    values = []
    for name in ("access-key", "secret-key", "certificate.pem"):
        path = ARCHIVE_PRIVATE / name
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o600):
            raise SetupError(f"Archive credential file has drifted: {name}")
        values.append(path.read_text().strip())
    if not values[0] or not values[1] or not values[2]:
        raise SetupError("Archive credentials or certificate are empty")
    return values[0], values[1], str(ARCHIVE_PRIVATE / "certificate.pem")


def archive_status() -> dict[str, object]:
    record = archive_service_record()
    if record is None:
        if ARCHIVE_PRIVATE.exists() or ARCHIVE_PRIVATE.is_symlink() or ARCHIVE_VECTOR_OVERRIDE.exists():
            return {"enabled": False, "phase": "orphaned", "recovery_required": True}
        if not appliance():
            return {"enabled": False, "phase": "unconfigured", "installation_available": False}
        storage = archive_storage_status()
        if not storage.get("ready"):
            return {"enabled": False, "phase": "unconfigured", "installation_available": False}
        runtime = runtime_status()
        config = runtime.get("configuration")
        available = (runtime.get("enabled") is True and runtime.get("phase") == "ready" and
                     isinstance(config, dict) and bool(listener_endpoints(configuration(config))) and
                     mapping(runtime.get("services"), "Runtime services").get("vector") == "active")
        return {"enabled": False, "phase": "unconfigured", "installation_available": available}
    if record.get("phase") != "ready":
        return {"enabled": False, "phase": record.get("phase"), "step": record.get("step"),
                "error": record.get("error"), "recovery_required": True}
    config = runtime_configuration(runtime_record())
    retention = record.get("retention_days")
    identity = record.get("appliance_id")
    if (type(retention) is not int or not 1 <= retention <= 30 or not isinstance(identity, str) or
            not re.fullmatch(r"[0-9a-f]{32}", identity)):
        raise SetupError("Archive service journal is incomplete")
    access, secret, certificate = archive_credentials()
    command(["/usr/bin/openssl", "x509", "-in", certificate, "-checkend", "0", "-noout"])
    service = command(["/usr/bin/systemctl", "show", "atls-archive.service",
                       "--property=ActiveState", "--value"]).strip()
    if service == "active":
        client = atls_archive.local_client(ARCHIVE_ENDPOINT, certificate, access, secret)
        with atls_archive.s3_errors():
            client.head_bucket(Bucket=ARCHIVE_BUCKET)
            lifecycle = client.get_bucket_lifecycle_configuration(Bucket=ARCHIVE_BUCKET).get("Rules")
        if (not isinstance(lifecycle, list) or len(lifecycle) != 1 or not isinstance(lifecycle[0], dict) or
                lifecycle[0].get("Status") != "Enabled" or
                lifecycle[0].get("Expiration") != {"Days": retention} or
                lifecycle[0].get("AbortIncompleteMultipartUpload") != {"DaysAfterInitiation": 1}):
            raise SetupError("Archive bucket lifecycle has drifted")
    return {"enabled": True, "phase": "ready", "service": service,
            "retention_days": retention, "appliance_id": identity,
            "usage_percent": usage_percent(config)["archive"]}


def install_archive(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Archive installation is allowed only on an enrolled bootc appliance")
    request = mapping(value, "Archive installation")
    if set(request) != {"confirmation", "retention_days"} or request["confirmation"] != "INSTALL ARCHIVE":
        raise SetupError("Explicit INSTALL ARCHIVE confirmation is required")
    retention = request["retention_days"]
    if type(retention) is not int or not 1 <= retention <= 30:
        raise SetupError("Archive retention must be between 1 and 30 days")
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if archive_service_record() is not None or ARCHIVE_PRIVATE.exists() or ARCHIVE_VECTOR_OVERRIDE.exists():
            raise SetupError("Archive installation already exists; inspect before recovery")
        if not archive_status().get("installation_available"):
            raise SetupError("Prepare archive storage and activate logging before installing the archive")
        runtime = runtime_record()
        config = runtime_configuration(runtime)
        if PROFILES[config["profile"]].raw_gb_day * retention * GB > budgets(config)["future_archive"]:
            raise SetupError("Archive retention exceeds the profile's raw capacity budget")
        existing = set(command(["/usr/bin/podman", "secret", "ls", "--format", "{{.Name}}"]).splitlines())
        if existing & ARCHIVE_SECRETS.keys():
            raise SetupError("Archive secrets already exist; inspect before recovery")
        if (ETC / "archive").exists() or (ETC / "vector/archive-sink.yaml").exists():
            raise SetupError("Archive configuration already exists; inspect before recovery")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 9000))
        record: dict[str, object] = {
            "schema_version": 1, "phase": "installing", "step": "stopping-ingest",
            "appliance_id": uuid.uuid4().hex, "retention_days": retention,
            "audit_uid": Path("/proc/self/loginuid").read_text().strip(), "created_at": int(time.time()),
        }
        save_archive_service(record)
        try:
            ingress(config, False)
            command(["/usr/bin/systemctl", "stop", "atls-vector.service"])
            record["step"] = "creating-credentials"
            save_archive_service(record)
            ARCHIVE_PRIVATE.mkdir(mode=0o700)
            key = ARCHIVE_PRIVATE / "private-key.pem"
            certificate = ARCHIVE_PRIVATE / "certificate.pem"
            command([
                "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
                "-days", "397", "-subj", "/CN=ATLS-Local-Archive",
                "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", str(key), "-out", str(certificate),
            ])
            os.chmod(key, 0o600)
            os.chmod(certificate, 0o600)
            validate_certificate_files(certificate, key, address="127.0.0.1")
            access, secret = "atls" + secrets.token_hex(12), secrets.token_hex(32)
            writer_access, writer_secret = "writer" + secrets.token_hex(12), secrets.token_hex(32)
            atomic_write(ARCHIVE_PRIVATE / "access-key", access)
            atomic_write(ARCHIVE_PRIVATE / "secret-key", secret)
            atomic_write(ARCHIVE_PRIVATE / "writer-credentials",
                         f"[default]\naws_access_key_id={writer_access}\naws_secret_access_key={writer_secret}\n")
            record["step"] = "starting-local-s3"
            save_archive_service(record)
            command(["/usr/bin/podman", "load", "--input", atls_platform.image_path("rustfs")], timeout=180)
            command(["/usr/bin/podman", "image", "inspect", ARCHIVE_IMAGE], timeout=15)
            for name, filename in ARCHIVE_SECRETS.items():
                command(["/usr/bin/podman", "secret", "create", name, str(ARCHIVE_PRIVATE / filename)])
            (ETC / "archive").mkdir(mode=0o755)
            atomic_write(ETC / "archive/server-ready", "")
            command(["/usr/bin/systemctl", "daemon-reload"])
            command(["/usr/bin/systemctl", "start", "atls-archive.service"], timeout=180)
            client = atls_archive.local_client(ARCHIVE_ENDPOINT, str(certificate), access, secret)
            deadline = time.monotonic() + 60
            while True:
                try:
                    with atls_archive.s3_errors():
                        client.list_buckets()
                    break
                except atls_archive.ArchiveError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(1)
            record["step"] = "provisioning-bucket"
            save_archive_service(record)
            with atls_archive.s3_errors():
                atls_archive.create_bucket(client, ARCHIVE_BUCKET, retention)
                atls_archive.create_writer(ARCHIVE_ENDPOINT, str(certificate), access, secret,
                                           ARCHIVE_BUCKET, writer_access, writer_secret)
                writer = atls_archive.local_client(ARCHIVE_ENDPOINT, str(certificate), writer_access, writer_secret)
                probe_key = f"ingest/probe/{uuid.uuid4().hex}"
                writer.put_object(Bucket=ARCHIVE_BUCKET, Key=probe_key, Body=b"atls archive probe")
                body = client.get_object(Bucket=ARCHIVE_BUCKET, Key=probe_key)["Body"]
                try:
                    if body.read() != b"atls archive probe":
                        raise SetupError("Archive writer verification returned different data")
                finally:
                    body.close()
                client.delete_object(Bucket=ARCHIVE_BUCKET, Key=probe_key)
            record["step"] = "configuring-ingest"
            save_archive_service(record)
            sink = (VECTOR_ASSETS / "archive-sink.yaml").read_text().replace(
                "__APPLIANCE_ID__", str(record["appliance_id"])).replace(
                "max_size: 536870912", f'max_size: {budgets(config)["buffers"] // 10}')
            override = (
                "[Unit]\nWants=atls-archive.service\nAfter=atls-archive.service\n"
                "[Container]\n"
                "Environment=AWS_SHARED_CREDENTIALS_FILE=/run/atls/archive/credentials\n"
                "Environment=AWS_EC2_METADATA_DISABLED=true\n"
                "Secret=atls-archive-writer,type=mount,target=/run/atls/archive/credentials,uid=65532,gid=65532,mode=0400\n"
                "Secret=atls-archive-cert,type=mount,target=/run/atls/archive/ca.crt,uid=65532,gid=65532,mode=0400\n"
            )
            ARCHIVE_VECTOR_OVERRIDE.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
            atomic_write(ARCHIVE_VECTOR_OVERRIDE, override, 0o644)
            atomic_write(ETC / "vector/archive-sink.yaml", sink, 0o644)
            record["override_sha256"] = hashlib.sha256(override.encode()).hexdigest()
            manifest = mapping(runtime.get("files"), "Runtime manifest")
            manifest["vector/archive-sink.yaml"] = hashlib.sha256(sink.encode()).hexdigest()
            runtime["files"] = manifest
            save_runtime(runtime)
            record.update(phase="ready", step="ready")
            save_archive_service(record)
            command(["/usr/bin/systemctl", "daemon-reload"])
            command(["/usr/bin/systemctl", "start", "atls-vector.service"])
            wait_vector(config)
            ingress(config, True)
            return archive_status()
        except (SetupError, atls_archive.ArchiveError, ValueError, OSError) as error:
            record.update(phase="failed", error=str(error))
            cleanup_errors = []
            for operation in (lambda: command(["/usr/bin/systemctl", "stop", "atls-vector.service"]),
                              lambda: ingress(config, False)):
                try:
                    operation()
                except (SetupError, OSError) as cleanup_error:
                    cleanup_errors.append(str(cleanup_error))
            record["cleanup_errors"] = cleanup_errors
            save_archive_service(record)
            raise SetupError(f"{error}" + (f"; cleanup failed: {cleanup_errors}" if cleanup_errors else "")) from error
    finally:
        os.close(lock)


def archive_client():
    access, secret, certificate = archive_credentials()
    return atls_archive.local_client(ARCHIVE_ENDPOINT, certificate, access, secret)


def archive_batch_list(value: object) -> dict[str, object]:
    request = mapping(value, "Archive batch listing")
    if set(request) != {"cursor"} or not isinstance(request["cursor"], str) or len(request["cursor"]) > 4096:
        raise SetupError("Invalid archive listing cursor")
    status = archive_status()
    if not status.get("enabled") or status.get("service") != "active":
        raise SetupError("The local archive service is unavailable")
    prefix = f'ingest/appliance={status["appliance_id"]}/date='
    arguments: dict[str, object] = {"Bucket": ARCHIVE_BUCKET, "Prefix": prefix, "MaxKeys": 100}
    if request["cursor"]:
        arguments["ContinuationToken"] = request["cursor"]
    with atls_archive.s3_errors():
        response = archive_client().list_objects_v2(**arguments)
    entries = response.get("Contents", [])
    if not isinstance(entries, list):
        raise SetupError("Archive returned an invalid object listing")
    batches = []
    for entry in entries:
        row = mapping(entry, "Archive object")
        key, etag, size, modified = row.get("Key"), row.get("ETag"), row.get("Size"), row.get("LastModified")
        if (not isinstance(key, str) or not key.startswith(prefix) or len(key) > 1024 or
                not isinstance(etag, str) or not re.fullmatch(r'"[0-9a-fA-F-]{1,128}"', etag) or
                type(size) is not int or size < 0 or not isinstance(modified, datetime) or
                modified.tzinfo is None or modified.utcoffset() is None):
            raise SetupError("Archive returned invalid object metadata")
        batches.append({"key": key, "etag": etag, "size": size, "modified": modified.isoformat()})
    cursor = response.get("NextContinuationToken", "")
    if not isinstance(cursor, str) or len(cursor) > 4096 or \
            (response.get("IsTruncated") is True and not cursor):
        raise SetupError("Archive returned an invalid continuation cursor")
    return {"batches": batches, "next_cursor": cursor}


def replay_archive(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Archive replay is allowed only on an enrolled bootc appliance")
    request = mapping(value, "Archive replay")
    if (set(request) != {"key", "etag", "confirmation"} or request["confirmation"] != "REPLAY ARCHIVE" or
            not isinstance(request["key"], str) or len(request["key"]) > 1024 or
            not isinstance(request["etag"], str) or not re.fullmatch(r'"[0-9a-fA-F-]{1,128}"', request["etag"])):
        raise SetupError("Choose an archive batch and type REPLAY ARCHIVE exactly")
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        status = archive_status()
        if not status.get("enabled") or status.get("service") != "active":
            raise SetupError("The local archive service is unavailable")
        prefix = f'ingest/appliance={status["appliance_id"]}/date='
        if not request["key"].startswith(prefix) or any(ord(char) < 32 for char in request["key"]):
            raise SetupError("The selected object is not an archive batch from this appliance")
        runtime = runtime_record()
        config = runtime_configuration(runtime)
        if runtime.get("phase") != "ready" or max(usage_percent(config).values()) >= 85:
            raise SetupError("Replay is blocked while runtime is paused or storage usage is at least 85%")
        with atls_archive.s3_errors():
            response = archive_client().get_object(
                Bucket=ARCHIVE_BUCKET, Key=request["key"], IfMatch=request["etag"])
            size = response.get("ContentLength")
            if type(size) is not int or size < 0 or size > atls_archive.MAX_BATCH_COMPRESSED:
                raise SetupError("Archive batch exceeds the replay size limit")
            body = response["Body"]
            try:
                compressed = body.read(atls_archive.MAX_BATCH_COMPRESSED + 1)
            finally:
                body.close()
        if not isinstance(compressed, bytes) or len(compressed) != size:
            raise SetupError("Archive batch was truncated or exceeded the replay size limit")
        atls_archive.decode_batch(compressed)
        directory = ARCHIVE_PRIVATE / "replays"
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise SetupError("Archive replay journal directory is not private")
        identity = uuid.uuid4().hex
        index = f"atls-replay-{identity}"
        journal = directory / f"{identity}.json"
        record: dict[str, object] = {
            "schema_version": 1, "phase": "replaying", "index": index,
            "key": request["key"], "etag": request["etag"],
            "audit_uid": Path("/proc/self/loginuid").read_text().strip(), "created_at": int(time.time()),
        }
        atomic_write(journal, json.dumps(record, sort_keys=True, indent=2) + "\n")
        try:
            template = mapping(json.loads((SEARCH / "log-template.json").read_text()), "Search template")
            result = atls_archive.replay_batch(
                compressed, index, template,
                lambda method, resource, payload: atls_search.api(SEARCH, method, resource, payload),
            )
            record.update(phase="ready", **result)
            atomic_write(journal, json.dumps(record, sort_keys=True, indent=2) + "\n")
            return result
        except (atls_archive.ArchiveError, urllib.error.URLError, OSError, ValueError) as error:
            record.update(phase="failed", error=str(error))
            atomic_write(journal, json.dumps(record, sort_keys=True, indent=2) + "\n")
            raise
    finally:
        os.close(lock)


def verify_forensic_directory() -> None:
    directory = FORENSIC_DESTINATION.parent.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid() or
            stat.S_IMODE(directory.st_mode) != 0o700):
        raise SetupError("Forensic configuration directory is not private")


def forensic_status() -> dict[str, object]:
    if not FORENSIC_DESTINATION.exists() and not FORENSIC_DESTINATION.is_symlink():
        return {"prepared": False, "delivery_enabled": False}
    verify_forensic_directory()
    info = FORENSIC_DESTINATION.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o600):
        raise SetupError("Forensic destination file ownership or permissions have drifted")
    record = mapping(json.loads(FORENSIC_DESTINATION.read_text()), "Forensic destination")
    if (set(record) != {"schema_version", "destination", "verified_at"} or
            type(record["schema_version"]) is not int or record["schema_version"] != 1):
        raise SetupError("Unsupported forensic destination record")
    config = atls_forensics.destination(record["destination"])
    verified = record["verified_at"]
    if type(verified) is not int or verified <= 0:
        raise SetupError("Forensic destination verification timestamp is invalid")
    return {
        "prepared": True, "delivery_enabled": False, "endpoint": config["endpoint"],
        "bucket": config["bucket"], "region": config["region"], "verified_at": verified,
        "retention_days": 30, "retention_mode": "COMPLIANCE",
    }


def prepare_forensic(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Forensic configuration is allowed only on an enrolled bootc appliance, never a build host")
    config = atls_forensics.destination(value)
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        FORENSIC_DESTINATION.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        verify_forensic_directory()
        forensic_status()
        atls_forensics.verify_destination(config)
        atomic_write(FORENSIC_DESTINATION, json.dumps({
            "schema_version": 1, "destination": config, "verified_at": int(time.time()),
        }, sort_keys=True) + "\n")
        return forensic_status()
    finally:
        os.close(lock)


def search_status() -> dict[str, object]:
    if not SEARCH_STATE.exists():
        if SEARCH.exists() or SEARCH.is_symlink():
            raise SetupError("Search bundle exists without a journal; recovery inspection is required")
        return {"prepared": False, "phase": "unprepared", "applications_enabled": False}
    record = mapping(json.loads(SEARCH_STATE.read_text()), "Search journal")
    if record.get("schema_version") not in (1, 2, 3):
        raise SetupError("Unsupported search journal version")
    if record.get("phase") != "prepared":
        return {"prepared": False, "phase": record.get("phase"), "error": record.get("error"),
                "recovery_required": True, "applications_enabled": False}
    legacy = record["schema_version"] == 1
    atls_search.verify_bundle(SEARCH, mapping(record.get("files"), "Search manifest"), command,
                              legacy=legacy, retention_only=record["schema_version"] == 2)
    fingerprint = record.get("ca_fingerprint_sha256")
    if not isinstance(fingerprint, str) or not fingerprint:
        raise SetupError("Search journal is missing its CA fingerprint")
    storage = storage_status()
    if not storage["ready"]:
        raise SetupError("Dedicated storage is not ready")
    config = configuration(storage.get("configuration"))
    if not legacy and record.get("retention_days") != config["retention_days"]:
        raise SetupError("Prepared search retention does not match the storage plan")
    if not legacy and retention_bytes(config) > budgets(config)["search"]:
        raise SetupError("Search budget cannot cover retention plus one active-index day")
    return {"prepared": True, "phase": "prepared", "users": atls_search.USERS,
            "ca_fingerprint_sha256": fingerprint,
            "retention_prepared": not legacy,
            "enrichment_prepared": record["schema_version"] == 3,
            "retention_days": None if legacy else config["retention_days"],
            "applications_enabled": RUNTIME_STATE.is_file() and runtime_record().get("phase") in ("ready", "preservation")}


def prepare_search(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Search preparation is allowed only on an enrolled bootc appliance, never a build host")
    credentials = atls_search.passwords(value)
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if SEARCH_STATE.exists() or SEARCH.exists() or SEARCH.is_symlink():
            raise SetupError("Search setup already exists; inspect search status instead of repeating preparation")
        storage = storage_status()
        if not storage["ready"]:
            raise SetupError("Prepare and verify dedicated storage before search setup")
        config = configuration(storage.get("configuration"))
        if retention_bytes(config) > budgets(config)["search"]:
            raise SetupError("Search budget cannot cover retention plus one active-index day")
        SEARCH_STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(SEARCH_STATE.parent, 0o700)
        record: dict[str, object] = {
            "schema_version": 3, "phase": "preparing", "retention_days": config["retention_days"],
            "audit_uid": Path("/proc/self/loginuid").read_text().strip(),
            "created_at": int(time.time()),
        }
        atomic_write(SEARCH_STATE, json.dumps(record, indent=2) + "\n")
        try:
            record["files"] = atls_search.build_bundle(
                SEARCH, SEARCH_ASSETS, credentials, command, retention_days=config["retention_days"],
            )
            record["ca_fingerprint_sha256"] = command([
                "/usr/bin/openssl", "x509", "-in", str(SEARCH / "tls" / "ca.crt"),
                "-noout", "-fingerprint", "-sha256",
            ]).strip()
            record["phase"] = "prepared"
            atomic_write(SEARCH_STATE, json.dumps(record, indent=2) + "\n")
            return search_status()
        except (SetupError, ValueError, OSError) as error:
            record["phase"] = "failed"
            record["error"] = str(error)
            try:
                atomic_write(SEARCH_STATE, json.dumps(record, indent=2) + "\n")
            except OSError as journal_error:
                raise SetupError(f"{error}; also failed to persist search journal: {journal_error}") from error
            raise
    finally:
        os.close(lock)


def firewall_rule(config: Configuration, protocol: str) -> str:
    return (f'rule family="ipv4" source address="{config["trusted_ingest_cidr"]}" '
            f'destination address="{config["ingest_address"]}" '
            f'port port="514" protocol="{protocol}" accept')


def listener_protocols(config: Configuration) -> list[str]:
    return [protocol for protocol, enabled in (("tcp", config["tcp514"]), ("udp", config["udp514"])) if enabled]


def syslog_tls_record() -> dict[str, object] | None:
    if not SYSLOG_TLS_STATE.exists():
        return None
    record = mapping(json.loads(SYSLOG_TLS_STATE.read_text()), "TLS syslog journal")
    if record.get("schema_version") != 1 or record.get("phase") not in ("installing", "ready", "failed"):
        raise SetupError("Unsupported TLS syslog journal")
    ingest_network(record.get("address"), record.get("trusted_cidr"))
    return record


def syslog_tls_rule(record: dict[str, object]) -> str:
    address, cidr = ingest_network(record.get("address"), record.get("trusted_cidr"))
    return (f'rule family="ipv4" source address="{cidr}" destination address="{address}" '
            'port port="6514" protocol="tcp" accept')


def legacy_listener_endpoints(config: Configuration) -> list[tuple[str, int, str]]:
    endpoints = [(config["ingest_address"], 514, protocol) for protocol in listener_protocols(config)]
    tls = syslog_tls_record()
    if tls is not None:
        address, _ = ingest_network(tls.get("address"), tls.get("trusted_cidr"))
        endpoints.append((address, 6514, "tcp"))
    return endpoints


def additional_listener_state(record: dict[str, object] | None = None) -> tuple[list[atls_listeners.Listener], list[atls_listeners.Binding]]:
    if record is None:
        if not RUNTIME_STATE.exists():
            return [], []
        record = runtime_record()
    value = record.get("additional_listeners")
    if value is None:
        return [], []
    state = mapping(value, "Additional listeners")
    if set(state) != {"listeners", "bindings"}:
        raise SetupError("Invalid additional listener state")
    listeners = atls_listeners.listeners(state["listeners"])
    return listeners, atls_listeners.bindings(state["bindings"], listeners)


def additional_endpoints(record: dict[str, object] | None = None) -> list[tuple[str, int, str]]:
    listeners, bindings = additional_listener_state(record)
    by_name = {item["name"]: item for item in listeners}
    return [(binding["address"], by_name[binding["name"]]["port"],
             "tcp" if by_name[binding["name"]]["protocol"] == "tls" else by_name[binding["name"]]["protocol"])
            for binding in bindings]


def listener_endpoints(config: Configuration) -> list[tuple[str, int, str]]:
    return legacy_listener_endpoints(config) + additional_endpoints()


def additional_firewall_rules(record: dict[str, object] | None = None) -> list[str]:
    listeners, bindings = additional_listener_state(record)
    by_name = {item["name"]: item for item in listeners}
    rules = []
    for binding in bindings:
        spec = by_name[binding["name"]]
        rules.append(
            f'rule family="ipv{spec["family"]}" source address="{spec["trusted_cidr"]}" '
            f'destination address="{binding["address"]}" port port="{spec["port"]}" '
            f'protocol="{"tcp" if spec["protocol"] == "tls" else spec["protocol"]}" accept'
        )
    return rules


def verify_syslog_tls(record: dict[str, object]) -> None:
    if record.get("phase") != "ready":
        raise SetupError("TLS syslog configuration is incomplete; inspect its journal before recovery")
    manifest = mapping(record.get("files"), "TLS syslog manifest")
    if set(manifest) != set(SYSLOG_TLS_SECRETS.values()):
        raise SetupError("TLS syslog certificate manifest is incomplete")
    for filename, digest in manifest.items():
        path = SYSLOG_TLS_PRIVATE / filename
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600 or
                hashlib.sha256(path.read_bytes()).hexdigest() != digest):
            raise SetupError(f"TLS syslog credentials have drifted: {filename}")
    info = SYSLOG_TLS_OVERRIDE.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o644 or
            hashlib.sha256(SYSLOG_TLS_OVERRIDE.read_bytes()).hexdigest() != record.get("override_sha256")):
        raise SetupError("TLS syslog Vector service configuration has drifted")
    for filename in ("server.crt", "syslog-ca.crt"):
        command(["/usr/bin/openssl", "x509", "-in", str(SYSLOG_TLS_PRIVATE / filename),
                 "-noout", "-checkend", "0"])


def verify_additional_tls_certificate(certificate: Path, listeners: list[atls_listeners.Listener],
                                      bindings: list[atls_listeners.Binding]) -> None:
    names = {item["name"] for item in listeners if item["protocol"] == "tls"}
    addresses = {item["address"] for item in bindings if item["name"] in names}
    if not addresses:
        return
    _, ip_names = certificate_names(certificate)
    try:
        covered = {str(ipaddress.ip_address(name)) for name in ip_names}
    except ValueError as error:
        raise SetupError("Certificate contains an invalid IP subject alternative name") from error
    missing = sorted(addresses - covered)
    if missing:
        raise SetupError(f"Shared TLS certificate does not cover additional listener addresses: {', '.join(missing)}")


def syslog_tls_status() -> dict[str, object]:
    record = syslog_tls_record()
    if record is None:
        if SYSLOG_TLS_PRIVATE.exists() or SYSLOG_TLS_OVERRIDE.exists():
            return {"enabled": False, "phase": "orphaned", "recovery_required": True}
        runtime = runtime_status() if appliance() else {}
        return {"enabled": False, "phase": "unconfigured",
                "configuration_available": runtime.get("enabled") is True and runtime.get("phase") == "ready"}
    if record.get("phase") != "ready":
        return {"enabled": False, "phase": record["phase"], "error": record.get("error"),
                "recovery_required": True}
    runtime_configuration(runtime_record())
    return {"enabled": True, "phase": "ready", "configuration_available": True,
            "address": record["address"], "trusted_cidr": record["trusted_cidr"],
            "server": certificate_details(SYSLOG_TLS_PRIVATE / "server.crt"),
            "client_ca": certificate_details(SYSLOG_TLS_PRIVATE / "syslog-ca.crt")}


def configure_syslog_tls(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("TLS syslog configuration is allowed only on an enrolled bootc appliance")
    request = mapping(value, "TLS syslog configuration")
    if (set(request) != {"confirmation", "address", "trusted_cidr", "certificate", "key", "client_ca"} or
            request["confirmation"] != "CONFIGURE TLS SYSLOG"):
        raise SetupError("Explicit CONFIGURE TLS SYSLOG confirmation and all TLS fields are required")
    address, cidr = ingest_network(request["address"], request["trusted_cidr"])
    material = {}
    for field, filename in (("certificate", "server.crt"), ("key", "server.key"), ("client_ca", "syslog-ca.crt")):
        text = request[field]
        if not isinstance(text, str) or not text or len(text.encode()) > 1024 * 1024:
            raise SetupError("Each TLS PEM file must be nonempty and no larger than 1 MiB")
        material[filename] = text
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require_network_recovery_complete()
        if interface_change_pending():
            raise SetupError("Finish or inspect the pending interface change before changing TLS listeners")
        runtime = runtime_record()
        if runtime.get("phase") != "ready":
            raise SetupError("TLS syslog requires healthy activated logging, outside disk preservation")
        config = runtime_configuration(runtime)
        if max(usage_percent(config).values()) >= 90:
            raise SetupError("TLS syslog cannot start while disk preservation is required")
        if address not in inventory()["ingest_addresses"]:
            raise SetupError("TLS syslog address is not currently assigned")
        previous = syslog_tls_record()
        if (address, 6514, "tcp") in additional_endpoints(runtime):
            raise SetupError("TLS syslog would conflict with an additional listener")
        if previous is None and (SYSLOG_TLS_PRIVATE.exists() or SYSLOG_TLS_OVERRIDE.exists()):
            raise SetupError("Orphaned TLS syslog files require recovery inspection")
        record: dict[str, object] = {
            "schema_version": 1, "phase": "installing", "address": address, "trusted_cidr": cidr,
            "audit_uid": Path("/proc/self/loginuid").read_text().strip(), "updated_at": int(time.time()),
        }
        existing = set(command(["/usr/bin/podman", "secret", "ls", "--format", "{{.Name}}"]).splitlines())
        expected_secrets = set(SYSLOG_TLS_SECRETS) if previous is not None else set()
        if existing & set(SYSLOG_TLS_SECRETS) != expected_secrets:
            raise SetupError("TLS syslog secrets are missing or already exist; inspect before recovery")
        rule = syslog_tls_rule(record)
        if previous is None or rule != syslog_tls_rule(previous):
            if firewall_query(rule) or firewall_query(rule, permanent=True):
                raise SetupError("TLS syslog firewall rule already exists; inspect before configuration")
        with tempfile.TemporaryDirectory(prefix="atls-syslog-tls-", dir="/run") as temporary:
            directory = Path(temporary)
            for filename, text in material.items():
                atomic_write(directory / filename, text)
            validate_certificate_files(directory / "server.crt", directory / "server.key", address=address)
            additional, bindings = additional_listener_state(runtime)
            if any(item["protocol"] == "tls" for item in additional):
                desired = atls_listeners.resolve(additional, network_inventory())
                verify_additional_tls_certificate(directory / "server.crt", additional, bindings + desired)
            # Use one explicit CA so its trust and expiry can be audited without ambiguity.
            ca_text = material["syslog-ca.crt"]
            if (ca_text.count("-----BEGIN CERTIFICATE-----") != 1 or
                    re.sub(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", "",
                           ca_text, flags=re.DOTALL).strip()):
                raise SetupError("Client CA must contain exactly one PEM CA certificate")
            ca = directory / "syslog-ca.crt"
            command(["/usr/bin/openssl", "verify", "-check_ss_sig", "-CAfile", str(ca), str(ca)])
            ca_details = command(["/usr/bin/openssl", "x509", "-in", str(ca), "-noout", "-text"])
            if "CA:TRUE" not in ca_details:
                raise SetupError("Client CA certificate must have CA:TRUE basic constraints")
            command(["/usr/bin/openssl", "x509", "-in", str(ca), "-noout",
                     "-checkend", str(CERTIFICATE_RENEW_BEFORE)])
            command(["/usr/bin/openssl", "verify", "-purpose", "sslserver", "-CAfile", str(ca),
                     "-untrusted", str(directory / "server.crt"), str(directory / "server.crt")])
        try:
            ingress(config, False)
            ingress(config, False, permanent=True)
            command(["/usr/bin/systemctl", "stop", "atls-vector.service"])
            atomic_write(SYSLOG_TLS_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")
            SYSLOG_TLS_PRIVATE.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(SYSLOG_TLS_PRIVATE, 0o700)
            for name, filename in SYSLOG_TLS_SECRETS.items():
                atomic_write(SYSLOG_TLS_PRIVATE / filename, material[filename])
                if previous is not None:
                    command(["/usr/bin/podman", "secret", "rm", name])
                command(["/usr/bin/podman", "secret", "create", name, str(SYSLOG_TLS_PRIVATE / filename)])
            override = (VECTOR_ASSETS / "syslog-tls.container.conf").read_text()
            SYSLOG_TLS_OVERRIDE.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            atomic_write(SYSLOG_TLS_OVERRIDE, override, 0o644)
            files = {"vector/syslog-tls.yaml": (VECTOR_ASSETS / "syslog-tls.yaml").read_text().replace(
                "127.0.0.1:6514", f"{address}:6514")}
            if not listener_protocols(config) and previous is None:
                for filename in ("envelope.yaml", "search-sink.yaml", "health-metrics.yaml"):
                    files[f"vector/{filename}"] = (VECTOR_ASSETS / filename).read_text().replace(
                        "max_size: 536870912", f'max_size: {budgets(config)["buffers"] * 4 // 5}')
            (ETC / "vector").mkdir(mode=0o755, exist_ok=True)
            manifest = mapping(runtime.get("files"), "Runtime manifest")
            for relative, text in files.items():
                atomic_write(ETC / relative, text, 0o644)
                manifest[relative] = hashlib.sha256(text.encode()).hexdigest()
            runtime["files"] = manifest
            save_runtime(runtime)
            record.update(
                phase="ready", files={name: hashlib.sha256(text.encode()).hexdigest() for name, text in material.items()},
                override_sha256=hashlib.sha256(override.encode()).hexdigest(),
            )
            atomic_write(SYSLOG_TLS_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")
            atomic_write(ETC / "vector/ready", "")
            command(["/usr/bin/systemctl", "daemon-reload"])
            command(["/usr/bin/systemctl", "start", "atls-vector.service"])
            wait_vector(config)
            ingress(config, True, permanent=True)
            ingress(config, True)
            return syslog_tls_status()
        except (SetupError, ValueError, OSError) as error:
            record.update(phase="failed", error=str(error))
            cleanup_errors = []
            for operation in (
                lambda: command(["/usr/bin/systemctl", "stop", "atls-vector.service"]),
                lambda: ingress(config, False), lambda: ingress(config, False, permanent=True),
            ):
                try:
                    operation()
                except (SetupError, ValueError, OSError) as cleanup_error:
                    cleanup_errors.append(str(cleanup_error))
            record["cleanup_errors"] = cleanup_errors
            atomic_write(SYSLOG_TLS_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")
            raise SetupError(f"{error}" + (f"; cleanup failed: {cleanup_errors}" if cleanup_errors else "")) from error
    finally:
        os.close(lock)


def firewall_query(rule: str, *, permanent: bool = False) -> bool:
    args = ["/usr/bin/firewall-cmd", "--zone=public"]
    if permanent:
        args.append("--permanent")
    args.append(f"--query-rich-rule={rule}")
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired as error:
        raise SetupError("Firewall query timed out") from error
    if result.returncode not in (0, 1):
        raise SetupError(f"Firewall query failed: {result.stderr.strip()}")
    return result.returncode == 0


def firewall_port_query(port: int, *, permanent: bool = False) -> bool:
    args = ["/usr/bin/firewall-cmd", "--zone=public"]
    if permanent:
        args.append("--permanent")
    args.append(f"--query-port={port}/tcp")
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired as error:
        raise SetupError("Firewall query timed out") from error
    if result.returncode not in (0, 1):
        raise SetupError(f"Firewall query failed: {result.stderr.strip()}")
    return result.returncode == 0


def ingress(config: Configuration, enabled: bool, *, permanent: bool = False) -> None:
    rules = [firewall_rule(config, protocol) for protocol in listener_protocols(config)]
    tls = syslog_tls_record()
    if tls is not None:
        rules.append(syslog_tls_rule(tls))
    rules.extend(additional_firewall_rules())
    for rule in rules:
        if firewall_query(rule, permanent=permanent) == enabled:
            continue
        args = ["/usr/bin/firewall-cmd", "--zone=public"]
        if permanent:
            args.append("--permanent")
        args.append(f'--{"add" if enabled else "remove"}-rich-rule={rule}')
        command(args, timeout=30)


def runtime_record() -> dict[str, object]:
    record = mapping(json.loads(RUNTIME_STATE.read_text()), "Runtime journal")
    if record.get("schema_version") != 1:
        raise SetupError("Unsupported runtime journal version")
    return record


def save_runtime(record: dict[str, object]) -> None:
    record["updated_at"] = int(time.time())
    atomic_write(RUNTIME_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")


def search_processing(value: object) -> dict[str, object]:
    request = mapping(value, "Search processing")
    transports = ("syslog_tcp", "syslog_udp", "syslog_tls")
    if set(request) == {"labels", "cisco", "vrl"}:
        labels = mapping(request["labels"], "Source labels")
        if set(labels) != set(transports):
            raise SetupError("A label is required for each syslog transport")
        request = {"inputs": {name: {"label": labels[name], "cisco": request["cisco"], "vrl": request["vrl"]}
                              for name in transports}}
    if set(request) not in ({"inputs"}, {"inputs", "listeners"}):
        raise SetupError("Search processing has missing or unknown fields")
    inputs = mapping(request["inputs"], "Search inputs")
    if set(inputs) != set(transports):
        raise SetupError("Search processing requires settings for each syslog transport")
    overrides = mapping(request.get("listeners", {}), "Additional listener processing")
    if len(overrides) > 16 or any(not re.fullmatch(r"[a-z][a-z0-9_]{0,23}", name) for name in overrides):
        raise SetupError("Invalid additional listener processing names")

    def normalize(name: str, value: object) -> dict[str, object]:
        settings = mapping(value, f"{name} search processing")
        if set(settings) != {"label", "cisco", "vrl"}:
            raise SetupError(f"{name}: search processing has missing or unknown fields")
        label = settings["label"]
        if (not isinstance(label, str) or len(label.encode()) > 128 or
                any(ord(char) < 32 for char in label)):
            raise SetupError("Source labels must be text of at most 128 bytes without control characters")
        if not isinstance(settings["cisco"], bool):
            raise SetupError("Cisco extraction must be a boolean")
        vrl = settings["vrl"]
        if not isinstance(vrl, str) or len(vrl.encode()) > 16384:
            raise SetupError("Custom VRL must be text of at most 16 KiB per input")
        return {"label": label, "cisco": settings["cisco"], "vrl": vrl}

    return {"inputs": {name: normalize(name, inputs[name]) for name in transports},
            "listeners": {name: normalize(name, value) for name, value in overrides.items()}}


def search_processing_yaml(settings: dict[str, object]) -> str:
    normalized = search_processing(settings)
    inputs = mapping(normalized["inputs"], "Search inputs")
    overrides = mapping(normalized["listeners"], "Additional listener processing")
    builtin_branches: list[str] = []
    custom_branches: list[str] = []
    conditions = [(f'%atls_listener == {json.dumps(name)}', value) for name, value in overrides.items()]
    conditions.extend((f'.transport == {json.dumps(name)}', value) for name, value in inputs.items())
    for condition, value in conditions:
        item = mapping(value, "Search processing settings")
        lines: list[str] = []
        label = item["label"]
        if label:
            lines.append(f'.source_label = {json.dumps(label, ensure_ascii=False)}')
        if not item["cisco"]:
            lines.append('.atls_skip_cisco = true')
        vrl = item["vrl"]
        builtin_branches.append(f'if {condition} {{\n{"; ".join(lines) or "."}\n}}')
        custom_branches.append(f'if {condition} {{\n{vrl or "."}\n}}')
    builtin = " else ".join(builtin_branches)
    custom = " else ".join(custom_branches) + ' else { log("ATLS unknown syslog transport", level: "error"); abort }'
    return (
        "transforms:\n"
        "  search_enrichment:\n"
        "    type: remap\n"
        "    inputs: [raw_envelope]\n"
        f"    source: {json.dumps(builtin, ensure_ascii=False)}\n"
        "  search_custom:\n"
        "    type: remap\n"
        "    inputs: [search_enrichment]\n"
        "    drop_on_error: true\n"
        "    drop_on_abort: true\n"
        "    reroute_dropped: true\n"
        f"    source: {json.dumps(custom, ensure_ascii=False)}\n"
        "  search_custom_failed:\n"
        "    type: remap\n"
        "    inputs: [search_custom.dropped]\n"
        '    source: \'del(.metadata); log("ATLS custom search transform failed; indexing unmodified event", level: "error")\'\n'
    )


def runtime_configuration(record: dict[str, object]) -> Configuration:
    config = configuration(record.get("configuration"))
    storage = storage_status()
    if not storage["ready"] or config != storage.get("configuration"):
        raise SetupError("Runtime plan does not match healthy dedicated storage")
    if not search_status().get("retention_prepared"):
        raise SetupError("Prepared search credentials or retention are unavailable")
    manifest = mapping(record.get("files"), "Runtime manifest")
    expected = {"opensearch/opensearch.yml"}
    if listener_endpoints(config):
        expected.update(("vector/envelope.yaml", "vector/search-sink.yaml"))
        if "search_processing" in record:
            search_processing(record["search_processing"])
            expected.add("vector/search-processing.yaml")
        if "vector/health-metrics.yaml" in manifest:
            expected.add("vector/health-metrics.yaml")
        expected.update(f"vector/syslog-{protocol}.yaml" for protocol in listener_protocols(config))
    additional, resolved = additional_listener_state(record)
    expected.update(atls_listeners.render(additional, resolved, VECTOR_ASSETS))
    tls = syslog_tls_record()
    if tls is not None:
        verify_syslog_tls(tls)
        expected.add("vector/syslog-tls.yaml")
    archive = archive_service_record()
    if archive is not None:
        if archive.get("phase") != "ready" or not listener_endpoints(config):
            raise SetupError("Archive installation is incomplete; recovery inspection is required")
        if not archive_storage_status().get("ready"):
            raise SetupError("Dedicated archive storage is unavailable")
        expected.add("vector/archive-sink.yaml")
        info = ARCHIVE_VECTOR_OVERRIDE.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o644 or
                hashlib.sha256(ARCHIVE_VECTOR_OVERRIDE.read_bytes()).hexdigest() != archive.get("override_sha256")):
            raise SetupError("Archive Vector service configuration has drifted")
    if set(manifest) != expected:
        raise SetupError("Runtime configuration manifest is incomplete or unsupported")
    for relative, digest in manifest.items():
        path = ETC / relative
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o644 or
                hashlib.sha256(path.read_bytes()).hexdigest() != digest):
            raise SetupError(f"Runtime configuration has drifted: {relative}")
    return config


def usage_percent(config: Configuration) -> dict[str, float]:
    result: dict[str, float] = {}
    pools = [("search", 100), ("buffers", 101)]
    archive = archive_service_record()
    if archive is not None and archive.get("phase") == "ready":
        pools.append(("archive", 102))
    for pool, project in pools:
        report = command(["/usr/sbin/xfs_quota", "-x", "-c", "report -p -b -n -N", str(pool_path(pool))])
        rows = [line.split() for line in report.splitlines() if line.split() and line.split()[0] == f"#{project}"]
        if len(rows) != 1 or len(rows[0]) < 4:
            raise SetupError(f"{pool}: cannot read project quota usage")
        budget = budgets(config)["future_archive" if pool == "archive" else pool]
        result[pool] = int(rows[0][1]) * 1024 / budget * 100
    space = os.statvfs("/var")
    result["os"] = (1 - space.f_bavail / space.f_blocks) * 100
    return result


def runtime_status() -> dict[str, object]:
    if not RUNTIME_STATE.exists():
        if any((ETC / name).exists() for name in ("enrolled", "runtime-ready", "opensearch", "vector")):
            return {"enabled": False, "phase": "orphaned", "recovery_required": True,
                    "error": "Runtime configuration exists without its journal"}
        prepared = search_status()
        available = prepared.get("retention_prepared") is True
        return {"enabled": False, "phase": "unconfigured", "activation_available": available,
                "configuration": storage_status().get("configuration") if available else None}
    record = runtime_record()
    if record.get("phase") not in ("ready", "preservation"):
        return {"enabled": False, "phase": record.get("phase"), "error": record.get("error"),
                "recovery_required": True}
    config = runtime_configuration(record)
    services = {}
    for name in ("opensearch", "vector"):
        services[name] = command(["/usr/bin/systemctl", "show", f"atls-{name}.service",
                                  "--property=ActiveState", "--value"]).strip()
    return {"enabled": True, "phase": record["phase"], "services": services,
            "usage_percent": usage_percent(config), "configuration": config,
            "guardrail_level": record.get("guardrail_level"), "last_checked_at": record.get("updated_at"),
            "ingest_paused": record["phase"] == "preservation"}


def verify_search_processing_mapping() -> None:
    def verify_mappings(value: object) -> None:
        mappings = mapping(value, "Search mappings")
        properties = mapping(mappings.get("properties"), "Search mapping properties")
        source_label = properties.get("source_label")
        cisco_option = properties.get("atls_skip_cisco")
        if (mappings.get("dynamic") not in (True, "true") or
                not isinstance(source_label, dict) or source_label.get("type") != "keyword" or
                not isinstance(cisco_option, dict) or cisco_option.get("type") != "boolean"):
            raise SetupError("Search processing requires a new installation with compatible index mappings")

    prepared = mapping(json.loads((SEARCH / "log-template.json").read_text()), "Prepared index template")
    verify_mappings(mapping(prepared.get("template"), "Prepared template").get("mappings"))
    aliases = mapping(atls_search.api(SEARCH, "GET", "_alias/atls-logs-write"), "Write alias")
    write_indices = []
    for name, value in aliases.items():
        alias = mapping(mapping(mapping(value, "Index alias").get("aliases"), "Aliases").get("atls-logs-write"),
                        "Write alias")
        if alias.get("is_write_index") is True:
            write_indices.append(name)
    if len(write_indices) != 1 or not re.fullmatch(r"atls-logs-[0-9]+", write_indices[0]):
        raise SetupError("Search processing requires one recognized active write index")
    index = write_indices[0]
    current = mapping(atls_search.api(SEARCH, "GET", f"{index}/_mapping"), "Current index mapping")
    verify_mappings(mapping(current.get(index), "Write index").get("mappings"))
    current_settings = mapping(atls_search.api(SEARCH, "GET", f"{index}/_settings?flat_settings=true"),
                               "Current index settings")
    settings = mapping(mapping(current_settings.get(index), "Write index").get("settings"), "Index settings")
    if settings.get("index.default_pipeline") != "atls-log-enrichment-v1":
        raise SetupError("The write index does not use the expected enrichment pipeline")
    templates = mapping(atls_search.api(SEARCH, "GET", "_index_template/atls-logs"), "Index templates")
    entries = templates.get("index_templates")
    if not isinstance(entries, list) or len(entries) != 1:
        raise SetupError("Search processing requires the ATLS rollover template")
    template = mapping(mapping(entries[0], "Index template").get("index_template"), "Index template")
    if template.get("index_patterns") != prepared.get("index_patterns"):
        raise SetupError("The rollover template does not match the prepared index patterns")
    rollover = mapping(template.get("template"), "Rollover template")
    verify_mappings(rollover.get("mappings"))
    rollover_settings = mapping(rollover.get("settings"), "Rollover settings")
    nested_settings = rollover_settings.get("index")
    pipeline_name = (nested_settings.get("default_pipeline") if isinstance(nested_settings, dict)
                     else rollover_settings.get("index.default_pipeline"))
    if pipeline_name != "atls-log-enrichment-v1":
        raise SetupError("The rollover template does not use the expected enrichment pipeline")
    prepared_pipeline = mapping(json.loads((SEARCH / "log-enrichment-pipeline.json").read_text()),
                                "Prepared enrichment pipeline")
    if "atls_skip_cisco" not in json.dumps(prepared_pipeline.get("processors")):
        raise SetupError("Search processing requires the current Cisco enrichment pipeline")
    installed = mapping(atls_search.api(SEARCH, "GET", "_ingest/pipeline/atls-log-enrichment-v1"),
                        "Installed enrichment pipeline")
    pipeline = mapping(installed.get("atls-log-enrichment-v1"), "Enrichment pipeline")
    if pipeline.get("processors") != prepared_pipeline.get("processors"):
        raise SetupError("Search enrichment pipeline differs from the prepared configuration")


def search_processing_status() -> dict[str, object]:
    status = runtime_status()
    if not status.get("enabled") or status.get("phase") != "ready":
        return {"configuration_available": False, "phase": status.get("phase"),
                "error": status.get("error")}
    record = runtime_record()
    config = runtime_configuration(record)
    if not listener_endpoints(config):
        return {"configuration_available": False, "phase": "no-listeners"}
    verify_search_processing_mapping()
    settings = record.get("search_processing", {
        "labels": {"syslog_tcp": "", "syslog_udp": "", "syslog_tls": ""},
        "cisco": True, "vrl": "",
    })
    additional, _ = additional_listener_state(record)
    normalized = search_processing(settings)
    return {"configuration_available": True, "phase": "ready", "settings": normalized,
            "additional_listeners": [{"name": item["name"], "protocol": item["protocol"]} for item in additional],
            "revision": search_processing_revision(normalized, additional)}


def search_processing_revision(settings: dict[str, object], listeners: list[atls_listeners.Listener]) -> str:
    return hashlib.sha256(json.dumps([settings, listeners], sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate_vector_configuration(manifest: dict[str, object], replacements: dict[str, str | None]) -> None:
    vector_files = {Path(relative).name for relative in manifest if relative.startswith("vector/")}
    actual_files = {path.name for path in (ETC / "vector").iterdir()
                    if path.suffix in (".yaml", ".yml", ".toml", ".json")}
    if actual_files != vector_files:
        raise SetupError("Unmanaged Vector configuration requires inspection before making changes")
    with tempfile.TemporaryDirectory(prefix="atls-vector-validation-", dir="/run") as temporary:
        directory = Path(temporary)
        directory.chmod(0o755)
        replaced_names = {Path(relative).name for relative in replacements}
        for name in vector_files - replaced_names:
            (directory / name).write_bytes((ETC / "vector" / name).read_bytes())
        for relative, text in replacements.items():
            if text is not None:
                (directory / Path(relative).name).write_text(text)
        for path in directory.iterdir():
            path.chmod(0o644)
        command(["/usr/bin/podman", "run", "--rm", "--pull=never", "--network=none",
                 "--read-only", "--user=65532:65532", "--cap-drop=all",
                 "--security-opt=no-new-privileges", "--memory=256m", "--pids-limit=100",
                 "--volume", f"{directory}:/etc/vector:ro,Z", IMAGES["vector"],
                 "validate", "--no-environment", "--config-dir", "/etc/vector"])


def configure_search_processing(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Search processing is allowed only on an enrolled bootc appliance")
    request = mapping(value, "Search processing request")
    if set(request) != {"confirmation", "settings", "revision"} or request["confirmation"] != "CONFIGURE SEARCH PROCESSING":
        raise SetupError("Explicit CONFIGURE SEARCH PROCESSING confirmation is required")
    settings = search_processing(request["settings"])
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = runtime_record()
        if record.get("phase") != "ready":
            raise SetupError("Search processing requires healthy activated logging")
        config = runtime_configuration(record)
        additional, bindings = additional_listener_state(record)
        current = search_processing(record.get("search_processing", {
            "labels": {"syslog_tcp": "", "syslog_udp": "", "syslog_tls": ""}, "cisco": True, "vrl": ""}))
        if request["revision"] != search_processing_revision(current, additional):
            raise SetupError("Search processing or listeners changed since the last refresh; refresh before retrying")
        if set(mapping(settings["listeners"], "Additional listener processing")) - {item["name"] for item in additional}:
            raise SetupError("Search processing refers to an unknown additional listener")
        if not listener_endpoints(config):
            raise SetupError("Configure a syslog listener before search processing")
        verify_search_processing_mapping()
        if max(usage_percent(config).values()) >= 90:
            raise SetupError("Search processing cannot change while disk preservation is required")
        manifest = mapping(record.get("files"), "Runtime manifest")
        sink = (ETC / "vector/search-sink.yaml").read_text()
        old_inputs = "      - raw_envelope"
        new_inputs = "      - search_custom\n      - search_custom_failed"
        if "search_processing" in record:
            if sink.count(new_inputs) != 1:
                raise SetupError("Search sink inputs do not match the saved processing configuration")
            sink = sink.replace(new_inputs, old_inputs)
        if sink.count(old_inputs) != 1:
            raise SetupError("Search sink inputs do not match the expected configuration")
        sink = sink.replace(old_inputs, new_inputs)
        processing = search_processing_yaml(settings)
        extra_files = atls_listeners.render(additional, bindings, VECTOR_ASSETS)
        replacements = {"vector/search-sink.yaml": sink, "vector/search-processing.yaml": processing, **extra_files}
        validate_vector_configuration(manifest, replacements)
        record["phase"] = "configuring-search-processing"
        save_runtime(record)
        try:
            ingress(config, False)
            ingress(config, False, permanent=True)
            command(["/usr/bin/systemctl", "stop", "atls-vector.service"])
            for relative, text in replacements.items():
                atomic_write(ETC / relative, text, 0o644)
                manifest[relative] = hashlib.sha256(text.encode()).hexdigest()
            record.update(files=manifest, search_processing=settings)
            save_runtime(record)
            command(["/usr/bin/systemctl", "start", "atls-vector.service"])
            wait_vector(config)
            record["phase"] = "ready"
            save_runtime(record)
            ingress(config, True, permanent=True)
            ingress(config, True)
        except (SetupError, ValueError, OSError) as error:
            errors = []
            for operation in (lambda: command(["/usr/bin/systemctl", "stop", "atls-vector.service"]),
                              lambda: ingress(config, False), lambda: ingress(config, False, permanent=True)):
                try:
                    operation()
                except (SetupError, ValueError, OSError) as cleanup_error:
                    errors.append(str(cleanup_error))
            record.update(phase="failed", error=str(error), cleanup_errors=errors)
            save_runtime(record)
            raise SetupError(f"{error}" + (f"; cleanup failed: {errors}" if errors else "")) from error
        return search_processing_status()
    finally:
        os.close(lock)


def additional_listeners_status() -> dict[str, object]:
    interfaces = network_inventory()
    status = runtime_status()
    if not status.get("enabled") or status.get("phase") != "ready":
        return {"configuration_available": False, "phase": status.get("phase"),
                "error": status.get("error"), "interfaces": interfaces, "listeners": [], "bindings": []}
    record = runtime_record()
    config = runtime_configuration(record)
    listeners, bindings = additional_listener_state(record)
    return {"configuration_available": bool(legacy_listener_endpoints(config)), "phase": "ready",
            "interfaces": interfaces, "listeners": listeners, "bindings": bindings,
            "revision": additional_listeners_revision(listeners)}


def additional_listeners_revision(listeners: list[atls_listeners.Listener]) -> str:
    return hashlib.sha256(json.dumps(listeners, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def apply_additional_listeners(record: dict[str, object], config: Configuration,
                               listeners: list[atls_listeners.Listener],
                               resolved: list[atls_listeners.Binding], *, paused: bool) -> None:
    if not legacy_listener_endpoints(config):
        raise SetupError("An existing plaintext or TLS syslog listener is required")
    if any(item["protocol"] == "tls" for item in listeners):
        tls = syslog_tls_record()
        if tls is None or tls.get("phase") != "ready":
            raise SetupError("Configure the shared mutual-TLS listener and credentials first")
        verify_additional_tls_certificate(SYSLOG_TLS_PRIVATE / "server.crt", listeners, resolved)
    candidate = {**record, "additional_listeners": {"listeners": listeners, "bindings": resolved}}
    if "search_processing" in record:
        overrides = mapping(search_processing(record["search_processing"])["listeners"], "Additional listener processing")
        if set(overrides) - {item["name"] for item in listeners}:
            raise SetupError("Remove the listener's search processing override before removing the listener")
    endpoints = legacy_listener_endpoints(config) + additional_endpoints(candidate)
    if len(set(endpoints)) != len(endpoints):
        raise SetupError("Two syslog listeners would bind the same address, protocol and port")
    old_rules = set(additional_firewall_rules(record))
    for rule in set(additional_firewall_rules(candidate)) - old_rules:
        if firewall_query(rule) or firewall_query(rule, permanent=True):
            raise SetupError("An additional listener firewall rule already exists; inspect before configuring")
    previous, old_bindings = additional_listener_state(record)
    old_files = atls_listeners.render(previous, old_bindings, VECTOR_ASSETS)
    new_files = atls_listeners.render(listeners, resolved, VECTOR_ASSETS)
    manifest = mapping(record.get("files"), "Runtime manifest")
    replacements: dict[str, str | None] = {name: None for name in old_files}
    replacements.update(new_files)
    validate_vector_configuration(manifest, replacements)
    record["phase"] = "configuring-additional-listeners"
    save_runtime(record)
    try:
        ingress(config, False)
        ingress(config, False, permanent=True)
        command(["/usr/bin/systemctl", "stop", "atls-vector.service"])
        for relative in old_files.keys() - new_files.keys():
            (ETC / relative).unlink()
            del manifest[relative]
        for relative, text in new_files.items():
            atomic_write(ETC / relative, text, 0o644)
            manifest[relative] = hashlib.sha256(text.encode()).hexdigest()
        record.update(files=manifest, additional_listeners=candidate["additional_listeners"])
        save_runtime(record)
        if not paused:
            command(["/usr/bin/systemctl", "start", "atls-vector.service"])
            wait_vector(config)
        record["phase"] = "preservation" if paused else "ready"
        save_runtime(record)
        ingress(config, True, permanent=True)
        if not paused:
            ingress(config, True)
    except (SetupError, ValueError, OSError) as error:
        errors = []
        for operation in (lambda: command(["/usr/bin/systemctl", "stop", "atls-vector.service"]),
                          lambda: ingress(config, False), lambda: ingress(config, False, permanent=True)):
            try:
                operation()
            except (SetupError, ValueError, OSError) as cleanup_error:
                errors.append(str(cleanup_error))
        record.update(phase="failed", error=str(error), cleanup_errors=errors)
        save_runtime(record)
        raise SetupError(f"{error}" + (f"; cleanup failed: {errors}" if errors else "")) from error


def configure_additional_listeners(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Additional listeners are allowed only on an enrolled bootc appliance")
    request = mapping(value, "Additional listener request")
    if set(request) != {"confirmation", "listeners", "revision"} or request["confirmation"] != "CONFIGURE LISTENERS":
        raise SetupError("Explicit CONFIGURE LISTENERS confirmation is required")
    listeners = atls_listeners.listeners(request["listeners"])
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require_network_recovery_complete()
        if interface_change_pending():
            raise SetupError("Finish or inspect the pending interface change before changing listeners")
        record = runtime_record()
        if record.get("phase") != "ready":
            raise SetupError("Additional listeners require healthy activated logging")
        config = runtime_configuration(record)
        current, _ = additional_listener_state(record)
        if request["revision"] != additional_listeners_revision(current):
            raise SetupError("Additional listeners changed since the last refresh; refresh before retrying")
        if max(usage_percent(config).values()) >= 90:
            raise SetupError("Listeners cannot change while disk preservation is required")
        interfaces = network_inventory()
        if any(spec["interface"] not in {item["name"] for item in interfaces} for spec in listeners):
            raise SetupError("Each selected interface must currently exist")
        resolved = atls_listeners.resolve(listeners, interfaces)
        apply_additional_listeners(record, config, listeners, resolved, paused=False)
        return additional_listeners_status()
    finally:
        os.close(lock)


def dashboards_endpoint() -> tuple[str, str]:
    address, network = atls_dashboards.management_endpoint(MANAGEMENT_ZONE.read_text())
    if address not in inventory()["ingest_addresses"]:
        raise SetupError("The enrolled management address is no longer assigned")
    if command(["/usr/bin/firewall-cmd", "--get-default-zone"]).strip() != "public":
        raise SetupError("Expected the enrolled public firewall zone")
    active = command(["/usr/bin/firewall-cmd", "--get-active-zones"])
    zones = [line.split()[0] for line in active.splitlines() if line and not line[0].isspace()]
    if zones != ["public"]:
        raise SetupError("Unexpected active firewall zones; inspect management exposure")
    rule = atls_dashboards.firewall_rule(address, network, 9090)
    if not firewall_query(rule) or not firewall_query(rule, permanent=True):
        raise SetupError("The active and permanent Cockpit management rules do not match enrollment")
    for permanent in (False, True):
        args = ["/usr/bin/firewall-cmd", "--zone=public"]
        if permanent:
            args.append("--permanent")
        for option in ("--list-ports", "--list-forward-ports"):
            if command([*args, option]).strip():
                raise SetupError("Unexpected public firewall ports or forwarding; inspect management exposure")
        if set(command([*args, "--list-services"]).split()) - {"dhcpv6-client"}:
            raise SetupError("Unexpected public firewall services; inspect management exposure")
        for rule in command([*args, "--list-rich-rules"]).splitlines():
            if "service name=" in rule or "forward-port " in rule:
                raise SetupError("Unexpected public firewall service or forwarding rule")
            for first, last in re.findall(r'port="([0-9]+)(?:-([0-9]+))?" protocol="tcp"', rule):
                if int(first) <= 5601 <= int(last or first):
                    raise SetupError("A Dashboards firewall rule already exists; inspect management exposure")
    if command(["/usr/bin/firewall-cmd", "--direct", "--get-all-rules"]).strip():
        raise SetupError("Direct firewall rules require inspection before Dashboards installation")
    return address, network


def dashboards_status() -> dict[str, object]:
    if not DASHBOARDS_STATE.exists():
        if DASHBOARDS_CERT.exists() or (ETC / "dashboards").exists():
            raise SetupError("Dashboards files exist without a journal; recovery inspection is required")
        runtime = runtime_status()
        if not runtime.get("enabled"):
            return {"enabled": False, "phase": "unconfigured", "installation_available": False}
        if mapping(runtime.get("services"), "Runtime services").get("opensearch") != "active":
            return {"enabled": False, "phase": "unconfigured", "installation_available": False}
        address, network = dashboards_endpoint()
        return {"enabled": False, "phase": "unconfigured", "installation_available": True,
                "address": address, "trusted_cidr": network}
    record = mapping(json.loads(DASHBOARDS_STATE.read_text()), "Dashboards journal")
    schema_version = record.get("schema_version")
    if schema_version not in (1, 2):
        raise SetupError("Unsupported Dashboards journal version")
    if record.get("phase") != "ready":
        return {"enabled": False, "phase": record.get("phase"), "error": record.get("error"),
                "recovery_required": True}
    address, network, fingerprint = record.get("address"), record.get("trusted_cidr"), record.get("fingerprint")
    if not isinstance(address, str) or not isinstance(network, str) or not isinstance(fingerprint, str):
        raise SetupError("Incomplete Dashboards journal")
    if not DASHBOARDS_CERT.is_file() or not (ETC / "dashboards/ready").is_file():
        raise SetupError("Dashboards certificate or ready marker is missing")
    if schema_version == 1:
        rule = atls_dashboards.firewall_rule(address, network, 5601)
        if not firewall_query(rule) or not firewall_query(rule, permanent=True):
            raise SetupError("Legacy Dashboards management firewall rules are missing")
        return {
            "enabled": True, "phase": "ready", "address": address, "trusted_cidr": network,
            "fingerprint": fingerprint, "service": command([
                "/usr/bin/systemctl", "show", "atls-dashboards.service",
                "--property=ActiveState", "--value",
            ]).strip(), "public_access": False, "certificate_source": "unknown",
        }
    try:
        hostname = atls_dashboards.public_hostname(record.get("public_hostname"))
    except ValueError as error:
        raise SetupError("Invalid public Dashboards hostname in the installation journal") from error
    if not firewall_port_query(5601) or not firewall_port_query(5601, permanent=True):
        raise SetupError("Public Dashboards firewall port is missing; recovery inspection is required")
    service = command(["/usr/bin/systemctl", "show", "atls-dashboards.service",
                       "--property=ActiveState", "--value"]).strip()
    return {"enabled": True, "phase": "ready", "address": address, "trusted_cidr": network,
            "fingerprint": fingerprint, "service": service, "public_access": True,
            "public_hostname": hostname, "certificate_source": record.get("certificate_source", "unknown"),
            **certificate_details(DASHBOARDS_CERT)}


def wait_dashboards(address: str, hostname: str) -> None:
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=str(DASHBOARDS_CERT))
    if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN

    class BoundHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw = socket.create_connection((address, self.port), self.timeout, self.source_address)
            self.sock = context.wrap_socket(raw, server_hostname=self.host)

    deadline = time.monotonic() + 180
    last_error = "Dashboards has not responded"
    while time.monotonic() < deadline:
        connection = BoundHTTPSConnection(hostname, 5601, timeout=5, context=context)
        try:
            connection.request("GET", "/app/login")
            response = connection.getresponse()
            if response.status == 200:
                command(["/usr/bin/systemctl", "is-active", "--quiet", "atls-dashboards.service"])
                return
            last_error = f"Dashboards returned HTTP {response.status}"
        except (http.client.HTTPException, OSError, TimeoutError) as error:
            last_error = str(error)
        finally:
            connection.close()
        time.sleep(2)
    raise SetupError(f"Dashboards readiness timed out: {last_error}")


def write_cockpit_material(certificate: str, key: str) -> None:
    atomic_write(COCKPIT_CERT, certificate, 0o644)
    atomic_write(COCKPIT_KEY, key, 0o640)
    os.chown(COCKPIT_KEY, 0, 65532)
    command(["/usr/sbin/restorecon", str(COCKPIT_CERT), str(COCKPIT_KEY)])


def restore_certificate_journal(path: Path, previous: str | None) -> None:
    if previous is None:
        path.unlink(missing_ok=True)
    else:
        atomic_write(path, previous)


def replace_cockpit_material(
    certificate: str, key: str, details: dict[str, object], address: str, source: str,
) -> None:
    previous_certificate, previous_key = COCKPIT_CERT.read_text(), COCKPIT_KEY.read_text()
    previous_state = CERTIFICATES_STATE.read_text() if CERTIFICATES_STATE.exists() else None
    if source == "customer":
        save_certificate_source("cockpit", source, details, address=address)
    try:
        write_cockpit_material(certificate, key)
        command(["/usr/bin/systemctl", "restart", "atls-cockpit.service"], timeout=180)
        command(["/usr/bin/systemctl", "is-active", "--quiet", "atls-cockpit.service"])
        if source != "customer":
            save_certificate_source("cockpit", source, details, address=address)
    except (SetupError, OSError) as error:
        rollback_errors: list[str] = []
        try:
            write_cockpit_material(previous_certificate, previous_key)
            restore_certificate_journal(CERTIFICATES_STATE, previous_state)
            command(["/usr/bin/systemctl", "restart", "atls-cockpit.service"], timeout=180)
            command(["/usr/bin/systemctl", "is-active", "--quiet", "atls-cockpit.service"])
        except (SetupError, OSError) as rollback_error:
            rollback_errors.append(str(rollback_error))
        if rollback_errors:
            raise SetupError(f"{error}; Cockpit certificate rollback failed: {rollback_errors}") from error
        raise SetupError(f"Cockpit certificate was not changed: {error}") from error


def dashboard_secrets(certificate: Path, key: Path) -> None:
    names = ("atls-dashboards-cert", "atls-dashboards-key")
    existing = set(command([
        "/usr/bin/podman", "secret", "ls", "--format", "{{.Name}}",
    ]).splitlines())
    for name in names:
        if name in existing:
            command(["/usr/bin/podman", "secret", "rm", name])
    for name, path in zip(names, (certificate, key)):
        command(["/usr/bin/podman", "secret", "create", name, str(path)])


def replace_dashboards_material(
    certificate: str, key: str, details: dict[str, object], source: str,
) -> None:
    previous_journal = DASHBOARDS_STATE.read_text()
    record = mapping(json.loads(previous_journal), "Dashboards journal")
    if record.get("schema_version") != 2 or record.get("phase") != "ready":
        raise SetupError("Certificate replacement requires a ready public Dashboards installation")
    address, hostname = record.get("address"), record.get("public_hostname")
    if not isinstance(address, str) or not isinstance(hostname, str):
        raise SetupError("Public Dashboards journal is incomplete")
    if not DASHBOARDS_CERT.is_file() or not DASHBOARDS_KEY.is_file():
        raise SetupError("Persistent Dashboards certificate key is missing; inspect before recovery")
    previous_certificate, previous_key = DASHBOARDS_CERT.read_text(), DASHBOARDS_KEY.read_text()
    existing_secrets = set(command([
        "/usr/bin/podman", "secret", "ls", "--format", "{{.Name}}",
    ]).splitlines())
    if not {"atls-dashboards-cert", "atls-dashboards-key"} <= existing_secrets:
        raise SetupError("Dashboards certificate secrets are missing; inspect before recovery")
    service = command([
        "/usr/bin/systemctl", "show", "atls-dashboards.service", "--property=ActiveState", "--value",
    ]).strip()
    was_active = service == "active"
    if source == "customer":
        record["certificate_source"] = source
        atomic_write(DASHBOARDS_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")
    try:
        with tempfile.TemporaryDirectory(prefix="atls-dashboard-certificate-", dir="/run") as temporary:
            staged_certificate, staged_key = (
                Path(temporary) / name for name in ("server.crt", "server.key")
            )
            atomic_write(staged_certificate, certificate)
            atomic_write(staged_key, key)
            command(["/usr/bin/systemctl", "stop", "atls-dashboards.service"], timeout=180)
            dashboard_secrets(staged_certificate, staged_key)
            atomic_write(DASHBOARDS_CERT, certificate)
            atomic_write(DASHBOARDS_KEY, key)
            command(["/usr/sbin/restorecon", str(DASHBOARDS_CERT), str(DASHBOARDS_KEY)])
            if was_active:
                command(["/usr/bin/systemctl", "start", "atls-dashboards.service"], timeout=180)
                wait_dashboards(address, hostname)
        record["certificate_source"] = source
        record["fingerprint"] = details["fingerprint"]
        record["expires_at"] = details["expires_at"]
        atomic_write(DASHBOARDS_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")
    except (SetupError, OSError) as error:
        rollback_errors: list[str] = []
        try:
            command(["/usr/bin/systemctl", "stop", "atls-dashboards.service"], timeout=180)
            with tempfile.TemporaryDirectory(prefix="atls-dashboard-rollback-", dir="/run") as temporary:
                old_certificate, old_key = (
                    Path(temporary) / name for name in ("server.crt", "server.key")
                )
                atomic_write(old_certificate, previous_certificate)
                atomic_write(old_key, previous_key)
                dashboard_secrets(old_certificate, old_key)
            atomic_write(DASHBOARDS_CERT, previous_certificate)
            atomic_write(DASHBOARDS_KEY, previous_key)
            command(["/usr/sbin/restorecon", str(DASHBOARDS_CERT), str(DASHBOARDS_KEY)])
            restore_certificate_journal(DASHBOARDS_STATE, previous_journal)
            if was_active:
                command(["/usr/bin/systemctl", "start", "atls-dashboards.service"], timeout=180)
                wait_dashboards(address, hostname)
        except (SetupError, OSError) as rollback_error:
            rollback_errors.append(str(rollback_error))
        if rollback_errors:
            raise SetupError(f"{error}; Dashboards certificate rollback failed: {rollback_errors}") from error
        raise SetupError(f"Dashboards certificate was not changed: {error}") from error


def replace_certificate(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Certificate replacement is allowed only on an enrolled bootc appliance")
    request = mapping(value, "Certificate replacement")
    if set(request) != {"service", "certificate", "private_key"}:
        raise SetupError("Certificate replacement requires service, certificate, and private_key")
    service, certificate, key = request["service"], request["certificate"], request["private_key"]
    if service not in ("cockpit", "dashboards") or not isinstance(certificate, str) or \
            not isinstance(key, str) or len(certificate) > 1024 * 1024 or len(key) > 1024 * 1024:
        raise SetupError("Select a supported service and provide certificate and key files no larger than 1 MiB")
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SetupError("Another setup or certificate operation is in progress") from error
        require_network_recovery_complete()
        with tempfile.TemporaryDirectory(prefix="atls-certificate-upload-", dir="/run") as temporary:
            cert_path, key_path = Path(temporary) / "uploaded.crt", Path(temporary) / "uploaded.key"
            atomic_write(cert_path, certificate)
            atomic_write(key_path, key)
            if service == "cockpit":
                address, _ = atls_dashboards.management_endpoint(MANAGEMENT_ZONE.read_text())
                details = validate_certificate_files(cert_path, key_path, address=address)
                replace_cockpit_material(certificate, key, details, address, "customer")
            else:
                if not DASHBOARDS_STATE.is_file():
                    raise SetupError("Dashboards is not installed")
                record = mapping(json.loads(DASHBOARDS_STATE.read_text()), "Dashboards journal")
                if record.get("schema_version") != 2 or record.get("phase") != "ready":
                    raise SetupError("Certificate replacement requires a ready public Dashboards installation")
                address, hostname = record.get("address"), record.get("public_hostname")
                if not isinstance(address, str) or not isinstance(hostname, str):
                    raise SetupError("Public Dashboards journal is incomplete")
                details = validate_certificate_files(cert_path, key_path, hostname=hostname)
                replace_dashboards_material(certificate, key, details, "customer")
        return certificates_status()
    finally:
        os.close(lock)


def renew_one_certificate(service: str) -> dict[str, object]:
    state = certificate_state()
    entries = mapping(state["certificates"], "Certificate entries")
    if service == "cockpit":
        entry = mapping(entries.get("cockpit", {}), "Cockpit certificate entry")
        if entry.get("source") != "generated":
            raise SetupError("Cockpit certificate is not managed as generated; replace it explicitly")
        address, _ = atls_dashboards.management_endpoint(MANAGEMENT_ZONE.read_text())
        certificate, key, details = create_self_signed_certificate("ATLS-Start", address)
        replace_cockpit_material(certificate, key, details, address, "generated")
    elif service == "dashboards":
        if not DASHBOARDS_STATE.is_file():
            raise SetupError("Dashboards is not installed")
        record = mapping(json.loads(DASHBOARDS_STATE.read_text()), "Dashboards journal")
        if record.get("schema_version") != 2 or record.get("phase") != "ready":
            raise SetupError("Automatic renewal requires a ready public Dashboards installation")
        if record.get("certificate_source") != "generated":
            raise SetupError("Dashboards certificate is customer-managed; replace it explicitly")
        address, hostname = record.get("address"), record.get("public_hostname")
        if not isinstance(address, str) or not isinstance(hostname, str):
            raise SetupError("Public Dashboards journal is incomplete")
        certificate, key, details = create_self_signed_certificate(
            "ATLS-Dashboards", address, hostname=hostname,
        )
        replace_dashboards_material(certificate, key, details, "generated")
    else:
        raise SetupError("Unsupported certificate service")
    return certificates_status()


def renew_certificates() -> dict[str, object]:
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        require_network_recovery_complete()
        renewed: list[str] = []
        skipped: list[str] = []
        status = certificates_status()
        for service in ("cockpit", "dashboards"):
            certificate = mapping(status[service], f"{service} certificate status")
            if not certificate.get("configured") or certificate.get("source") != "generated":
                skipped.append(service)
                continue
            expires_at = certificate.get("expires_at")
            if not isinstance(expires_at, str):
                raise SetupError(f"Invalid {service} certificate expiry")
            try:
                expires = datetime.fromisoformat(expires_at)
            except ValueError as error:
                raise SetupError(f"Invalid {service} certificate expiry") from error
            if expires.tzinfo is None:
                raise SetupError(f"Invalid {service} certificate expiry")
            if (expires - datetime.now(timezone.utc)).total_seconds() > CERTIFICATE_RENEW_BEFORE:
                skipped.append(service)
                continue
            renew_one_certificate(service)
            renewed.append(service)
        return {"renewed": renewed, "skipped": skipped}
    finally:
        os.close(lock)


def renew_certificate(value: object) -> dict[str, object]:
    request = mapping(value, "Certificate renewal")
    service = request.get("service")
    if set(request) != {"service"} or not isinstance(service, str):
        raise SetupError("Certificate renewal requires a service name")
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SetupError("Another setup or certificate operation is in progress") from error
        require_network_recovery_complete()
        return renew_one_certificate(service)
    finally:
        os.close(lock)


def start_dashboards() -> dict[str, object]:
    if not appliance():
        raise SetupError("Dashboards startup is allowed only on an enrolled bootc appliance")
    if not DASHBOARDS_STATE.is_file():
        raise SetupError("Dashboards installation journal is missing; recovery inspection is required")
    record = mapping(json.loads(DASHBOARDS_STATE.read_text()), "Dashboards journal")
    schema_version = record.get("schema_version")
    if schema_version not in (1, 2) or record.get("phase") != "ready":
        raise SetupError("Dashboards installation is incomplete; recovery inspection is required")
    address, network, fingerprint = record.get("address"), record.get("trusted_cidr"), record.get("fingerprint")
    if not isinstance(address, str) or not isinstance(network, str) or not isinstance(fingerprint, str):
        raise SetupError("Incomplete Dashboards journal")
    if not DASHBOARDS_CERT.is_file() or not (ETC / "dashboards/ready").is_file():
        raise SetupError("Dashboards certificate or ready marker is missing")
    if schema_version == 1:
        rule = atls_dashboards.firewall_rule(address, network, 5601)
        if not firewall_query(rule) or not firewall_query(rule, permanent=True):
            raise SetupError("Dashboards firewall rules are missing; recovery inspection is required")
    elif not firewall_port_query(5601) or not firewall_port_query(5601, permanent=True):
        raise SetupError("Public Dashboards firewall port is missing; recovery inspection is required")
    command(["/usr/bin/systemctl", "start", "atls-dashboards.service"], timeout=180)
    return dashboards_status()


def install_dashboards(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Dashboards installation is allowed only on an enrolled bootc appliance")
    request = mapping(value, "Dashboards installation")
    if set(request) != {"confirmation", "address", "trusted_cidr", "public_hostname"} or \
            request["confirmation"] != "INSTALL PUBLIC DASHBOARDS":
        raise SetupError("Explicit INSTALL PUBLIC DASHBOARDS confirmation is required")
    try:
        hostname = atls_dashboards.public_hostname(request["public_hostname"])
    except ValueError as error:
        raise SetupError(str(error)) from error
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require_network_recovery_complete()
        if DASHBOARDS_STATE.exists() or DASHBOARDS_CERT.exists() or (ETC / "dashboards").exists():
            raise SetupError("Dashboards setup already exists; inspect its status before recovery")
        status = dashboards_status()
        if not status.get("installation_available"):
            raise SetupError("Activate logging and start OpenSearch before installing Dashboards")
        address, network = str(status["address"]), str(status["trusted_cidr"])
        if request["address"] != address or request["trusted_cidr"] != network:
            raise SetupError("Management network changed; check Dashboards status and confirm the current plan")
        existing_secrets = set(command(["/usr/bin/podman", "secret", "ls", "--format", "{{.Name}}"]).splitlines())
        if existing_secrets & set(DASHBOARDS_SECRETS) or "atls-search-ca" not in existing_secrets:
            raise SetupError("Dashboards or search secrets are missing or already exist; inspect before recovery")
        command(["/usr/bin/systemctl", "is-active", "--quiet", "atls-opensearch.service"])
        api = lambda method, resource, body: atls_search.api(SEARCH, method, resource, body)
        atls_dashboards.check_security(api)
        record: dict[str, object] = {
            "schema_version": 2, "phase": "installing", "address": address, "trusted_cidr": network,
            "public_hostname": hostname, "certificate_source": "generated",
            "audit_uid": Path("/proc/self/loginuid").read_text().strip(), "created_at": int(time.time()),
        }
        atomic_write(DASHBOARDS_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")
        runtime_port_added = False
        permanent_port_added = False
        try:
            command(["/usr/bin/podman", "load", "--input", atls_platform.image_path("dashboards")], timeout=180)
            command(["/usr/bin/podman", "image", "inspect", DASHBOARDS_IMAGE], timeout=15)
            with tempfile.TemporaryDirectory(prefix="atls-dashboards-", dir="/run") as temporary:
                directory = Path(temporary)
                key, certificate, config = (directory / name for name in ("server.key", "server.crt", "config.json"))
                certificate_pem, key_pem, details = create_self_signed_certificate(
                    "ATLS-Dashboards", address, hostname=hostname,
                )
                atomic_write(certificate, certificate_pem)
                atomic_write(key, key_pem)
                password = secrets.token_hex(32)
                atomic_write(config, atls_dashboards.configuration(
                    address, hostname, password, secrets.token_hex(32),
                ))
                atomic_write(DASHBOARDS_CERT, certificate_pem)
                atomic_write(DASHBOARDS_KEY, key_pem)
                record["fingerprint"] = details["fingerprint"]
                record["expires_at"] = details["expires_at"]
                for name, path in zip(DASHBOARDS_SECRETS, (config, certificate, key)):
                    command(["/usr/bin/podman", "secret", "create", name, str(path)])
                atls_dashboards.provision_security(api, password)
            (ETC / "dashboards").mkdir(mode=0o755)
            atomic_write(ETC / "dashboards/ready", "")
            command(["/usr/bin/systemctl", "daemon-reload"])
            command(["/usr/bin/systemctl", "start", "atls-dashboards.service"], timeout=180)
            wait_dashboards(address, hostname)
            atls_dashboards.bootstrap_default(api, address, hostname, str(DASHBOARDS_CERT),
                                             log_views=search_status().get("enrichment_prepared") is True)
            command(["/usr/bin/firewall-cmd", "--zone=public", "--permanent", "--add-port=5601/tcp"])
            permanent_port_added = True
            command(["/usr/bin/firewall-cmd", "--zone=public", "--add-port=5601/tcp"])
            runtime_port_added = True
            record["phase"] = "ready"
            atomic_write(DASHBOARDS_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")
            return dashboards_status()
        except (SetupError, ValueError, OSError, urllib.error.URLError) as error:
            record.update(phase="failed", error=str(error))
            cleanup_errors = []
            for operation in (
                lambda: command(["/usr/bin/systemctl", "stop", "atls-dashboards.service"]),
                lambda: (ETC / "dashboards/ready").unlink(missing_ok=True),
                lambda: command(["/usr/bin/firewall-cmd", "--zone=public", "--remove-port=5601/tcp"])
                if runtime_port_added and firewall_port_query(5601) else None,
                lambda: command(["/usr/bin/firewall-cmd", "--zone=public", "--permanent", "--remove-port=5601/tcp"])
                if permanent_port_added and firewall_port_query(5601, permanent=True) else None,
            ):
                try:
                    operation()
                except (SetupError, OSError) as cleanup_error:
                    cleanup_errors.append(str(cleanup_error))
            record["cleanup_errors"] = cleanup_errors
            atomic_write(DASHBOARDS_STATE, json.dumps(record, sort_keys=True, indent=2) + "\n")
            raise SetupError(f"{error}" + (f"; cleanup failed: {cleanup_errors}" if cleanup_errors else "")) from error
    finally:
        os.close(lock)


def wait_search(*, initialized: bool) -> None:
    deadline = time.monotonic() + 180
    last_error = "Search has not responded"
    while time.monotonic() < deadline:
        try:
            response = atls_search.api(
                SEARCH, "GET", "_cluster/health?wait_for_status=yellow&timeout=5s" if initialized else "",
            )
            if not initialized:
                return
            health = mapping(response, "Search health")
            if health.get("status") in ("yellow", "green") and health.get("timed_out") is False:
                return
            last_error = f"Search shard recovery is incomplete: {health.get('status')}"
        except urllib.error.HTTPError as error:
            if not initialized and error.code == 503:
                return
            last_error = f"Search returned HTTP {error.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            last_error = str(error)
        time.sleep(2)
    raise SetupError(f"Search readiness timed out: {last_error}")


def listener_socket_address(address: str, port: int) -> str:
    ip = ipaddress.ip_address(address)
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def wait_vector(config: Configuration) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        listening = all(
            listener_socket_address(address, port) in command([
                "/usr/sbin/ss", "--no-header", "--listening", "--numeric", f"--{protocol}",
            ]).split()
            for address, port, protocol in listener_endpoints(config)
        )
        if listening:
            command(["/usr/bin/systemctl", "is-active", "--quiet", "atls-vector.service"])
            return
        time.sleep(1)
    raise SetupError("Vector did not bind every selected listener")


def bootstrap_search(record: dict[str, object]) -> None:
    cluster_names = re.findall(r"^cluster\.name:\s*(atls-simple|atls-start)\s*$",
                               (SEARCH / "opensearch.yml").read_text(), re.MULTILINE)
    if len(cluster_names) != 1:
        raise SetupError("Prepared search cluster name is missing or unsupported")
    cluster_name = cluster_names[0]
    name = f"atls-bootstrap-{uuid.uuid4().hex}"
    sources = [SEARCH / "tls" / filename for filename in ("ca.crt", "admin.crt", "admin.key")]
    sources.extend(SEARCH / "security" / f"{filename}.yml" for filename in atls_search.SECURITY_FILES)
    names = [f"{name}-{number}" for number in range(len(sources))]
    record.update(bootstrap_container=name, bootstrap_secrets=names)
    save_runtime(record)
    created = []
    try:
        mounts = []
        for secret, source in zip(names, sources):
            command(["/usr/bin/podman", "secret", "create", secret, str(source)])
            created.append(secret)
            directory = "admin" if source.parent.name == "tls" else "bootstrap"
            mounts.extend(("--secret", f"{secret},type=mount,target=/{directory}/{source.name},uid=1000,gid=1000,mode=0400"))
        command([
            "/usr/bin/podman", "run", "--rm", f"--name={name}", "--pull=never", "--network=host",
            "--user=1000:1000", "--cap-drop=all", "--security-opt=no-new-privileges",
            "--memory=384m", "--env=JAVA_OPTS=-Xms32m -Xmx128m",
            *mounts, "--entrypoint=/usr/share/opensearch/plugins/opensearch-security/tools/securityadmin.sh",
            IMAGES["opensearch"], "-h", "localhost", "-p", "9200", "-cn", cluster_name, "-cd", "/bootstrap",
            "-cacert", "/admin/ca.crt", "-cert", "/admin/admin.crt", "-key", "/admin/admin.key",
        ], timeout=180)
    finally:
        errors = []
        try:
            command(["/usr/bin/podman", "rm", "--force", "--ignore", name])
        except (SetupError, OSError) as error:
            errors.append(str(error))
        for secret in created:
            try:
                command(["/usr/bin/podman", "secret", "rm", secret])
            except (SetupError, OSError) as error:
                errors.append(str(error))
        if errors:
            raise SetupError(f"Bootstrap resource cleanup failed; inspect {name}: {errors}")


def activate_runtime(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Activation is allowed only on an enrolled bootc appliance, never a build host")
    if value != {"confirmation": "ACTIVATE LOGGING"}:
        raise SetupError("Explicit ACTIVATE LOGGING confirmation is required")
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require_network_recovery_complete()
        if interface_change_pending():
            raise SetupError("Finish or inspect the pending interface change before activating logging")
        if (RUNTIME_STATE.exists() or any((ETC / name).exists() for name in
                                        ("enrolled", "runtime-ready", "opensearch", "vector"))):
            raise SetupError("Runtime setup already exists; inspect runtime status; do not repeat activation")
        prepared = search_status()
        if not prepared.get("retention_prepared"):
            raise SetupError("Prepare current-version search credentials and retention before activation")
        config = configuration(storage_status().get("configuration"))
        host = inventory()
        if listener_protocols(config) and config["ingest_address"] not in host["ingest_addresses"]:
            raise SetupError("Planned ingest address is no longer assigned")
        if host["os_free_bytes"] < 20 * GIB:
            raise SetupError("Activation requires at least 20 GiB free on /var")
        for pool in ("search", "buffers"):
            if any((pool_path(pool) / "data").iterdir()):
                raise SetupError(f"{pool}: activation refuses pre-existing application data")
        command(["/usr/bin/firewall-cmd", "--state"], timeout=15)
        if command(["/usr/bin/firewall-cmd", "--get-default-zone"]).strip() != "public":
            raise SetupError("Expected the enrolled public firewall zone")
        for protocol in listener_protocols(config):
            rule = firewall_rule(config, protocol)
            if firewall_query(rule) or firewall_query(rule, permanent=True):
                raise SetupError("Ingest firewall rule already exists; recovery inspection is required")
        existing_secrets = set(command(["/usr/bin/podman", "secret", "ls", "--format", "{{.Name}}"]).splitlines())
        if existing_secrets & SECRETS.keys():
            raise SetupError("Runtime secrets already exist; recovery inspection is required")
        record: dict[str, object] = {
            "schema_version": 1, "phase": "activating", "configuration": config,
            "audit_uid": Path("/proc/self/loginuid").read_text().strip(), "created_at": int(time.time()),
        }
        save_runtime(record)
        try:
            for name, image in IMAGES.items():
                command(["/usr/bin/podman", "load", "--input", atls_platform.image_path(name)], timeout=180)
                command(["/usr/bin/podman", "image", "inspect", image], timeout=15)
            for name, filename in SECRETS.items():
                command(["/usr/bin/podman", "secret", "create", name, str(SEARCH / "tls" / filename)])
            for name in ("opensearch", "vector"):
                (ETC / name).mkdir(mode=0o755)
                os.chmod(ETC / name, 0o755)
            files = {"opensearch/opensearch.yml": (SEARCH / "opensearch.yml").read_text()}
            if listener_protocols(config):
                for filename in ("envelope.yaml", "search-sink.yaml", "health-metrics.yaml"):
                    files[f"vector/{filename}"] = (VECTOR_ASSETS / filename).read_text().replace(
                        "max_size: 536870912", f'max_size: {budgets(config)["buffers"] * 4 // 5}')
                for protocol in listener_protocols(config):
                    filename = f"syslog-{protocol}.yaml"
                    files[f"vector/{filename}"] = (VECTOR_ASSETS / filename).read_text().replace(
                        "127.0.0.1:514", f'{config["ingest_address"]}:514')
            for relative, text in files.items():
                atomic_write(ETC / relative, text, 0o644)
            record["files"] = {relative: hashlib.sha256(text.encode()).hexdigest() for relative, text in files.items()}
            save_runtime(record)
            atomic_write(ETC / "enrolled", "")
            atomic_write(ETC / "opensearch/ready", "")
            command(["/usr/bin/systemctl", "daemon-reload"])
            command(["/usr/bin/systemctl", "start", "atls-opensearch.service"])
            wait_search(initialized=False)
            bootstrap_search(record)
            wait_search(initialized=True)
            resources = [("_plugins/_ism/policies/atls-retention", "retention-policy.json")]
            if prepared.get("enrichment_prepared"):
                resources.append(("_ingest/pipeline/atls-log-enrichment-v1", "log-enrichment-pipeline.json"))
            resources.extend([
                ("_index_template/atls-logs", "log-template.json"),
                ("atls-logs-000001", "bootstrap-index.json"),
            ])
            for resource, filename in resources:
                atls_search.api(SEARCH, "PUT", resource, json.loads((SEARCH / filename).read_text()))
            installed = mapping(atls_search.api(SEARCH, "GET", "_plugins/_ism/policies/atls-retention"), "Installed policy")
            policy = mapping(installed.get("policy"), "Installed retention")
            expected_policy = mapping(json.loads((SEARCH / "retention-policy.json").read_text())["policy"], "Expected retention")
            if policy.get("states") != expected_policy["states"]:
                raise SetupError("Installed retention policy does not match the prepared policy")
            aliases = mapping(atls_search.api(SEARCH, "GET", "_alias/atls-logs-write"), "Write alias")
            index = mapping(aliases.get("atls-logs-000001"), "Initial index")
            alias = mapping(mapping(index.get("aliases"), "Initial aliases").get("atls-logs-write"), "Initial writer")
            if alias.get("is_write_index") is not True:
                raise SetupError("Initial index is not the log write alias")
            if listener_protocols(config):
                atomic_write(ETC / "vector/ready", "")
                command(["/usr/bin/systemctl", "start", "atls-vector.service"])
                wait_vector(config)
            ingress(config, True, permanent=True)
            ingress(config, True)
            record.update(phase="ready", guardrail_level="normal")
            save_runtime(record)
            atomic_write(ETC / "runtime-ready", "")
            command(["/usr/bin/systemctl", "start", "atls-guardrails.timer"])
            return runtime_status()
        except (SetupError, ValueError, OSError, urllib.error.URLError) as error:
            record.update(phase="failed", error=str(error))
            cleanup_errors = []
            for operation in (
                lambda: command(["/usr/bin/systemctl", "stop", "atls-vector.service", "atls-opensearch.service"]),
                lambda: ingress(config, False), lambda: ingress(config, False, permanent=True),
            ):
                try:
                    operation()
                except (SetupError, OSError) as cleanup_error:
                    cleanup_errors.append(str(cleanup_error))
            record["cleanup_errors"] = cleanup_errors
            save_runtime(record)
            raise SetupError(f"{error}" + (f"; cleanup failed: {cleanup_errors}" if cleanup_errors else "")) from error
    finally:
        os.close(lock)


def guard_runtime(*, boot: bool = False) -> dict[str, object]:
    if not appliance():
        raise SetupError("Runtime control is allowed only on an enrolled bootc appliance")
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = runtime_record()
        if record.get("phase") not in ("ready", "preservation"):
            raise SetupError("Runtime activation is incomplete; recovery inspection is required")
        config: Configuration | None = None
        try:
            config = runtime_configuration(record)
            percent = max(usage_percent(config).values())
            paused = percent >= 90 or (record["phase"] == "preservation" and percent >= 75)
            if boot:
                ingress(config, False)
                command(["/usr/bin/systemctl", "start", "atls-opensearch.service"])
                wait_search(initialized=True)
            additional, current_bindings = additional_listener_state(record)
            if additional:
                desired_bindings = atls_listeners.resolve(additional, network_inventory())
                if desired_bindings != current_bindings:
                    apply_additional_listeners(record, config, additional, desired_bindings, paused=paused)
            if paused:
                command(["/usr/bin/systemctl", "stop", "atls-vector.service"])
                ingress(config, False)
            elif listener_endpoints(config):
                if any(address not in inventory()["ingest_addresses"]
                       for address, _, _ in legacy_listener_endpoints(config)):
                    raise SetupError("Planned ingest address is no longer assigned")
                command(["/usr/bin/systemctl", "start", "atls-vector.service"])
                if boot or record["phase"] == "preservation":
                    wait_vector(config)
                ingress(config, True)
            level = "preservation" if paused else ("critical" if percent >= 80 else "warning" if percent >= 70 else "normal")
            if level != record.get("guardrail_level"):
                print(f"ATLS disk guardrail: {level}; peak usage {percent:.1f}%; ingest paused={paused}", file=sys.stderr)
            record.update(phase="preservation" if paused else "ready", guardrail_level=level)
            save_runtime(record)
            return runtime_status()
        except (SetupError, ValueError, OSError) as error:
            cleanup_errors: list[str] = []
            try:
                command(["/usr/bin/systemctl", "stop", "atls-vector.service"])
            except (SetupError, OSError) as stop_error:
                cleanup_errors.append(str(stop_error))
            try:
                ingress(config if config is not None else configuration(record.get("configuration")), False)
            except (SetupError, ValueError, OSError) as firewall_error:
                cleanup_errors.append(str(firewall_error))
            failure = str(error)
            if cleanup_errors:
                failure += f"; fail-closed cleanup failed: {'; '.join(cleanup_errors)}"
            record.update(phase="failed", error=failure)
            save_runtime(record)
            if cleanup_errors:
                raise SetupError(failure) from error
            raise
    finally:
        os.close(lock)


def prepare_storage(value: object) -> dict[str, object]:
    if not appliance():
        raise SetupError("Disk preparation is allowed only on an enrolled bootc appliance, never a build host")
    request = mapping(value, "Storage preparation")
    if set(request) != {"configuration", "preview_id", "confirmation"}:
        raise SetupError("Storage preparation has missing or unknown fields")
    config = configuration(request["configuration"])
    lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if STATE.exists():
            raise SetupError("Storage journal already exists; inspect storage status instead of repeating disk preparation")
        host = inventory()
        plan = preview(config, host)
        authorization = mapping(plan["provisioning"], "Storage confirmation")
        if (not plan["resource_checks_passed"] or request["preview_id"] != authorization["preview_id"] or
                request["confirmation"] != authorization["confirmation_phrase"]):
            raise SetupError("Blocked, stale, or unconfirmed storage plan; preview and explicitly confirm again")
        disk = next(disk for disk in host["disks"] if disk["path"] == config["data_disk"])
        fd = os.open(disk["path"], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert_disk_identity(disk, fd)
            # Re-probe after taking the device lock; never force-wipe signatures.
            if mapping(run_json(["/usr/sbin/wipefs", "--json", "--no-act", "--", disk["path"]]),
                       "Disk signatures").get("signatures") != []:
                raise SetupError("Disk is not empty")
            if VG in command(["/usr/sbin/vgs", "--noheadings", "-o", "vg_name"], timeout=15).split():
                raise SetupError("Reserved volume-group name already exists")
            if named_volumes() & {"atls-opensearch-data", "atls-vector-data"}:
                raise SetupError("Reserved Podman volumes already exist; inspect and preserve their data before setup")
            original_fstab = FSTAB.read_text()
            if FSTAB.is_symlink() or "# BEGIN ATLS STORAGE" in original_fstab:
                raise SetupError("Existing or redirected storage mount configuration requires review")
            for pool in ("search", "buffers"):
                path = pool_path(pool)
                if path.exists() or path.is_symlink() or str(path) in original_fstab:
                    raise SetupError(f"Storage destination already exists: {path}")
            STATE.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(STATE.parent, 0o700)
            state: dict[str, object] = {
                "schema_version": 1, "phase": "preparing", "configuration": config,
                "disk_identity": disk, "preview_id": request["preview_id"],
                "audit_uid": Path("/proc/self/loginuid").read_text().strip(),
            }
            save_state(state)
            atomic_write(STATE.parent / "fstab.before", original_fstab)

            def step(name: str, args: list[str]) -> str:
                assert_disk_identity(disk, fd)
                state["step"] = name
                save_state(state)
                return command(args)

            try:
                step("creating-physical-volume", [
                    "/usr/sbin/pvcreate", "--devices", disk["path"], "--zero", "y", disk["path"],
                ])
                step("creating-volume-group", [
                    "/usr/sbin/vgcreate", "--devices", disk["path"], "--physicalextentsize", "4M", VG, disk["path"],
                ])
                uuids: dict[str, str] = {}
                for pool, project, owner in (("search", 100, 1000), ("buffers", 101, 65532)):
                    budget = budgets(config)[pool]
                    device = f"/dev/{VG}/{pool}"
                    step(f"creating-{pool}-volume", [
                        "/usr/sbin/lvcreate", "--name", pool, "--size", f"{volume_bytes(budget)}B",
                        "--devices", disk["path"], "--wipesignatures", "n", VG, disk["path"],
                    ])
                    step(f"formatting-{pool}", ["/usr/sbin/mkfs.xfs", device])
                    uuids[pool] = str(uuid.UUID(command([
                        "/usr/sbin/blkid", "-p", "-s", "UUID", "-o", "value", device,
                    ]).strip()))
                    mount = pool_path(pool)
                    mount.mkdir(parents=True, mode=0o755)
                    step(f"mounting-{pool}", [
                        "/usr/bin/mount", "-t", "xfs", "-o", "nodev,nosuid,noexec,prjquota", device, str(mount),
                    ])
                    data = mount / "data"
                    data.mkdir(mode=0o750)
                    step(f"assigning-{pool}-project", [
                        "/usr/sbin/xfs_quota", "-x", "-c", f"project -s -p {data} {project}", str(mount),
                    ])
                    block_size = os.statvfs(mount).f_frsize
                    hard_limit_kib = budget // block_size * block_size // 1024
                    step(f"limiting-{pool}", [
                        "/usr/sbin/xfs_quota", "-x", "-c",
                        f"limit -p bhard={hard_limit_kib}k {project}",
                        str(mount),
                    ])
                    quota_valid(pool, budget, project)
                    space = os.statvfs(mount)
                    if space.f_bavail * space.f_frsize < budget:
                        raise SetupError(f"{pool}: formatted filesystem has insufficient usable capacity")
                    os.chown(data, owner, owner)
                state["filesystem_uuids"] = uuids
                state["step"] = "persisting-mounts"
                save_state(state)
                if FSTAB.read_text() != original_fstab:
                    raise SetupError("fstab changed during preparation; refusing to overwrite concurrent edits")
                atomic_write(FSTAB, original_fstab.rstrip() + "\n\n" + fstab_block(uuids), stat.S_IMODE(FSTAB.stat().st_mode))
                command(["/usr/sbin/restorecon", str(FSTAB)])
                command(["/usr/bin/systemctl", "daemon-reload"])
                state["phase"] = "ready"
                save_state(state)
                result = storage_status()
                atomic_write(Path("/etc/atls/storage-ready"), "")
                return result
            except (SetupError, ValueError, OSError) as error:
                state["phase"] = "failed"
                state["error"] = str(error)
                try:
                    save_state(state)
                except OSError as journal_error:
                    raise SetupError(f"{error}; also failed to persist failure journal: {journal_error}") from error
                raise
        finally:
            os.close(fd)
    finally:
        os.close(lock)


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SetupError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result


def main() -> int:
    try:
        if sys.argv[1:] in (["prepare-forensic"], ["forensic-status"]):
            raise SetupError("Forensic protection is deferred to version 2")
        elif sys.argv[1:] == ["inventory"]:
            response = {
                **inventory(),
                "profiles": {
                    key: {
                        **asdict(value),
                        "minimum_raw_disk_bytes": minimum_raw_disk_bytes(value),
                    }
                    for key, value in PROFILES.items()
                },
            }
        elif sys.argv[1:] == ["network-inventory"]:
            response = {"interfaces": network_inventory()}
        elif sys.argv[1:] in (["preview"], ["prepare-storage"], ["prepare-search"], ["activate-runtime"],
                              ["install-dashboards"], ["replace-certificate"], ["renew-certificate"],
                              ["register-cockpit-certificate"], ["configure-syslog-tls"],
                              ["configure-search-processing"], ["configure-additional-listeners"],
                              ["prepare-archive-storage"], ["install-archive"],
                              ["archive-batches"], ["replay-archive"]):
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required for setup operations")
            limit = (4_200_000 if sys.argv[1] in ("replace-certificate", "configure-syslog-tls") else
                     2_000_000 if sys.argv[1] == "configure-search-processing" else 16384)
            request = sys.stdin.buffer.read(limit + 1)
            if len(request) > limit:
                raise SetupError("Configuration exceeds the allowed size")
            value = json.loads(request, object_pairs_hook=unique_fields)
            if sys.argv[1] == "preview":
                response = preview(configuration(value), inventory())
            elif sys.argv[1] == "prepare-storage":
                response = prepare_storage(value)
            elif sys.argv[1] == "prepare-search":
                response = prepare_search(value)
            elif sys.argv[1] == "activate-runtime":
                response = activate_runtime(value)
            elif sys.argv[1] == "replace-certificate":
                response = replace_certificate(value)
            elif sys.argv[1] == "renew-certificate":
                response = renew_certificate(value)
            elif sys.argv[1] == "register-cockpit-certificate":
                response = register_cockpit_certificate(value)
            elif sys.argv[1] == "configure-syslog-tls":
                response = configure_syslog_tls(value)
            elif sys.argv[1] == "configure-search-processing":
                response = configure_search_processing(value)
            elif sys.argv[1] == "configure-additional-listeners":
                response = configure_additional_listeners(value)
            elif sys.argv[1] == "prepare-archive-storage":
                response = prepare_archive_storage(value)
            elif sys.argv[1] == "install-archive":
                response = install_archive(value)
            elif sys.argv[1] == "archive-batches":
                response = archive_batch_list(value)
            elif sys.argv[1] == "replay-archive":
                response = replay_archive(value)
            else:
                response = install_dashboards(value)
        elif sys.argv[1:] == ["additional-listeners-status"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to verify additional listeners")
            response = additional_listeners_status()
        elif sys.argv[1:] == ["search-processing-status"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to verify search processing")
            response = search_processing_status()
        elif sys.argv[1:] == ["syslog-tls-status"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to verify TLS syslog")
            response = syslog_tls_status()
        elif sys.argv[1:] == ["archive-status"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to verify the local archive")
            response = archive_status()
        elif sys.argv[1:] == ["archive-storage-plan"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to inspect archive storage")
            response = archive_storage_plan()
        elif sys.argv[1:] in (["archive-storage-status"], ["check-archive-storage"]):
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to verify archive storage")
            response = archive_storage_status()
            if sys.argv[1] == "check-archive-storage" and not response["ready"]:
                raise SetupError("Archive storage is not ready; inspect the archive storage journal")
        elif sys.argv[1:] == ["renew-certificates"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required for certificate renewal")
            response = renew_certificates()
        elif sys.argv[1:] == ["certificates-status"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to verify certificates")
            response = certificates_status()
        elif sys.argv[1:] == ["dashboards-status"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to verify Dashboards")
            response = dashboards_status()
        elif sys.argv[1:] == ["start-dashboards"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required for Dashboards startup")
            response = start_dashboards()
        elif sys.argv[1:] in (["runtime-status"], ["guard-runtime"], ["start-runtime"]):
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required for runtime operations")
            response = runtime_status() if sys.argv[1] == "runtime-status" else guard_runtime(boot=sys.argv[1] == "start-runtime")
        elif sys.argv[1:] == ["search-status"]:
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to verify search configuration")
            response = search_status()
        elif sys.argv[1:] in (["storage-status"], ["check-storage"]):
            if os.geteuid() != 0:
                raise SetupError("Administrative access is required to verify storage")
            response = storage_status()
            if sys.argv[1] == "check-storage" and not response["ready"]:
                raise SetupError("Dedicated storage is not ready; inspect the storage journal")
        else:
            raise SetupError("Usage: atls-setup inventory|network-inventory|preview|prepare-storage|storage-status|check-storage|prepare-search|search-status|activate-runtime|runtime-status|start-runtime|guard-runtime|configure-additional-listeners|additional-listeners-status|configure-search-processing|search-processing-status|configure-syslog-tls|syslog-tls-status|install-dashboards|dashboards-status|start-dashboards|certificates-status|replace-certificate|renew-certificate|renew-certificates|register-cockpit-certificate|archive-storage-plan|archive-storage-status|check-archive-storage|prepare-archive-storage|archive-status|install-archive|archive-batches|replay-archive")
        print(json.dumps(response))
        return 0
    except (SetupError, atls_archive.ArchiveError, atls_forensics.ForensicVerificationError, ValueError, OSError) as error:
        print(f"ATLS setup: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
