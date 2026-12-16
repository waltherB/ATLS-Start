#!/usr/bin/python3
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import xml.etree.ElementTree as ET

if __package__:
    from . import atls_dashboards, atls_setup as setup
else:
    sys.path.insert(0, "/usr/libexec")
    import atls_dashboards
    import atls_setup as setup


SSH_CONFIG = Path("/etc/ssh/sshd_config.d/00-atls.conf")
COCKPIT_LISTEN = Path("/etc/containers/systemd/atls-cockpit.container.d/10-listen.conf")
ISSUE = Path("/etc/issue.d/atls.issue")
JOURNAL = setup.NETWORK_CHANGE_JOURNAL
NMCLI = "/usr/bin/nmcli"
IP = "/usr/sbin/ip"
PROPERTIES = ("ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns",
              "ipv4.ignore-auto-dns", "ipv4.never-default", "connection.autoconnect")


def valid_unicast(value: str) -> ipaddress.IPv4Address:
    address = ipaddress.IPv4Address(value)
    if (address in ipaddress.IPv4Network("0.0.0.0/8") or address.is_loopback or address.is_multicast or
            address.is_link_local or address.is_reserved):
        raise setup.SetupError(f"Not a usable unicast IPv4 address: {value}")
    return address


def validated_settings(address: str, gateway: str, dns: list[str], trusted: str | None) -> tuple[str, str, list[str], str | None]:
    interface = ipaddress.IPv4Interface(address)
    ip = valid_unicast(str(interface.ip))
    if interface.network.prefixlen < 31 and ip in (interface.network.network_address, interface.network.broadcast_address):
        raise setup.SetupError("The address cannot be the subnet network or broadcast address")
    gw = valid_unicast(gateway)
    if (gw not in interface.network or gw == ip or
            (interface.network.prefixlen < 31 and
             gw in (interface.network.network_address, interface.network.broadcast_address))):
        raise setup.SetupError("The gateway must be a different address in the selected subnet")
    servers = [str(valid_unicast(value)) for value in dns]
    if not servers:
        raise setup.SetupError("At least one DNS server is required")
    network = None
    if trusted is not None:
        _, network = setup.ingest_network(str(ip), trusted)
    return str(interface), str(gw), servers, network


def management_files(old: str, new: str, trusted: str | None) -> tuple[dict[Path, str], str]:
    xml = setup.MANAGEMENT_ZONE.read_text()
    address, network = atls_dashboards.management_endpoint(xml)
    if address != old:
        raise setup.SetupError("Firewall and certificate management addresses do not match")
    root = ET.fromstring(xml)
    rules = root.findall("rule")
    other = [(child.tag, child.attrib) for child in root if child.tag != "rule"]
    if (root.attrib or len(rules) != 2 or sorted(other, key=lambda item: item[0]) != [
        ("service", {"name": "dhcpv6-client"}), ("short", {}),
    ]):
        raise setup.SetupError("Management firewall has unexpected rules or services")
    ports = set()
    for rule in rules:
        source, destination, port, accept = (
            rule.find("source"), rule.find("destination"), rule.find("port"), rule.find("accept")
        )
        if (rule.attrib != {"family": "ipv4"} or
                sorted(child.tag for child in rule) != ["accept", "destination", "port", "source"] or
                source is None or source.attrib != {"address": network} or
                destination is None or destination.attrib != {"address": old} or
                accept is None or accept.attrib or
                port is None or port.attrib.get("protocol") != "tcp" or
                set(port.attrib) != {"port", "protocol"}):
            raise setup.SetupError("Management firewall rules do not match enrollment")
        ports.add(port.attrib["port"])
    if ports != {"22", "9090"}:
        raise setup.SetupError("Management firewall must restrict SSH and Cockpit")
    new_network = trusted or network
    old_destination = f'<destination address="{old}"/>'
    old_source = f'<source address="{network}"/>'
    if xml.count(old_destination) != 2 or xml.count(old_source) != 2:
        raise setup.SetupError("Management firewall format differs from enrollment")
    xml = xml.replace(old_destination, f'<destination address="{new}"/>')
    xml = xml.replace(old_source, f'<source address="{new_network}"/>')
    ssh = SSH_CONFIG.read_text()
    old_line = f"ListenAddress {old}"
    if ssh.splitlines().count(old_line) != 1:
        raise setup.SetupError("SSH management address differs from enrollment")
    ssh = ssh.replace(old_line + "\n", f"ListenAddress {new}\n")
    listen = COCKPIT_LISTEN.read_text()
    expected = f"[Container]\nExec=/container/label-run --address {old} --port 9090\n"
    if listen != expected:
        raise setup.SetupError("Cockpit management address differs from enrollment")
    issue = ISSUE.read_text()
    if issue.count(f"https://{old}:9090/") != 1:
        raise setup.SetupError("Console issue address differs from enrollment")
    return {
        setup.MANAGEMENT_ZONE: xml,
        SSH_CONFIG: ssh,
        COCKPIT_LISTEN: listen.replace(f"--address {old} ", f"--address {new} "),
        ISSUE: issue.replace(f"https://{old}:9090/", f"https://{new}:9090/"),
    }, new_network


def network_profile(old: str) -> tuple[str, str]:
    interfaces = setup.run_json([IP, "-json", "-4", "address", "show", "up"])
    if not isinstance(interfaces, list):
        raise setup.SetupError("Could not inspect network interfaces")
    matches = [entry for entry in interfaces if isinstance(entry, dict) and
               isinstance(entry.get("addr_info"), list) and
               any(isinstance(item, dict) and item.get("local") == old for item in entry["addr_info"])]
    if len(matches) != 1:
        raise setup.SetupError("The enrolled IP must be assigned to exactly one active interface")
    device = matches[0].get("ifname")
    if not isinstance(device, str):
        raise setup.SetupError("The management interface has no name")
    if any(isinstance(item, dict) and item.get("scope") == "global" and item.get("local") != old
           for item in matches[0]["addr_info"]):
        raise setup.SetupError("Interfaces with additional global IPv4 addresses require manual migration")
    uuid = setup.command([NMCLI, "-g", "GENERAL.CON-UUID", "device", "show", device]).strip()
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", uuid):
        raise setup.SetupError("The interface has no active NetworkManager connection")
    kind = setup.command([NMCLI, "-g", "connection.type", "connection", "show", "uuid", uuid]).strip()
    if kind not in ("802-3-ethernet", "ethernet"):
        raise setup.SetupError("Only Ethernet management connections are supported")
    routes = setup.command([NMCLI, "-g", "ipv4.routes", "connection", "show", "uuid", uuid]).strip()
    if routes:
        raise setup.SetupError("Connections with custom IPv4 routes require manual migration")
    return device, uuid


def profile_settings(uuid: str) -> dict[str, str]:
    values = {}
    for prop in PROPERTIES:
        value = setup.command([NMCLI, "--escape", "no", "-g", prop, "connection", "show", "uuid", uuid])
        values[prop] = ",".join(value.strip().splitlines())
    return values


def modify_profile(uuid: str, values: dict[str, str]) -> None:
    args = [NMCLI, "connection", "modify", "uuid", uuid]
    for prop in PROPERTIES:
        args.extend([prop, values[prop]])
    setup.command(args)


def snapshot(paths: list[Path], uuid: str) -> dict[str, object]:
    files = {}
    for path in paths:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise setup.SetupError(f"Not a regular file: {path}")
        files[str(path)] = {
            "text": path.read_text(), "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid, "gid": info.st_gid,
        }
    return {"uuid": uuid, "network": profile_settings(uuid), "files": files}


def verify_restored(uuid: str, values: dict[str, str], files: dict[str, object]) -> None:
    for name, saved in files.items():
        if not isinstance(saved, dict):
            raise setup.SetupError("Invalid network recovery file metadata")
        path = Path(name)
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or path.read_text() != saved["text"] or
                stat.S_IMODE(info.st_mode) != saved["mode"] or
                info.st_uid != saved["uid"] or info.st_gid != saved["gid"]):
            raise setup.SetupError(f"Restored management file does not match the recovery journal: {name}")
    if profile_settings(uuid) != values:
        raise setup.SetupError("The restored NetworkManager profile does not match the recovery journal")
    address, trusted = atls_dashboards.management_endpoint(setup.MANAGEMENT_ZONE.read_text())
    device, active_uuid = network_profile(address)
    if active_uuid != uuid:
        raise setup.SetupError(f"The restored management address is on a different connection: {device}")
    for port in (22, 9090):
        rule = (f'rule family="ipv4" source address="{trusted}" destination address="{address}" '
                f'port port="{port}" protocol="tcp" accept')
        if not setup.firewall_query(rule) or not setup.firewall_query(rule, permanent=True):
            raise setup.SetupError(f"The restored management firewall rule for port {port} is missing")
    for service in ("sshd.service", "atls-cockpit.service"):
        setup.command(["/usr/bin/systemctl", "is-active", "--quiet", service])
    verify_listeners(address)


def restore(journal: dict[str, object]) -> None:
    if set(journal) != {"uuid", "network", "files"} or not isinstance(journal["uuid"], str) or not re.fullmatch(
        r"[0-9a-fA-F-]{36}", journal["uuid"]
    ):
        raise setup.SetupError("Invalid network recovery journal")
    values = setup.mapping(journal["network"], "Network recovery settings")
    files = setup.mapping(journal["files"], "Network recovery files")
    expected = {str(path) for path in (setup.MANAGEMENT_ZONE, SSH_CONFIG, COCKPIT_LISTEN, ISSUE,
                                       setup.COCKPIT_CERT, setup.COCKPIT_KEY, setup.CERTIFICATES_STATE)}
    if (set(values) != set(PROPERTIES) or not all(isinstance(value, str) for value in values.values()) or
            set(files) != expected):
        raise setup.SetupError("Invalid network recovery journal contents")
    network_values = {name: value for name, value in values.items() if isinstance(value, str)}
    for saved in files.values():
        if (not isinstance(saved, dict) or set(saved) != {"text", "mode", "uid", "gid"} or
                not isinstance(saved["text"], str) or
                not all(type(saved[key]) is int and saved[key] >= 0 for key in ("mode", "uid", "gid"))):
            raise setup.SetupError("Invalid network recovery file metadata")
    errors = []
    for name, saved in files.items():
        try:
            path = Path(name)
            setup.atomic_write(path, saved["text"], saved["mode"])
            os.chown(path, saved["uid"], saved["gid"])
            setup.command(["/usr/sbin/restorecon", str(path)])
        except (OSError, setup.SetupError) as error:
            errors.append(f"{name}: {error}")
    try:
        modify_profile(journal["uuid"], network_values)
        setup.command([NMCLI, "connection", "up", "uuid", journal["uuid"]])
    except (OSError, setup.SetupError) as error:
        errors.append(f"NetworkManager: {error}")
    for args in (
        ["/usr/bin/firewall-offline-cmd", "--check-config"],
        ["/usr/bin/firewall-cmd", "--reload"],
        ["/usr/sbin/sshd", "-t"],
        ["/usr/bin/systemctl", "daemon-reload"],
        ["/usr/bin/systemctl", "restart", "sshd.service", "atls-cockpit.service"],
    ):
        try:
            setup.command(args)
        except (OSError, setup.SetupError) as error:
            errors.append(f"{' '.join(args)}: {error}")
    if errors:
        raise setup.SetupError("Rollback incomplete; retain the recovery journal: " + "; ".join(errors))
    try:
        verify_restored(journal["uuid"], network_values, files)
    except (OSError, ValueError, ET.ParseError, setup.SetupError) as error:
        raise setup.SetupError(f"Rollback could not be verified; retain the recovery journal: {error}") from error
    JOURNAL.unlink()


def verify_listeners(address: str) -> None:
    deadline = time.monotonic() + 60
    expected = {f"{address}:22", f"{address}:9090"}
    while True:
        output = setup.command(["/usr/sbin/ss", "-H", "-ltn"])
        listeners = {parts[3] for line in output.splitlines() if len(parts := line.split()) >= 4}
        if expected <= listeners:
            return
        if time.monotonic() >= deadline:
            raise setup.SetupError("SSH or Cockpit did not bind the requested management address")
        time.sleep(1)


def local_console() -> bool:
    if not os.isatty(0):
        return False
    pid = os.getpid()
    visited = set()
    while pid > 1 and pid not in visited:
        visited.add(pid)
        try:
            terminal = os.readlink(f"/proc/{pid}/fd/0")
            if re.fullmatch(r"/dev/(?:console|tty[0-9]+|ttyS[0-9]+|ttyAMA[0-9]+|hvc[0-9]+)", terminal):
                return True
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            pid = int(fields[1])
        except (OSError, ValueError, IndexError):
            return False
    return False


def change(address: str, gateway: str, dns: list[str], trusted: str | None) -> str:
    interface, gateway, dns, trusted = validated_settings(address, gateway, dns, trusted)
    new = str(ipaddress.IPv4Interface(interface).ip)
    if JOURNAL.exists():
        raise setup.SetupError("An unfinished network change exists; run atls-network --rollback")
    if setup.interface_change_pending():
        raise setup.SetupError("Finish or inspect the pending interface change first")
    for path in (setup.RUNTIME_STATE, setup.DASHBOARDS_STATE, setup.SYSLOG_TLS_STATE,
                 setup.SYSLOG_TLS_OVERRIDE, setup.ETC / "enrolled", setup.ETC / "runtime-ready"):
        if path.exists():
            raise setup.SetupError("IP changes are not supported with configured logging, Dashboards, or TLS syslog")
    state = setup.certificate_state()
    entry = setup.mapping(setup.mapping(state["certificates"], "Certificate entries").get("cockpit"), "Cockpit certificate")
    if entry.get("source") != "generated" or not isinstance(entry.get("address"), str):
        raise setup.SetupError("A generated Cockpit certificate with recorded address is required")
    old = str(valid_unicast(entry["address"]))
    setup.validate_certificate_files(setup.COCKPIT_CERT, setup.COCKPIT_KEY, address=old)
    files, _ = management_files(old, new, trusted)
    device, uuid = network_profile(old)
    for service in ("sshd.service", "atls-cockpit.service"):
        try:
            setup.command(["/usr/bin/systemctl", "is-active", "--quiet", service])
        except setup.SetupError as error:
            raise setup.SetupError(f"{service} must be active before changing the management IP: {error}") from error
    certificate, key, details = setup.create_self_signed_certificate("ATLS-Start", new)
    paths = [*files, setup.COCKPIT_CERT, setup.COCKPIT_KEY, setup.CERTIFICATES_STATE]
    journal = snapshot(paths, uuid)
    old_network = setup.mapping(journal["network"], "NetworkManager profile")
    old_addresses = old_network.get("ipv4.addresses")
    if (old_network.get("ipv4.method") not in ("auto", "manual") or
            not isinstance(old_addresses, str) or "," in old_addresses):
        raise setup.SetupError("The existing IPv4 profile requires manual migration")
    JOURNAL.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    setup.atomic_write(JOURNAL, json.dumps(journal), 0o600)
    try:
        values = {
            "ipv4.method": "manual", "ipv4.addresses": interface,
            "ipv4.gateway": gateway, "ipv4.dns": ",".join(dns), "ipv4.ignore-auto-dns": "yes",
            "ipv4.never-default": "no", "connection.autoconnect": "yes",
        }
        modify_profile(uuid, values)
        setup.command([NMCLI, "connection", "up", "uuid", uuid, "ifname", device])
        addresses = setup.run_json([IP, "-json", "-4", "address", "show", "dev", device])
        if not isinstance(addresses, list) or not any(
            isinstance(entry, dict) and any(
                isinstance(item, dict) and item.get("local") == new and
                item.get("prefixlen") == ipaddress.IPv4Interface(interface).network.prefixlen
                for item in entry.get("addr_info", [])
            ) for entry in addresses
        ):
            raise setup.SetupError("NetworkManager did not assign the requested address and prefix")
        for path, text in files.items():
            mode = stat.S_IMODE(path.stat().st_mode)
            setup.atomic_write(path, text, mode)
            setup.command(["/usr/sbin/restorecon", str(path)])
        setup.write_cockpit_material(certificate, key)
        setup.save_certificate_source("cockpit", "generated", details, address=new)
        for args in (
            ["/usr/bin/firewall-offline-cmd", "--check-config"],
            ["/usr/bin/firewall-cmd", "--reload"],
            ["/usr/sbin/sshd", "-t"],
            ["/usr/bin/systemctl", "daemon-reload"],
            ["/usr/bin/systemctl", "restart", "sshd.service", "atls-cockpit.service"],
        ):
            setup.command(args)
        for service in ("sshd.service", "atls-cockpit.service"):
            setup.command(["/usr/bin/systemctl", "is-active", "--quiet", service])
        verify_listeners(new)
    except (OSError, ValueError, setup.SetupError, KeyboardInterrupt) as error:
        try:
            restore(journal)
        except (OSError, setup.SetupError) as rollback_error:
            raise setup.SetupError(f"IP change failed: {error}; {rollback_error}") from error
        raise setup.SetupError(f"IP change failed and was rolled back: {error}") from error
    JOURNAL.unlink()
    return str(details["fingerprint"])


def main() -> int:
    parser = argparse.ArgumentParser(description="Change the enrolled ATLS management IPv4 address from the VM console")
    parser.add_argument("--address", help="static IPv4 address with prefix, e.g. 192.0.2.10/24")
    parser.add_argument("--gateway", help="IPv4 default gateway")
    parser.add_argument("--dns", action="append", default=[], help="IPv4 DNS server; repeat for multiple servers")
    parser.add_argument("--trusted-cidr", help="management client network; defaults to the existing network")
    parser.add_argument("--rollback", action="store_true", help="recover an interrupted change")
    args = parser.parse_args()
    try:
        if os.geteuid() != 0 or not local_console():
            raise setup.SetupError("Run as root from the VM's local console, not SSH")
        if not setup.appliance():
            raise setup.SetupError("An enrolled bootc appliance is required")
        if args.rollback:
            if args.address or args.gateway or args.dns or args.trusted_cidr:
                raise setup.SetupError("--rollback cannot be combined with network settings")
        elif not args.address or not args.gateway or not args.dns:
            raise setup.SetupError("--address, --gateway and at least one --dns are required")
        lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.rollback:
                restore(setup.mapping(json.loads(JOURNAL.read_text()), "Network recovery journal"))
                print("Previous network and management configuration restored.")
            else:
                _, _, _, requested_network = validated_settings(
                    args.address, args.gateway, args.dns, args.trusted_cidr
                )
                current_network = atls_dashboards.management_endpoint(setup.MANAGEMENT_ZONE.read_text())[1]
                effective_network = requested_network or current_network
                print(f"Static address: {args.address}; gateway: {args.gateway}; DNS: {', '.join(args.dns)}")
                print(f"Trusted management network: {effective_network}")
                if effective_network == "0.0.0.0/0":
                    print("Warning: SSH and Cockpit will be accessible from all IPv4 networks if routed.")
                print("This will interrupt network access and replace the generated Cockpit certificate.")
                if input("Type CHANGE IP to continue: ") != "CHANGE IP":
                    raise setup.SetupError("IP change cancelled")
                fingerprint = change(args.address, args.gateway, args.dns, args.trusted_cidr)
                print(f"Management IP changed. Cockpit certificate: {fingerprint}")
        finally:
            os.close(lock)
        return 0
    except (setup.SetupError, OSError, ValueError, ET.ParseError, EOFError, KeyboardInterrupt) as error:
        print(f"Network change failed: {error or 'cancelled or interrupted'}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
