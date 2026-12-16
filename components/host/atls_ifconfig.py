#!/usr/bin/python3
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import uuid

if __package__:
    from . import atls_dashboards, atls_setup as setup
else:
    sys.path.insert(0, "/usr/libexec")
    import atls_dashboards
    import atls_setup as setup


NMCLI = "/usr/bin/nmcli"
BUSCTL = "/usr/bin/busctl"
BUS = "org.freedesktop.NetworkManager"
PATH = "/org/freedesktop/NetworkManager"
JOURNAL = setup.NETWORK_INTERFACE_JOURNAL
PROPERTIES = ("connection.interface-name", "ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns",
              "ipv4.routes", "ipv4.routing-rules", "ipv4.never-default", "ipv4.ignore-auto-dns",
              "ipv6.method", "ipv6.addresses", "ipv6.gateway", "ipv6.dns", "ipv6.routes",
              "ipv6.routing-rules", "ipv6.never-default", "ipv6.ignore-auto-dns")
EDITED = ("ipv4.method", "ipv4.addresses", "ipv4.never-default", "ipv4.ignore-auto-dns",
          "ipv6.method", "ipv6.addresses", "ipv6.never-default", "ipv6.ignore-auto-dns")


def bus(*args: str) -> object:
    output = setup.command([BUSCTL, "--json=short", *args], timeout=30)
    if not output.strip():
        if len(args) > 4 and args[0] == "call" and args[4] in (
                "CheckpointAdjustRollbackTimeout", "CheckpointDestroy"):
            return []
        raise setup.SetupError("NetworkManager returned an empty D-Bus response")
    value = json.loads(output)
    if not isinstance(value, dict) or not isinstance(value.get("data"), list):
        raise setup.SetupError("NetworkManager returned an invalid D-Bus response")
    return value["data"]


def owner() -> str:
    result = bus("call", "org.freedesktop.DBus", "/org/freedesktop/DBus",
                 "org.freedesktop.DBus", "GetNameOwner", "s", BUS)
    if not isinstance(result, list) or len(result) != 1 or not isinstance(result[0], str):
        raise setup.SetupError("Could not verify the NetworkManager owner")
    return result[0]


def boot_id() -> str:
    return str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))


def checkpoint_active(journal: dict[str, object]) -> bool:
    if boot_id() != journal.get("boot_id"):
        return False
    if owner() != journal.get("owner"):
        return False
    checkpoints = bus("get-property", BUS, PATH, BUS, "Checkpoints")
    return isinstance(checkpoints, list) and journal.get("checkpoint") in checkpoints


def settings(value: object) -> dict[str, str]:
    request = setup.mapping(value, "Interface addressing")
    if set(request) != {"ipv4", "ipv6"}:
        raise setup.SetupError("IPv4 and IPv6 settings are required")
    result: dict[str, str] = {}
    for version in (4, 6):
        key = f"ipv{version}"
        item = setup.mapping(request[key], key)
        allowed = ("auto", "manual", "keep") if version == 4 else ("auto", "manual")
        if set(item) != {"method", "address"} or item["method"] not in allowed:
            raise setup.SetupError(f"{key}: choose a supported addressing method")
        address = item["address"]
        if not isinstance(address, str):
            raise setup.SetupError(f"{key}: address must be text")
        if item["method"] in ("auto", "keep"):
            if address:
                raise setup.SetupError(f"{key}: automatic or unchanged addressing cannot include a static address")
        else:
            if "/" not in address:
                raise setup.SetupError(f"{key}: a static address with prefix is required")
            interface = ipaddress.ip_interface(address)
            ip = interface.ip
            if (ip.version != version or ip.is_unspecified or ip.is_loopback or ip.is_multicast or
                    ip.is_link_local or ip.is_reserved or
                    isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None):
                raise setup.SetupError(f"{key}: select a usable unicast address")
            if version == 4 and interface.network.prefixlen < 31 and ip in (
                    interface.network.network_address, interface.network.broadcast_address):
                raise setup.SetupError("IPv4 address cannot be the network or broadcast address")
            address = str(interface)
        result[f"{key}.method"] = item["method"]
        result[f"{key}.addresses"] = address
        result[f"{key}.never-default"] = "keep" if item["method"] == "keep" else "yes"
        result[f"{key}.ignore-auto-dns"] = "keep" if item["method"] == "keep" else "yes"
    return result


def profile(name: object) -> tuple[str, dict[str, str]]:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", name):
        raise setup.SetupError("Select a valid interface")
    interfaces = setup.network_inventory()
    selected = next((item for item in interfaces if item["name"] == name), None)
    if selected is None:
        raise setup.SetupError("The selected interface no longer exists")
    management, _ = atls_dashboards.management_endpoint(setup.MANAGEMENT_ZONE.read_text())
    def assigned(item: dict[str, object], address: str) -> bool:
        return any(isinstance(entry, dict) and isinstance(entry.get("address"), str) and
                   str(ipaddress.ip_interface(entry["address"]).ip) == address
                   for entry in item["addresses"])
    if sum(assigned(item, management) for item in interfaces) != 1:
        raise setup.SetupError("The management address is not assigned to exactly one interface")
    is_management = assigned(selected, management)
    if setup.RUNTIME_STATE.exists():
        record = setup.runtime_record()
        if record.get("phase") != "ready":
            raise setup.SetupError("Logging must be healthy before changing an interface")
        config = setup.runtime_configuration(record)
        for address, _, _ in setup.legacy_listener_endpoints(config):
            if not any(assigned(item, address) for item in interfaces):
                raise setup.SetupError("A primary ingest address is not assigned")
            if assigned(selected, address):
                raise setup.SetupError("Interfaces with a primary ingest address cannot be changed here")
        additional, _ = setup.additional_listener_state(record)
        if any(item["interface"] == name for item in additional):
            raise setup.SetupError("Remove additional listeners from this interface before changing its addresses")
    identifier = setup.command([NMCLI, "-g", "GENERAL.CON-UUID", "device", "show", name]).strip()
    try:
        identifier = str(uuid.UUID(identifier))
    except ValueError as error:
        raise setup.SetupError("The interface must have an active NetworkManager connection") from error
    kind = setup.command([NMCLI, "-g", "connection.type", "connection", "show", "uuid", identifier]).strip()
    if kind not in ("802-3-ethernet", "ethernet"):
        raise setup.SetupError("Only active Ethernet connections are supported")
    values = {}
    for prop in PROPERTIES:
        text = setup.command([NMCLI, "--escape", "no", "-g", prop, "connection", "show", "uuid", identifier])
        values[prop] = ",".join(text.strip().splitlines())
    values["atls.management"] = "yes" if is_management else "no"
    if values["connection.interface-name"] != name:
        raise setup.SetupError("The connection must be bound to the selected interface")
    if any(values[f"ipv{version}.{prop}"] for version in ((6,) if is_management else (4, 6))
           for prop in ("gateway", "dns", "routes", "routing-rules")):
        raise setup.SetupError("Connections with gateways, DNS, routes or routing rules require manual management")
    if ((not is_management and values["ipv4.method"] not in ("auto", "manual")) or
            values["ipv6.method"] not in ("auto", "manual", "disabled") or
            any("," in values[f"ipv{version}.addresses"] for version in (4, 6))):
        raise setup.SetupError("This connection's addressing requires manual management")
    return identifier, values


def revision(identifier: str, values: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps([identifier, values], sort_keys=True).encode()).hexdigest()


def journal() -> dict[str, object] | None:
    if setup.LEGACY_NETWORK_INTERFACE_JOURNAL.exists():
        raise setup.SetupError("An older interface change is pending; use the previous image to inspect or cancel it")
    if not JOURNAL.exists():
        return None
    value = setup.mapping(json.loads(JOURNAL.read_text()), "Interface change journal")
    expected = {"phase", "interface", "uuid", "revision", "settings", "owner", "boot_id", "checkpoint"}
    if (set(value) not in (expected, expected | {"ipv4_revision"}) or
            value["phase"] not in ("pending", "committing") or
            not isinstance(value["interface"], str) or
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", value["interface"]) or
            not isinstance(value["uuid"], str) or
            not re.fullmatch(r"[0-9a-f-]{36}", value["uuid"]) or
            not isinstance(value["revision"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["revision"]) or
            not isinstance(value["owner"], str) or not re.fullmatch(r":[0-9]+\.[0-9]+", value["owner"]) or
            not isinstance(value["boot_id"], str) or
            not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value["boot_id"]) or
            not isinstance(value["checkpoint"], str) or
            not re.fullmatch(r"/org/freedesktop/NetworkManager/Checkpoint/[0-9]+", value["checkpoint"])):
        raise setup.SetupError("Invalid interface change journal; inspect before recovery")
    value.setdefault("ipv4_revision", "")
    if not isinstance(value["ipv4_revision"], str) or (
            value["ipv4_revision"] and not re.fullmatch(r"[0-9a-f]{64}", value["ipv4_revision"])):
        raise setup.SetupError("Invalid interface change journal; inspect before recovery")
    return value


def status() -> dict[str, object]:
    record = journal()
    if record is None:
        return {"phase": "idle"}
    active = checkpoint_active(record)
    return {"phase": record["phase"] if active else "ended",
            "interface": record["interface"], "settings": record["settings"],
            "checkpoint_active": active}


def inspect(value: object) -> dict[str, object]:
    request = setup.mapping(value, "Interface inspection")
    if set(request) != {"interface"}:
        raise setup.SetupError("Select one interface")
    identifier, values = profile(request["interface"])
    return {"interface": request["interface"], "revision": revision(identifier, values),
            "management": values["atls.management"] == "yes",
            "ipv4": {"method": values["ipv4.method"], "address": values["ipv4.addresses"]},
            "ipv6": {"method": values["ipv6.method"], "address": values["ipv6.addresses"]}}


def rollback(record: dict[str, object]) -> None:
    result = bus("call", BUS, PATH, BUS, "CheckpointRollback", "o", str(record["checkpoint"]))
    if (not isinstance(result, list) or len(result) != 1 or not isinstance(result[0], dict) or
            not result[0] or any(value != 0 for value in result[0].values())):
        raise setup.SetupError("NetworkManager reported an incomplete checkpoint rollback")


def active_settings(name: str) -> dict[str, object]:
    device = bus("call", BUS, PATH, BUS, "GetDeviceByIpIface", "s", name)
    if not isinstance(device, list) or len(device) != 1 or not isinstance(device[0], str):
        raise setup.SetupError("Could not resolve the NetworkManager device")
    response = bus("call", BUS, device[0], f"{BUS}.Device", "GetAppliedConnection", "u", "0")
    if not isinstance(response, list) or len(response) != 2 or not isinstance(response[0], dict):
        raise setup.SetupError("Could not verify the active interface settings")
    return setup.mapping(response[0], "Active interface settings")


def ipv4_revision(active: dict[str, object]) -> str:
    values = setup.mapping(active.get("ipv4"), "Active IPv4 settings")
    return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify_applied(name: str, desired: dict[str, str], preserved_ipv4: str = "") -> None:
    active = active_settings(name)
    if preserved_ipv4 and ipv4_revision(active) != preserved_ipv4:
        raise setup.SetupError("The active IPv4 connection changed during the interface change")
    for version in (4, 6):
        key = f"ipv{version}"
        if desired[f"{key}.method"] == "keep":
            continue
        values = setup.mapping(active.get(key), "Active interface settings")
        for field, expected in (("method", desired[f"{key}.method"]),
                                ("never-default", True), ("ignore-auto-dns", True)):
            value = setup.mapping(values.get(field), f"Active {key} {field}")
            if value.get("data") != expected:
                raise setup.SetupError(f"Active {key} settings do not match the reviewed change")
        for field in ("gateway", "dns", "dns-data", "route-data", "routes", "routing-rules"):
            if field in values:
                value = setup.mapping(values[field], f"Active {key} {field}")
                if "data" not in value or value["data"] not in ("", []):
                    raise setup.SetupError(f"Active {key} {field} was not part of the reviewed change")
        addresses = setup.mapping(values.get("address-data"), f"Active {key} addresses").get("data")
        if not isinstance(addresses, list):
            raise setup.SetupError(f"Cannot verify active {key} addresses")
        actual = []
        for item in addresses:
            address = setup.mapping(item, f"Active {key} address")
            value = setup.mapping(address.get("address"), f"Active {key} address").get("data")
            prefix = setup.mapping(address.get("prefix"), f"Active {key} prefix").get("data")
            if not isinstance(value, str) or type(prefix) is not int:
                raise setup.SetupError(f"Cannot verify active {key} addresses")
            actual.append(str(ipaddress.ip_interface(f"{value}/{prefix}")))
        expected_addresses = [desired[f"{key}.addresses"]] if desired[f"{key}.addresses"] else []
        if actual != expected_addresses:
            raise setup.SetupError(f"Active {key} addresses do not match the reviewed change")


def apply(value: object) -> dict[str, object]:
    request = setup.mapping(value, "Interface configuration")
    if set(request) != {"interface", "revision", "settings", "confirmation"} or request["confirmation"] != "CONFIGURE INTERFACE":
        raise setup.SetupError("Explicit CONFIGURE INTERFACE confirmation is required")
    setup.require_network_recovery_complete()
    if journal() is not None:
        raise setup.SetupError("Inspect the existing interface change before starting another")
    desired = settings(request["settings"])
    identifier, values = profile(request["interface"])
    if values.get("atls.management") == "yes" and desired["ipv4.method"] != "keep":
        raise setup.SetupError("The management IPv4 connection must remain unchanged")
    if request["revision"] != revision(identifier, values):
        raise setup.SetupError("Interface configuration changed; inspect it again")
    name = str(request["interface"])
    for prop in ("ipv4.addresses", "ipv6.addresses"):
        if desired[prop]:
            requested_ip = ipaddress.ip_interface(desired[prop]).ip
            for item in setup.network_inventory():
                if item["name"] != name and any(
                    isinstance(entry, dict) and isinstance(entry.get("address"), str) and
                    ipaddress.ip_interface(entry["address"]).ip == requested_ip for entry in item["addresses"]
                ):
                    raise setup.SetupError("The requested address is already assigned to another interface")
    result = bus("call", BUS, PATH, BUS, "GetDeviceByIpIface", "s", name)
    if not isinstance(result, list) or len(result) != 1 or not isinstance(result[0], str):
        raise setup.SetupError("Could not resolve the NetworkManager device")
    service_owner = owner()
    current_boot = boot_id()
    preserved_ipv4 = ipv4_revision(active_settings(name)) if desired["ipv4.method"] == "keep" else ""
    result = bus("call", BUS, PATH, BUS, "CheckpointCreate", "aouu", "1", result[0], "300", "0")
    if not isinstance(result, list) or len(result) != 1 or not isinstance(result[0], str):
        raise setup.SetupError("NetworkManager did not return a checkpoint")
    record = {"phase": "pending", "interface": name, "uuid": identifier, "revision": request["revision"],
              "settings": desired, "owner": service_owner, "boot_id": current_boot, "checkpoint": result[0],
              "ipv4_revision": preserved_ipv4}
    try:
        JOURNAL.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        setup.atomic_write(JOURNAL, json.dumps(record), 0o600)
        if not checkpoint_active(record):
            raise setup.SetupError("NetworkManager checkpoint changed before applying the configuration")
        args = [NMCLI, "device", "modify", name]
        for prop in EDITED:
            if not (prop.startswith("ipv4.") and desired["ipv4.method"] == "keep"):
                args.extend((prop, desired[prop]))
        setup.command(args, timeout=60)
        verify_applied(name, desired, preserved_ipv4)
    except (setup.SetupError, OSError, ValueError) as error:
        try:
            if not checkpoint_active(record):
                raise setup.SetupError("Checkpoint is unavailable")
            rollback(record)
        except (setup.SetupError, OSError, ValueError) as cleanup:
            raise setup.SetupError(f"Interface change failed: {error}; rollback could not be verified: {cleanup}") from error
        if JOURNAL.exists():
            JOURNAL.unlink()
        raise setup.SetupError(f"Interface change failed and was rolled back: {error}") from error
    return status()


def finish(value: object, *, commit: bool) -> dict[str, object]:
    request = setup.mapping(value, "Interface change confirmation")
    expected = "CONFIRM INTERFACE" if commit else "CANCEL INTERFACE"
    if set(request) != {"confirmation"} or request["confirmation"] != expected:
        raise setup.SetupError(f"Explicit {expected} confirmation is required")
    record = journal()
    if record is None or (commit and record["phase"] != "pending") or not checkpoint_active(record):
        raise setup.SetupError("The pending checkpoint is unavailable; inspect before recovery")
    if commit:
        identifier, values = profile(record["interface"])
        if identifier != record["uuid"] or revision(identifier, values) != record["revision"]:
            raise setup.SetupError("The saved connection changed; cancel and inspect the interface")
        saved = setup.mapping(record["settings"], "Pending interface settings")
        if set(saved) != set(EDITED) or not all(isinstance(item, str) for item in saved.values()):
            raise setup.SetupError("Invalid pending interface settings")
        desired = {key: value for key, value in saved.items() if isinstance(value, str)}
        preserved_ipv4 = str(record["ipv4_revision"])
        if (desired["ipv4.method"] == "keep") != bool(preserved_ipv4):
            raise setup.SetupError("Invalid preserved IPv4 connection state")
        if values.get("atls.management") == "yes" and desired["ipv4.method"] != "keep":
            raise setup.SetupError("The management IPv4 connection must remain unchanged")
        verify_applied(str(record["interface"]), desired, preserved_ipv4)
        selected = next((item for item in setup.network_inventory() if item["name"] == record["interface"]), None)
        if selected is None:
            raise setup.SetupError("The interface disappeared before confirmation")
        for version in (4, 6):
            key = f"ipv{version}"
            if desired[f"{key}.method"] == "manual" and not any(
                isinstance(item, dict) and item.get("address") == desired[f"{key}.addresses"] and
                item.get("ready") is True for item in selected["addresses"]
            ):
                raise setup.SetupError(f"The requested {key} address is not ready; wait or cancel the change")
        bus("call", BUS, PATH, BUS, "CheckpointAdjustRollbackTimeout", "ou", str(record["checkpoint"]), "60")
        record["phase"] = "committing"
        setup.atomic_write(JOURNAL, json.dumps(record), 0o600)
        args = [NMCLI, "connection", "modify", "uuid", identifier]
        for prop in EDITED:
            if not (prop.startswith("ipv4.") and desired["ipv4.method"] == "keep"):
                args.extend((prop, desired[prop]))
        try:
            setup.command(args, timeout=30)
            bus("call", BUS, PATH, BUS, "CheckpointDestroy", "o", str(record["checkpoint"]))
        except (setup.SetupError, OSError, ValueError) as error:
            try:
                if not checkpoint_active(record):
                    raise setup.SetupError("Checkpoint is unavailable")
                rollback(record)
            except (setup.SetupError, OSError, ValueError) as cleanup:
                raise setup.SetupError(f"Confirmation failed: {error}; rollback could not be verified: {cleanup}") from error
            JOURNAL.unlink()
            raise setup.SetupError(f"Confirmation failed and was rolled back: {error}") from error
    else:
        rollback(record)
    JOURNAL.unlink()
    return {"phase": "idle"}


def acknowledge(value: object) -> dict[str, object]:
    request = setup.mapping(value, "Interface recovery acknowledgement")
    if set(request) != {"confirmation"} or request["confirmation"] != "ACKNOWLEDGE INTERFACE":
        raise setup.SetupError("Explicit ACKNOWLEDGE INTERFACE confirmation is required")
    record = journal()
    if record is None or checkpoint_active(record):
        raise setup.SetupError("The checkpoint is still active or no change exists")
    JOURNAL.unlink()
    return {"phase": "idle"}


def main() -> int:
    try:
        if os.geteuid() != 0 or not setup.appliance():
            raise setup.SetupError("Interface changes require an enrolled appliance and administrative access")
        if len(sys.argv) != 2 or sys.argv[1] not in ("status", "inspect", "apply", "confirm", "cancel", "acknowledge"):
            raise setup.SetupError("Select an interface action")
        action = sys.argv[1]
        request = None
        if action != "status":
            raw = sys.stdin.buffer.read(16385)
            if len(raw) > 16384:
                raise setup.SetupError("Interface request is too large")
            request = json.loads(raw, object_pairs_hook=setup.unique_fields)
        lock = os.open("/run/atls-setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if action == "status":
                result = status()
            elif action == "inspect":
                result = inspect(request)
            elif action == "apply":
                result = apply(request)
            elif action == "acknowledge":
                result = acknowledge(request)
            else:
                result = finish(request, commit=action == "confirm")
        finally:
            os.close(lock)
        print(json.dumps(result))
        return 0
    except (setup.SetupError, OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
