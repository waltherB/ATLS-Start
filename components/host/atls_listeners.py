import hashlib
import ipaddress
import json
from pathlib import Path
import re
from typing import TypedDict


class Listener(TypedDict):
    name: str
    interface: str
    family: int
    protocol: str
    port: int
    trusted_cidr: str


class Binding(TypedDict):
    name: str
    address: str


def listeners(value: object) -> list[Listener]:
    if not isinstance(value, list) or len(value) > 16:
        raise ValueError("Configure at most 16 additional listeners")
    result: list[Listener] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {
            "name", "interface", "family", "protocol", "port", "trusted_cidr"
        }:
            raise ValueError("An additional listener has missing or unknown fields")
        name, interface = item["name"], item["interface"]
        family, protocol, port, cidr = item["family"], item["protocol"], item["port"], item["trusted_cidr"]
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,23}", name):
            raise ValueError("Listener names must start with a lowercase letter and use lowercase letters, digits or underscores")
        if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", interface):
            raise ValueError("Select a valid interface name")
        if (type(family) is not int or family not in (4, 6) or
                not isinstance(protocol, str) or protocol not in ("tcp", "udp", "tls")):
            raise ValueError("Select IPv4 or IPv6 and TCP, UDP or mutual TLS")
        if type(port) is not int or not 1 <= port <= 65535 or port in (22, 5601, 9090, 9200, 9300):
            raise ValueError("Select a valid port that is not reserved for appliance management or search")
        if not isinstance(cidr, str) or "/" not in cidr:
            raise ValueError("A trusted sender CIDR is required")
        network = ipaddress.ip_network(cidr, strict=False)
        if network.version != family:
            raise ValueError("The sender network must match the listener's address family")
        result.append(Listener(name=name, interface=interface, family=family,
                               protocol=protocol, port=port, trusted_cidr=str(network)))
    if len({item["name"] for item in result}) != len(result):
        raise ValueError("Additional listener names must be unique")
    return result


def resolve(specifications: list[Listener], interfaces: list[dict[str, object]]) -> list[Binding]:
    by_name = {item["name"]: item for item in interfaces}
    result: list[Binding] = []
    for spec in specifications:
        interface = by_name.get(spec["interface"])
        if interface is None or interface.get("up") is not True:
            continue
        addresses = interface.get("addresses")
        if not isinstance(addresses, list):
            raise ValueError("Interface inventory has no address list")
        selected = set()
        for item in addresses:
            if (not isinstance(item, dict) or item.get("family") != spec["family"] or
                    item.get("scope") != "global" or item.get("ready") is not True):
                continue
            value = item.get("address")
            if not isinstance(value, str):
                raise ValueError("Interface inventory contains an invalid address")
            ip = ipaddress.ip_interface(value).ip
            if (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or
                    isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None):
                raise ValueError("Interface inventory contains an unsupported listener address")
            selected.add(str(ip))
        if len(selected) > 16:
            raise ValueError(f"{spec['name']}: too many interface addresses")
        result.extend(Binding(name=spec["name"], address=address) for address in sorted(selected))
        if len(result) > 32:
            raise ValueError("Additional listeners resolve to more than 32 addresses")
    return result


def bindings(value: object, specifications: list[Listener]) -> list[Binding]:
    if not isinstance(value, list) or len(value) > 32:
        raise ValueError("Additional listener bindings must be a list of at most 32 addresses")
    by_name = {item["name"]: item for item in specifications}
    result: list[Binding] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"name", "address"}:
            raise ValueError("Invalid additional listener binding")
        name, address = item["name"], item["address"]
        if not isinstance(name, str) or name not in by_name or not isinstance(address, str):
            raise ValueError("Invalid additional listener binding")
        ip = ipaddress.ip_address(address)
        if (ip.version != by_name[name]["family"] or ip.is_unspecified or ip.is_loopback or
                ip.is_multicast or ip.is_link_local or
                isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None):
            raise ValueError("Invalid additional listener address")
        result.append(Binding(name=name, address=str(ip)))
    if len({(item["name"], item["address"]) for item in result}) != len(result):
        raise ValueError("Duplicate additional listener binding")
    return result


def render(specifications: list[Listener], resolved: list[Binding], assets: Path) -> dict[str, str]:
    by_name = {item["name"]: item for item in specifications}
    files = {}
    for binding in resolved:
        spec = by_name[binding["name"]]
        protocol = spec["protocol"]
        digest = hashlib.sha256(binding["address"].encode()).hexdigest()[:16]
        identifier = f'{spec["name"]}_{digest}'
        source = f"extra_{identifier}"
        address = binding["address"]
        socket = f"[{address}]:{spec['port']}" if spec["family"] == 6 else f"{address}:{spec['port']}"
        text = (assets / f"syslog-{protocol}.yaml").read_text()
        replacements = {
            f"  syslog_{protocol}:\n": f"  {source}:\n",
            f"  ingest_{protocol}:\n": f"  ingest_{identifier}:\n",
            f"      - syslog_{protocol}\n": f"      - {source}\n",
            "127.0.0.1:6514" if protocol == "tls" else "127.0.0.1:514": socket,
        }
        for before, after in replacements.items():
            if text.count(before) != 1:
                raise ValueError(f"Unexpected {protocol} listener template")
            text = text.replace(before, after)
        marker = f'.atls_transport = "syslog_{protocol}"'
        if text.count(marker) != 1:
            raise ValueError(f"Unexpected {protocol} listener transport template")
        text = text.replace(marker, f"{marker}; %atls_listener = {json.dumps(spec['name'])}")
        filename = f"vector/extra-{spec['name']}-{digest}.yaml"
        if filename in files:
            raise ValueError("Additional listener filename collision")
        files[filename] = text
    return files
