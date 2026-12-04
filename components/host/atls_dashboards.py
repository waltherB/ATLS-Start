import ipaddress
import json
import re
import urllib.error
import xml.etree.ElementTree as ET
from collections.abc import Callable


Api = Callable[[str, str, object], object]
USER = "_plugins/_security/api/internalusers/kibanaserver"
MAPPINGS = {
    "_plugins/_security/api/rolesmapping/kibana_server": "kibanaserver",
    "_plugins/_security/api/rolesmapping/kibana_user": "searchanalyst",
}


def management_endpoint(xml: str) -> tuple[str, str]:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as error:
        raise ValueError("Invalid management firewall configuration") from error
    if root.tag != "zone":
        raise ValueError("Invalid management firewall configuration")
    candidates = []
    for rule in root.findall("rule"):
        port = rule.find("port")
        if port is None or port.attrib != {"port": "9090", "protocol": "tcp"}:
            continue
        if rule.attrib != {"family": "ipv4"} or sorted(child.tag for child in rule) != [
            "accept", "destination", "port", "source",
        ]:
            raise ValueError("Unsupported Cockpit management firewall rule")
        source, destination = rule.find("source"), rule.find("destination")
        if source is None or destination is None or set(source.attrib) != {"address"} or set(destination.attrib) != {"address"}:
            raise ValueError("Incomplete Cockpit management firewall rule")
        address = str(ipaddress.IPv4Address(destination.attrib["address"]))
        network = str(ipaddress.IPv4Network(source.attrib["address"], strict=True))
        candidates.append((address, network))
    if len(candidates) != 1:
        raise ValueError("Expected exactly one restricted Cockpit management rule")
    return candidates[0]


def firewall_rule(address: str, network: str, port: int) -> str:
    address = str(ipaddress.IPv4Address(address))
    network = str(ipaddress.IPv4Network(network, strict=True))
    if port not in (5601, 9090):
        raise ValueError("Unsupported management port")
    return (f'rule family="ipv4" source address="{network}" destination address="{address}" '
            f'port port="{port}" protocol="tcp" accept')


def public_hostname(value: object) -> str:
    if not isinstance(value, str) or value != value.strip():
        raise ValueError("A public DNS hostname is required")
    hostname = value.rstrip(".").lower()
    labels = hostname.split(".")
    if (len(hostname) > 253 or len(labels) < 2 or
            any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise ValueError("Enter a fully qualified public DNS hostname")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return hostname
    raise ValueError("A public DNS hostname cannot be an IP address")


def configuration(address: str, hostname: str, password: str, cookie_password: str) -> str:
    address = str(ipaddress.IPv4Address(address))
    hostname = public_hostname(hostname)
    if not re.fullmatch(r"[0-9a-f]{64}", password) or not re.fullmatch(r"[0-9a-f]{64}", cookie_password):
        raise ValueError("Invalid generated Dashboards secret")
    return json.dumps({
        "server.host": "0.0.0.0", "server.port": 5601,
        "server.publicBaseUrl": f"https://{hostname}:5601",
        "server.ssl.enabled": True, "server.ssl.supportedProtocols": ["TLSv1.2", "TLSv1.3"],
        "server.ssl.certificate": "/run/atls/dashboard.crt", "server.ssl.key": "/run/atls/dashboard.key",
        "opensearch.hosts": ["https://localhost:9200"], "opensearch.username": "kibanaserver",
        "opensearch.password": password, "opensearch.ssl.verificationMode": "full",
        "opensearch.ssl.certificateAuthorities": ["/run/atls/search-ca.crt"],
        "opensearch.requestHeadersAllowlist": ["authorization", "securitytenant"],
        "opensearch_security.cookie.secure": True,
        "opensearch_security.cookie.password": cookie_password,
    }, indent=2) + "\n"


def require_absent(api: Api, resource: str) -> None:
    try:
        api("GET", resource, None)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return
        raise
    raise ValueError(f"Dashboards security resource already exists: {resource}")


def check_security(api: Api) -> None:
    for resource in (USER, *MAPPINGS):
        require_absent(api, resource)


def provision_security(api: Api, password: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", password):
        raise ValueError("Invalid generated Dashboards service credential")
    check_security(api)
    api("PUT", USER, {"password": password})
    for resource, username in MAPPINGS.items():
        api("PUT", resource, {"users": [username]})
    for resource, username in MAPPINGS.items():
        role = resource.rsplit("/", 1)[-1]
        result = api("GET", resource, None)
        if not isinstance(result, dict) or not isinstance(result.get(role), dict):
            raise ValueError(f"Cannot verify Dashboards security mapping: {role}")
        if result[role].get("users") != [username]:
            raise ValueError(f"Unexpected Dashboards security mapping: {role}")
