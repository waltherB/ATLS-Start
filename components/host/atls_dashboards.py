import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import urllib.error
import xml.etree.ElementTree as ET
from collections.abc import Callable


Api = Callable[[str, str, object], object]
USER = "_plugins/_security/api/internalusers/kibanaserver"
MAPPINGS = {
    "_plugins/_security/api/rolesmapping/kibana_server": ("kibanaserver",),
    "_plugins/_security/api/rolesmapping/kibana_user": ("searchadmin", "searchanalyst"),
}
BOOTSTRAP_NAME = "atls_dashboards_bootstrap"
BOOTSTRAP_USER = f"_plugins/_security/api/internalusers/{BOOTSTRAP_NAME}"
BOOTSTRAP_ROLE = f"_plugins/_security/api/roles/{BOOTSTRAP_NAME}"
BOOTSTRAP_MAPPING = f"_plugins/_security/api/rolesmapping/{BOOTSTRAP_NAME}"
DEFAULT_PATTERN_ID = "atls-logs-default"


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
    public_hostname(hostname)
    if not re.fullmatch(r"[0-9a-f]{64}", password) or not re.fullmatch(r"[0-9a-f]{64}", cookie_password):
        raise ValueError("Invalid generated Dashboards secret")
    return json.dumps({
        "server.host": "0.0.0.0", "server.port": 5601,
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
    for resource, usernames in MAPPINGS.items():
        api("PUT", resource, {"users": list(usernames)})
    for resource, usernames in MAPPINGS.items():
        role = resource.rsplit("/", 1)[-1]
        result = api("GET", resource, None)
        if not isinstance(result, dict) or not isinstance(result.get(role), dict):
            raise ValueError(f"Cannot verify Dashboards security mapping: {role}")
        if result[role].get("users") != list(usernames):
            raise ValueError(f"Unexpected Dashboards security mapping: {role}")


def provision_default_pattern(api: Api) -> str:
    settings = api("GET", "/api/opensearch-dashboards/settings", None)
    if not isinstance(settings, dict) or not isinstance(settings.get("settings"), dict):
        raise ValueError("Cannot read Dashboards settings")
    default = settings["settings"].get("defaultIndex", {})
    if not isinstance(default, dict):
        raise ValueError("Cannot read the default Dashboards index pattern")
    result = api("GET", "/api/saved_objects/_find?type=index-pattern&per_page=100", None)
    if (not isinstance(result, dict) or not isinstance(result.get("saved_objects"), list) or
            type(result.get("total")) is not int):
        raise ValueError("Cannot list Dashboards index patterns")
    if result["total"] > len(result["saved_objects"]):
        raise ValueError("Too many existing Dashboards index patterns to choose a default safely")
    pattern_id = None
    for pattern in result["saved_objects"]:
        if not isinstance(pattern, dict) or not isinstance(pattern.get("attributes"), dict):
            raise ValueError("Invalid Dashboards index pattern")
        if (pattern["attributes"].get("title") == "atls-logs-*" and
                pattern["attributes"].get("timeFieldName") == "received_at"):
            pattern_id = pattern.get("id")
            if not isinstance(pattern_id, str) or not pattern_id:
                raise ValueError("Invalid Dashboards index pattern identifier")
            break
    if pattern_id is None:
        field_result = api(
            "GET",
            "/api/index_patterns/_fields_for_wildcard?pattern=atls-logs-*"
            "&meta_fields=_source&meta_fields=_id&meta_fields=_index&meta_fields=_score&meta_fields=_type",
            None,
        )
        if (not isinstance(field_result, dict) or not isinstance(field_result.get("fields"), list) or
                not any(isinstance(field, dict) and field.get("name") == "received_at" and
                        field.get("type") == "date" for field in field_result["fields"])):
            raise ValueError("Cannot discover the received_at date field for the Dashboards index pattern")
        pattern_id = DEFAULT_PATTERN_ID
        api("POST", f"/api/saved_objects/index-pattern/{pattern_id}", {
            "attributes": {"title": "atls-logs-*", "displayName": "ATLS Logs", "timeFieldName": "received_at",
                           "fields": json.dumps(field_result["fields"])},
        })
    if default.get("userValue"):
        return pattern_id
    api("POST", "/api/opensearch-dashboards/settings", {"changes": {"defaultIndex": pattern_id}})
    verified = api("GET", "/api/opensearch-dashboards/settings", None)
    if (not isinstance(verified, dict) or not isinstance(verified.get("settings"), dict) or
            not isinstance(verified["settings"].get("defaultIndex"), dict) or
            verified["settings"]["defaultIndex"].get("userValue") != pattern_id):
        raise ValueError("Cannot verify the default Dashboards index pattern")
    return pattern_id


def provision_log_views(api: Api, pattern_id: str) -> None:
    searches = (
        ("atls-cisco-events", "ATLS Cisco events", 'log_profile: "cisco"',
         ["received_at", "syslog.hostname", "cisco.facility", "cisco.severity", "cisco.mnemonic", "syslog.message"]),
        ("atls-cisco-severe", "ATLS Cisco severity 0-3",
         'log_profile: "cisco" and (cisco.severity: "0" or cisco.severity: "1" or '
         'cisco.severity: "2" or cisco.severity: "3")',
         ["received_at", "syslog.hostname", "cisco.severity", "cisco.facility", "cisco.mnemonic", "syslog.message"]),
        ("atls-unix-services", "ATLS Unix service events", 'log_profile: "unix_service"',
         ["received_at", "syslog.hostname", "syslog.appname", "syslog.severity", "syslog.message"]),
        ("atls-auth-services", "ATLS authentication-related services",
         'log_profile: "unix_service" and (syslog.appname: "sshd" or syslog.appname: "sudo" or '
         'syslog.appname: "su" or syslog.appname: "login")',
         ["received_at", "syslog.hostname", "syslog.appname", "syslog.message"]),
        ("atls-other-syslog", "ATLS other parsed syslog", 'log_profile: "other"',
         ["received_at", "syslog.hostname", "syslog.appname", "syslog.message"]),
        ("atls-unparsed", "ATLS unparsed syslog", 'parse_status: "unparsed"',
         ["received_at", "source_address", "transport", "original_payload_base64"]),
    )
    existing: dict[str, set[str]] = {}
    for kind in ("search", "dashboard"):
        result = api("GET", f"/api/saved_objects/_find?type={kind}&per_page=100", None)
        if (not isinstance(result, dict) or not isinstance(result.get("saved_objects"), list) or
                type(result.get("total")) is not int or result["total"] > len(result["saved_objects"])):
            raise ValueError(f"Cannot safely list Dashboards {kind} objects")
        ids = set()
        for item in result["saved_objects"]:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                raise ValueError(f"Invalid Dashboards {kind} object")
            ids.add(item["id"])
        existing[kind] = ids
    reference_name = "kibanaSavedObjectMeta.searchSourceJSON.index"
    for identity, title, query, columns in searches:
        if identity in existing["search"]:
            continue
        api("POST", f"/api/saved_objects/search/{identity}", {
            "attributes": {
                "title": title, "description": "ATLS starter search", "columns": columns,
                "sort": [["received_at", "desc"]],
                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                    "indexRefName": reference_name, "query": {"query": query, "language": "kuery"}, "filter": [],
                })},
            },
            "references": [{"name": reference_name, "type": "index-pattern", "id": pattern_id}],
        })
    dashboard_id = "atls-log-overview"
    if dashboard_id not in existing["dashboard"]:
        panels = [{
            "version": "3.10.0", "type": "search", "panelIndex": str(index),
            "panelRefName": f"panel_{index}", "embeddableConfig": {},
            "gridData": {"x": (index % 2) * 24, "y": (index // 2) * 15,
                         "w": 24, "h": 15, "i": str(index)},
        } for index in range(len(searches))]
        api("POST", f"/api/saved_objects/dashboard/{dashboard_id}", {
            "attributes": {
                "title": "ATLS log overview", "description": "Starter Cisco and Unix log views",
                "panelsJSON": json.dumps(panels),
                "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
                "version": 1, "timeRestore": False,
                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                    "query": {"query": "", "language": "kuery"}, "filter": [],
                })},
            },
            "references": [{"name": f"panel_{index}", "type": "search", "id": search[0]}
                           for index, search in enumerate(searches)],
        })


def bootstrap_default(api: Api, address: str, hostname: str, certificate: str, *, log_views: bool = False) -> None:
    resources = (BOOTSTRAP_ROLE, BOOTSTRAP_MAPPING, BOOTSTRAP_USER)
    for resource in resources:
        require_absent(api, resource)
    user_mapping = "_plugins/_security/api/rolesmapping/kibana_user"
    original = api("GET", user_mapping, None)
    if not isinstance(original, dict) or not isinstance(original.get("kibana_user"), dict):
        raise ValueError("Cannot read Dashboards user mapping")
    original_mapping = original["kibana_user"]
    expected_users = list(MAPPINGS[user_mapping])
    if (original_mapping.get("users") != expected_users or original_mapping.get("backend_roles") or
            original_mapping.get("and_backend_roles") or original_mapping.get("hosts")):
        raise ValueError("Dashboards user mapping changed; inspect it before provisioning the default pattern")
    password = secrets.token_hex(32)
    context = ssl.create_default_context(cafile=certificate)
    if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN

    class BoundHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw = socket.create_connection((address, self.port), self.timeout, self.source_address)
            self.sock = context.wrap_socket(raw, server_hostname=self.host)

    cookie = ""

    def dashboard_api(method: str, resource: str, body: object) -> object:
        connection = BoundHTTPSConnection(hostname, 5601, timeout=30, context=context)
        try:
            headers = {"osd-xsrf": "atls-setup", "Content-Type": "application/json"}
            if cookie:
                headers["Cookie"] = cookie
            connection.request(method, resource, None if body is None else json.dumps(body), headers)
            response = connection.getresponse()
            payload = response.read()
            if response.status >= 400:
                raise ValueError(f"Dashboards {method} {resource} returned HTTP {response.status}")
            if resource == "/auth/login":
                nonlocal_cookie = next((value.split(";", 1)[0] for name, value in response.getheaders()
                                        if name.lower() == "set-cookie" and
                                        value.startswith("security_authentication=")), "")
                if not nonlocal_cookie:
                    raise ValueError("Dashboards login did not return an authentication cookie")
                return nonlocal_cookie
            return json.loads(payload)
        except http.client.HTTPException as error:
            raise ValueError(f"Dashboards {method} {resource} failed: {error}") from error
        finally:
            connection.close()

    cleanup_errors = []
    mapping_attempted = False
    try:
        api("PUT", BOOTSTRAP_ROLE, {
            "cluster_permissions": [],
            "index_permissions": [{
                "index_patterns": ["atls-logs-*"],
                "allowed_actions": ["indices:admin/get", "indices:admin/mappings/get",
                                    "indices:admin/mappings/fields/get", "indices:data/read/field_caps*",
                                    "indices:admin/aliases/get", "indices:admin/resolve/index"],
            }],
            "tenant_permissions": [{"tenant_patterns": ["global"], "allowed_actions": ["kibana_all_write"]}],
        })
        api("PUT", BOOTSTRAP_MAPPING, {"users": [BOOTSTRAP_NAME]})
        api("PUT", BOOTSTRAP_USER, {"password": password})
        mapping_attempted = True
        api("PUT", user_mapping, {"users": [*expected_users, BOOTSTRAP_NAME]})
        login = dashboard_api("POST", "/auth/login", {"username": BOOTSTRAP_NAME, "password": password})
        if not isinstance(login, str):
            raise ValueError("Invalid Dashboards authentication cookie")
        cookie = login
        identity = dashboard_api("GET", "/api/v1/auth/authinfo", None)
        if (not isinstance(identity, dict) or not isinstance(identity.get("roles"), list) or
                BOOTSTRAP_NAME not in identity["roles"] or "kibana_user" not in identity["roles"]):
            raise ValueError("Dashboards bootstrap roles are not active")
        pattern_id = provision_default_pattern(dashboard_api)
        if log_views:
            provision_log_views(dashboard_api, pattern_id)
    finally:
        for resource in reversed(resources):
            try:
                api("DELETE", resource, None)
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    cleanup_errors.append(f"{resource}: HTTP {error.code}")
            except (urllib.error.URLError, OSError, ValueError) as error:
                cleanup_errors.append(f"{resource}: {error}")
        if mapping_attempted:
            try:
                current = api("GET", user_mapping, None)
                if not isinstance(current, dict) or not isinstance(current.get("kibana_user"), dict):
                    raise ValueError("Cannot verify Dashboards user mapping")
                mapping = current["kibana_user"]
                if mapping.get("backend_roles") or mapping.get("and_backend_roles") or mapping.get("hosts"):
                    raise ValueError("Dashboards user mapping was modified during provisioning")
                if mapping.get("users") == [*expected_users, BOOTSTRAP_NAME]:
                    api("PUT", user_mapping, {"users": expected_users})
                elif mapping.get("users") != expected_users:
                    raise ValueError("Dashboards user mapping was modified during provisioning")
            except (urllib.error.URLError, OSError, ValueError) as error:
                cleanup_errors.append(f"{user_mapping}: {error}")
        if cleanup_errors:
            raise ValueError(f"Dashboards bootstrap cleanup failed: {cleanup_errors}")
