import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import ssl
import urllib.request
from collections.abc import Callable


USERS = {"administrator": "searchadmin", "analyst": "searchanalyst"}
SECURITY_FILES = (
    "config", "roles", "roles_mapping", "internal_users", "action_groups",
    "tenants", "nodes_dn", "allowlist", "audit",
)
LEGACY_FILES = (
    "opensearch.yml", "log-template.json",
    *(f"tls/{name}.{suffix}" for name in ("ca", "node", "admin", "vector") for suffix in ("crt", "key")),
    *(f"security/{name}.yml" for name in SECURITY_FILES),
)
RETENTION_FILES = (*LEGACY_FILES, "retention-policy.json", "bootstrap-index.json")
FILES = (*RETENTION_FILES, "log-enrichment-pipeline.json")


def api(directory: Path, method: str, resource: str, body: object = None) -> object:
    context = ssl.create_default_context(cafile=str(directory / "tls/ca.crt"))
    context.load_cert_chain(directory / "tls/admin.crt", directory / "tls/admin.key")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(
        f"https://localhost:9200/{resource}", method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    with opener.open(request, timeout=10) as response:
        return json.load(response)


def retention_policy(retention_days: object) -> dict[str, object]:
    if type(retention_days) is not int or not 1 <= retention_days <= 3650:
        raise ValueError("Retention must be a whole number from 1 to 3650 days")
    return {"policy": {
        "description": "Roll over appliance logs, then retain each completed index before deletion.",
        "default_state": "hot",
        "ism_template": [{"index_patterns": ["atls-logs-*"], "priority": 100}],
        "states": [
            {"name": "hot", "actions": [
                {"retry": {"count": 3, "backoff": "exponential", "delay": "1m"},
                 "rollover": {"min_index_age": "1d", "min_size": "10gb", "copy_alias": False}},
            ], "transitions": [
                {"state_name": "delete", "conditions": {"min_rollover_age": f"{retention_days}d"}},
            ]},
            {"name": "delete", "actions": [
                {"retry": {"count": 3, "backoff": "exponential", "delay": "1m"}, "delete": {}},
            ], "transitions": []},
        ],
    }}


def passwords(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"administrator_password", "analyst_password"}:
        raise ValueError("Provide exactly the administrator and analyst passwords")
    result: dict[str, str] = {}
    for role in USERS:
        password = value[f"{role}_password"]
        if (not isinstance(password, str) or not 15 <= len(password) <= 128 or
                any(ord(character) < 32 or ord(character) == 127 or
                    0xD800 <= ord(character) <= 0xDFFF for character in password)):
            raise ValueError(f"{role}: use a password of 15 to 128 characters without control characters")
        result[role] = password
    if result["administrator"] == result["analyst"]:
        raise ValueError("Administrator and analyst passwords must differ")
    return result


def password_hash(password: str) -> str:
    salt = secrets.token_bytes(32)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000, dklen=32)
    # OpenSearch's Password4j compressed PBKDF2 format: SHA256=3; iterations and bit length.
    parameters = (600_000 << 32) | 256
    return f"$3${parameters}${base64.b64encode(salt).decode()}${base64.b64encode(derived).decode()}"


def write_file(path: Path, text: str) -> None:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as output:
        output.write(text)
        output.flush()
        os.fsync(output.fileno())


def write_security(directory: Path, name: str, kind: str, entries: dict[str, object]) -> None:
    write_file(directory / f"{name}.yml", json.dumps({
        "_meta": {"type": kind, "config_version": 2}, **entries,
    }, indent=2) + "\n")


def build_bundle(directory: Path, assets: Path, credentials: dict[str, str],
                 run: Callable[[list[str]], str], *, retention_days: int) -> dict[str, str]:
    policy = retention_policy(retention_days)
    directory.mkdir(mode=0o700)
    tls = directory / "tls"
    security = directory / "security"
    tls.mkdir(mode=0o700)
    security.mkdir(mode=0o700)
    run([
        "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
        "-days", "3650", "-subj", "/CN=ATLS-Search-CA",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", str(tls / "ca.key"), "-out", str(tls / "ca.crt"),
    ])
    for name in ("node", "admin", "vector"):
        run([
            "/usr/bin/openssl", "req", "-new", "-newkey", "rsa:3072", "-nodes", "-sha256",
            "-subj", f"/CN=atls-{name}", "-keyout", str(tls / f"{name}.key"),
            "-out", str(tls / f"{name}.csr"),
        ])
        extensions = (
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            f"extendedKeyUsage={'serverAuth,clientAuth' if name == 'node' else 'clientAuth'}\n"
        )
        if name == "node":
            extensions += "subjectAltName=DNS:localhost,DNS:atls-node,IP:127.0.0.1\n"
        extension_file = tls / f"{name}.ext"
        write_file(extension_file, extensions)
        run([
            "/usr/bin/openssl", "x509", "-req", "-sha256", "-days", "397",
            "-in", str(tls / f"{name}.csr"), "-CA", str(tls / "ca.crt"),
            "-CAkey", str(tls / "ca.key"), "-set_serial", str(secrets.randbits(159) + 1),
            "-extfile", str(extension_file), "-out", str(tls / f"{name}.crt"),
        ])
        extension_file.unlink()
        (tls / f"{name}.csr").unlink()
        run([
            "/usr/bin/openssl", "verify", "-CAfile", str(tls / "ca.crt"), "-purpose",
            "sslserver" if name == "node" else "sslclient", str(tls / f"{name}.crt"),
        ])
    write_file(security / "roles.yml", (assets / "security" / "roles.yml").read_text())
    with (security / "roles.yml").open("a") as output:
        output.write("\natls_administrator:\n  cluster_permissions: ['*']\n"
                     "  index_permissions:\n    - index_patterns: ['*']\n      allowed_actions: ['*']\n"
                     "  tenant_permissions:\n"
                     f"    - tenant_patterns: ['global', '{USERS['administrator']}']\n"
                     "      allowed_actions: ['kibana_all_write']\n")
    write_security(security, "roles_mapping", "rolesmapping", {
        "atls_ingest": {"users": ["CN=atls-vector"]},
        "atls_analyst": {"users": [USERS["analyst"]]},
        "atls_administrator": {"users": [USERS["administrator"]]},
    })
    certificate = {
        "http_enabled": True, "transport_enabled": False, "order": 0,
        "http_authenticator": {"type": "clientcert", "challenge": False},
        "authentication_backend": {"type": "noop"},
    }
    basic = {
        "http_enabled": True, "transport_enabled": False, "order": 1,
        "http_authenticator": {"type": "basic", "challenge": True},
        "authentication_backend": {"type": "intern"},
    }
    write_security(security, "config", "config", {"config": {"dynamic": {
        "http": {"anonymous_auth_enabled": False, "xff": {"enabled": False}},
        "authc": {"certificate": certificate, "local_password": basic},
    }}})
    write_security(security, "internal_users", "internalusers", {
        USERS[role]: {"hash": password_hash(credentials[role]), "reserved": True, "backend_roles": []}
        for role in USERS
    })
    for name, kind in (("action_groups", "actiongroups"), ("tenants", "tenants"), ("nodes_dn", "nodesdn")):
        write_security(security, name, kind, {})
    write_security(security, "allowlist", "allowlist", {"config": {"enabled": False}})
    write_security(security, "audit", "audit", {"config": {
        "enabled": True,
        "audit": {
            "enable_rest": True, "enable_transport": False,
            "disabled_rest_categories": ["AUTHENTICATED", "GRANTED_PRIVILEGES"],
            "log_request_body": False, "exclude_sensitive_headers": True,
            "resolve_bulk_requests": False,
        },
        "compliance": {"enabled": False},
    }})
    write_file(directory / "opensearch.yml", (assets / "opensearch.yml").read_text() + """
plugins.security.password.hashing.algorithm: pbkdf2
plugins.security.password.hashing.pbkdf2.function: SHA256
plugins.security.password.hashing.pbkdf2.iterations: 600000
plugins.security.password.hashing.pbkdf2.length: 256
plugins.security.audit.type: internal_opensearch
""")
    template = json.loads((assets / "log-template.json").read_text())
    template["template"]["settings"]["plugins.index_state_management.rollover_alias"] = "atls-logs-write"
    write_file(directory / "log-template.json", json.dumps(template, indent=2) + "\n")
    write_file(directory / "log-enrichment-pipeline.json", (assets / "log-enrichment-pipeline.json").read_text())
    write_file(directory / "retention-policy.json", json.dumps(policy, indent=2) + "\n")
    write_file(directory / "bootstrap-index.json", json.dumps({
        "aliases": {"atls-logs-write": {"is_write_index": True}},
    }, indent=2) + "\n")
    for relative in FILES:
        path = directory / relative
        os.chmod(path, 0o600)
        with path.open("rb") as source:
            os.fsync(source.fileno())
    for path in (tls, security, directory):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return {relative: hashlib.sha256((directory / relative).read_bytes()).hexdigest() for relative in FILES}


def verify_bundle(directory: Path, manifest: dict[str, object], run: Callable[[list[str]], str],
                  *, legacy: bool = False, retention_only: bool = False) -> None:
    expected = LEGACY_FILES if legacy else RETENTION_FILES if retention_only else FILES
    if set(manifest) != set(expected):
        raise ValueError("Search configuration manifest is incomplete or unsupported")
    for path in (directory, directory / "tls", directory / "security"):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Search credential directory ownership or permissions have drifted")
    for relative in expected:
        path = directory / relative
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o600 or
                hashlib.sha256(path.read_bytes()).hexdigest() != manifest[relative]):
            raise ValueError(f"Search configuration has drifted: {relative}")
    for name in ("ca", "node", "admin", "vector"):
        run(["/usr/bin/openssl", "x509", "-in", str(directory / "tls" / f"{name}.crt"),
             "-checkend", "0", "-noout"])
