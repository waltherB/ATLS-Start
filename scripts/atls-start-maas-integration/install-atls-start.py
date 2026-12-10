#!/usr/bin/env python3
"""Install the optional Atea MaaS enrichment service on an ATLS-Start appliance.

The installer is intentionally separate from Cockpit's core logging activation.
It verifies the ATLS-Start runtime, bootstraps explicit ai.* mappings with a
transient OpenSearch administrator credential, creates a least-privilege
OpenSearch role/user, and stores only the worker credential and MaaS key.
"""
from __future__ import annotations

import argparse
import base64
import fnmatch
import getpass
import json
import os
import pathlib
import secrets
import shlex
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import atls_maas_worker as worker  # noqa: E402

APP_DIR = pathlib.Path("/var/lib/atls-maas")
CONFIG_DIR = pathlib.Path("/etc/atls-maas")
UNIT_PATH = pathlib.Path("/etc/systemd/system/atls-maas.service")
WORKER_USER = "atls-maas"
WORKER_ROLE = "atls_maas_enricher"


class InstallError(RuntimeError):
    pass


def run(command: List[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=check, text=True, capture_output=True)


def require_root() -> None:
    if os.geteuid() != 0:
        raise InstallError("run this installer as root on the ATLS-Start appliance")


def verify_atls_start(force: bool) -> None:
    checks = [
        pathlib.Path("/usr/libexec/atls-setup").exists(),
        run(["systemctl", "cat", "atls-runtime.service"], check=False).returncode == 0,
    ]
    if not all(checks) and not force:
        raise InstallError(
            "this does not look like an ATLS-Start appliance: expected /usr/libexec/atls-setup "
            "and atls-runtime.service; use --force only in a disposable development VM"
        )


def basic_header(username: str, password: str) -> Dict[str, str]:
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def os_http(url: str, ca_file: str, username: str, password: str, timeout: int = 30) -> worker.JsonHttpClient:
    return worker.JsonHttpClient(
        "OpenSearch-admin", timeout, True, ca_file=ca_file,
        default_headers=basic_header(username, password),
    )


def os_url(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def discover(http: worker.JsonHttpClient, base: str) -> Dict[str, Any]:
    info = http.request("GET", base.rstrip("/") + "/")
    indices_raw = http.request(
        "GET", os_url(base, "_cat/indices?format=json&h=index,docs.count,store.size,status&expand_wildcards=open")
    )
    templates_raw = http.request("GET", os_url(base, "_index_template"))
    indices = [item for item in indices_raw if not str(item.get("index", "")).startswith(".")]
    templates = []
    for item in templates_raw.get("index_templates", []):
        body = item.get("index_template", {})
        templates.append({"name": item.get("name"), "index_patterns": body.get("index_patterns", [])})
    return {
        "cluster_name": info.get("cluster_name"),
        "version": info.get("version", {}).get("number"),
        "indices": indices,
        "index_templates": templates,
    }


def select_template(discovery: Mapping[str, Any], index_pattern: str, requested: Optional[str]) -> str:
    templates = discovery.get("index_templates", [])
    names = {item.get("name") for item in templates}
    if requested:
        if requested not in names:
            raise InstallError(f"index template {requested!r} was not found")
        return requested
    concrete_indices = [str(i.get("index")) for i in discovery.get("indices", []) if fnmatch.fnmatch(str(i.get("index")), index_pattern)]
    candidates = []
    for item in templates:
        patterns = item.get("index_patterns", [])
        if any(
            fnmatch.fnmatch(index_pattern.replace("*", "probe"), p)
            or any(fnmatch.fnmatch(index, p) for index in concrete_indices)
            for p in patterns
        ):
            candidates.append(str(item.get("name")))
    candidates = sorted(set(candidates))
    if len(candidates) == 1:
        return candidates[0]
    raise InstallError(
        "could not select exactly one matching index template; rerun with --index-template. "
        f"Candidates: {candidates or 'none'}"
    )


def bootstrap_mapping(
    base: str, ca_file: str, admin_user: str, admin_password: str,
    index_pattern: str, index_template: str,
) -> None:
    env = {
        "OPENSEARCH_URL": base,
        "OPENSEARCH_INDEX_PATTERN": index_pattern,
        "OPENSEARCH_INDEX_TEMPLATE": index_template,
        "OPENSEARCH_USERNAME": admin_user,
        "OPENSEARCH_PASSWORD": admin_password,
        "OPENSEARCH_CA_FILE": ca_file,
        "OPENSEARCH_VERIFY_TLS": "true",
        "AUTO_BOOTSTRAP": "false",
    }
    old = os.environ.copy()
    os.environ.update(env)
    try:
        cfg = worker.Settings.from_env(require_maas=False)
        worker.OpenSearch(cfg).bootstrap_mapping()
    finally:
        os.environ.clear()
        os.environ.update(old)


def configure_security(
    http: worker.JsonHttpClient, base: str, index_pattern: str, worker_password: str,
) -> None:
    role = {
        "cluster_permissions": ["cluster_composite_ops_ro"],
        "index_permissions": [{
            "index_patterns": [index_pattern],
            "allowed_actions": [
                "indices:data/read/search",
                "indices:data/read/get",
                "indices:data/write/update",
            ],
        }],
        "tenant_permissions": [],
    }
    http.request("PUT", os_url(base, f"_plugins/_security/api/roles/{WORKER_ROLE}"), role)
    http.request("PUT", os_url(base, f"_plugins/_security/api/internalusers/{WORKER_USER}"), {
        "password": worker_password,
        "backend_roles": [WORKER_ROLE],
        "attributes": {"service": "atls-maas"},
    })
    http.request("PUT", os_url(base, f"_plugins/_security/api/rolesmapping/{WORKER_ROLE}"), {
        "backend_roles": [WORKER_ROLE],
        "hosts": [],
        "users": [],
    })


def quote_env(value: str) -> str:
    return shlex.quote(value)


def write_env(values: Mapping[str, str]) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o750)
    content = "\n".join(f"{key}={quote_env(value)}" for key, value in values.items()) + "\n"
    target = CONFIG_DIR / "maas.env"
    temp = CONFIG_DIR / ".maas.env.tmp"
    temp.write_text(content, encoding="utf-8")
    os.chmod(temp, 0o640)
    shutil.move(temp, target)


def ensure_user() -> None:
    if run(["id", WORKER_USER], check=False).returncode != 0:
        run(["useradd", "--system", "--home-dir", "/nonexistent", "--shell", "/sbin/nologin", WORKER_USER])


def install_files(ca_source: pathlib.Path, maas_ca_source: Optional[pathlib.Path] = None) -> None:
    ensure_user()
    APP_DIR.mkdir(parents=True, exist_ok=True, mode=0o755)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o750)
    for name, mode in [
        ("atls_maas_worker.py", 0o755),
        ("README.md", 0o644),
        ("candidate-query.example.json", 0o644),
    ]:
        shutil.copy2(HERE / name, APP_DIR / name)
        os.chmod(APP_DIR / name, mode)
    shutil.copy2(HERE / "candidate-query.example.json", CONFIG_DIR / "candidate-query.json")
    os.chmod(CONFIG_DIR / "candidate-query.json", 0o640)
    shutil.copy2(ca_source, CONFIG_DIR / "opensearch-ca.crt")
    os.chmod(CONFIG_DIR / "opensearch-ca.crt", 0o640)
    if maas_ca_source:
        shutil.copy2(maas_ca_source, CONFIG_DIR / "maas-ca.crt")
        os.chmod(CONFIG_DIR / "maas-ca.crt", 0o640)
    shutil.copy2(HERE / "systemd/atls-maas.service", UNIT_PATH)
    os.chmod(UNIT_PATH, 0o644)
    shutil.chown(CONFIG_DIR, user="root", group=WORKER_USER)
    for path in CONFIG_DIR.iterdir():
        shutil.chown(path, user="root", group=WORKER_USER)
    run(["restorecon", "-RF", str(APP_DIR), str(CONFIG_DIR), str(UNIT_PATH)], check=False)
    run(["systemctl", "daemon-reload"])


def validate_worker_access(base: str, ca_file: str, password: str) -> None:
    client = worker.JsonHttpClient(
        "OpenSearch-worker-check", 30, True, ca_file=ca_file,
        default_headers=basic_header(WORKER_USER, password),
    )
    client.request("GET", base.rstrip("/") + "/")


def cmd_inspect(args: argparse.Namespace) -> int:
    password = args.admin_password or getpass.getpass(f"OpenSearch password for {args.admin_user}: ")
    http = os_http(args.opensearch_url, args.opensearch_ca_file, args.admin_user, password)
    print(json.dumps(discover(http, args.opensearch_url), indent=2))
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    require_root()
    verify_atls_start(args.force)
    ca_source = pathlib.Path(args.opensearch_ca_file)
    if not ca_source.is_file():
        raise InstallError(f"OpenSearch CA file not found: {ca_source}")
    maas_ca_source = pathlib.Path(args.maas_ca_file) if args.maas_ca_file else None
    if maas_ca_source and not maas_ca_source.is_file():
        raise InstallError(f"MaaS CA file not found: {maas_ca_source}")
    admin_password = args.admin_password or getpass.getpass(f"OpenSearch password for {args.admin_user}: ")
    maas_key = args.maas_api_key or getpass.getpass("Atea MaaS API key: ")
    if not maas_key:
        raise InstallError("MaaS API key cannot be empty")
    http = os_http(args.opensearch_url, str(ca_source), args.admin_user, admin_password)
    found = discover(http, args.opensearch_url)
    template = select_template(found, args.index_pattern, args.index_template)
    matching = [i["index"] for i in found["indices"] if fnmatch.fnmatch(str(i.get("index", "")), args.index_pattern)]
    if not matching and not args.allow_empty_index:
        raise InstallError(
            f"no current non-system index matches {args.index_pattern!r}; use --allow-empty-index only before first ingest"
        )
    print(f"Using index pattern {args.index_pattern!r}, template {template!r}, current indices: {matching or 'none'}")
    bootstrap_mapping(
        args.opensearch_url, str(ca_source), args.admin_user, admin_password,
        args.index_pattern, template,
    )
    worker_password = secrets.token_urlsafe(32)
    configure_security(http, args.opensearch_url, args.index_pattern, worker_password)
    install_files(ca_source, maas_ca_source)
    values = {
        "OPENSEARCH_URL": args.opensearch_url,
        "OPENSEARCH_INDEX_PATTERN": args.index_pattern,
        "OPENSEARCH_INDEX_TEMPLATE": template,
        "OPENSEARCH_USERNAME": WORKER_USER,
        "OPENSEARCH_PASSWORD": worker_password,
        "OPENSEARCH_VERIFY_TLS": "true",
        "OPENSEARCH_CA_FILE": str(CONFIG_DIR / "opensearch-ca.crt"),
        "MAAS_ENDPOINT": args.maas_endpoint,
        "MAAS_API_KEY": maas_key,
        "MAAS_MODEL": args.maas_model,
        "MAAS_AUTH_HEADER": args.maas_auth_header,
        "MAAS_AUTH_SCHEME": args.maas_auth_scheme,
        "MAAS_API_STYLE": args.maas_api_style,
        "MAAS_VERIFY_TLS": "true",
        "MAAS_SCENARIO_ID": args.scenario_id,
        "MAAS_MAX_INPUT_CHARS": str(args.max_input_chars),
        "MAAS_MAX_OUTPUT_TOKENS": str(args.max_output_tokens),
        "MAAS_MAX_RETRIES": "3",
        "MAAS_RETRY_BASE_SECONDS": "2",
        "HTTP_TIMEOUT_SECONDS": "30",
        "WORKER_BATCH_SIZE": str(args.batch_size),
        "WORKER_POLL_SECONDS": str(args.poll_seconds),
        "CIRCUIT_BREAKER_FAILURES": "5",
        "CIRCUIT_BREAKER_PAUSE_SECONDS": "60",
        "AUTO_BOOTSTRAP": "false",
        "MAAS_CANDIDATE_QUERY_FILE": str(CONFIG_DIR / "candidate-query.json"),
    }
    if args.maas_response_pointer:
        values["MAAS_RESPONSE_JSON_POINTER"] = args.maas_response_pointer
    if maas_ca_source:
        values["MAAS_CA_FILE"] = str(CONFIG_DIR / "maas-ca.crt")
    write_env(values)
    shutil.chown(CONFIG_DIR / "maas.env", user="root", group=WORKER_USER)
    validate_worker_access(args.opensearch_url, str(CONFIG_DIR / "opensearch-ca.crt"), worker_password)
    run(["systemctl", "enable", "atls-maas.service"])
    if args.start:
        run(["systemctl", "restart", "atls-maas.service"])
    print("ATLS MaaS integration installed.")
    print("Configuration: /etc/atls-maas/maas.env (root:atls-maas, 0640)")
    print("Candidate rule: /etc/atls-maas/candidate-query.json")
    print("Service enabled" + (" and started." if args.start else "; start after the MaaS test and rule review."))
    return 0


def common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--opensearch-url", default="https://127.0.0.1:9200")
    parser.add_argument("--opensearch-ca-file", required=True)
    parser.add_argument("--admin-user", required=True, help="Existing ATLS-Start OpenSearch administrator account")
    parser.add_argument("--admin-password", help="Discouraged on shared shells; omit to prompt securely")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    inspect_parser = sub.add_parser("inspect", help="List non-system indices and composable index templates")
    common(inspect_parser)
    inspect_parser.set_defaults(func=cmd_inspect)
    install_parser = sub.add_parser("install", help="Configure OpenSearch and install the ATLS-Start service")
    common(install_parser)
    install_parser.add_argument("--index-pattern", required=True, help="Actual ATLS event index pattern, for example logs-*")
    install_parser.add_argument("--index-template", help="Template name; inferred only when exactly one matches")
    install_parser.add_argument("--allow-empty-index", action="store_true")
    install_parser.add_argument("--maas-endpoint", required=True, help="Full inference endpoint from MaaS onboarding")
    install_parser.add_argument("--maas-model", required=True, help="Exact API model identifier from onboarding")
    install_parser.add_argument("--maas-api-key", help="Discouraged on shared shells; omit to prompt securely")
    install_parser.add_argument("--maas-ca-file", help="Private CA for MaaS TLS, if onboarding supplies one")
    install_parser.add_argument("--maas-auth-header", default="Authorization")
    install_parser.add_argument("--maas-auth-scheme", default="Bearer")
    install_parser.add_argument("--maas-api-style", choices=["openai_chat", "raw_json"], default="openai_chat")
    install_parser.add_argument("--maas-response-pointer")
    install_parser.add_argument("--scenario-id", default="cisco_syslog_triage")
    install_parser.add_argument("--max-input-chars", type=int, default=12000)
    install_parser.add_argument("--max-output-tokens", type=int, default=700)
    install_parser.add_argument("--batch-size", type=int, default=10)
    install_parser.add_argument("--poll-seconds", type=int, default=10)
    install_parser.add_argument("--start", action="store_true", help="Start immediately; otherwise only enable the service")
    install_parser.add_argument("--force", action="store_true", help="Allow installation without ATLS-Start markers (development only)")
    install_parser.set_defaults(func=cmd_install)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (InstallError, worker.ConfigError, worker.ApiError, OSError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
