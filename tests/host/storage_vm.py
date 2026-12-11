import errno
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import ssl
import time
import urllib.error
import urllib.request


def run(args: list[str], payload: object = None, expected: int = 0) -> str:
    result = subprocess.run(
        args, input=None if payload is None else json.dumps(payload),
        capture_output=True, text=True, timeout=600,
    )
    if result.returncode != expected:
        raise RuntimeError(f"{args}: exit {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def api(action: str, payload: object = None) -> dict:
    return json.loads(run(["/usr/libexec/atls-setup", action], payload))


def search_request(method: str, resource: str, *, analyst: str = "") -> dict:
    directory = Path("/var/lib/atls/setup/search/tls")
    context = ssl.create_default_context(cafile=str(directory / "ca.crt"))
    headers = {}
    if analyst:
        headers["Authorization"] = "Basic " + base64.b64encode(f"searchanalyst:{analyst}".encode()).decode()
    else:
        context.load_cert_chain(directory / "admin.crt", directory / "admin.key")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(f"https://localhost:9200/{resource}", method=method, headers=headers)
    with opener.open(request, timeout=10) as response:
        return json.load(response)


def assert_documents(expected: set[str], analyst: str) -> None:
    deadline = time.monotonic() + 60
    messages: set[str] = set()
    while time.monotonic() < deadline:
        try:
            search_request("POST", "atls-logs-*/_refresh")
            result = search_request("GET", "atls-logs-*/_search?size=100", analyst=analyst)
        except urllib.error.HTTPError as error:
            if error.code != 503:
                raise
            time.sleep(2)
            continue
        messages = {hit["_source"]["syslog"]["message"] for hit in result["hits"]["hits"]}
        if expected <= messages:
            return
        time.sleep(2)
    raise RuntimeError(f"Missing indexed runtime test messages: {expected - messages}")


def send_from_namespace(namespace: str, address: str, protocol: str, message: str) -> None:
    code = (
        "import socket,sys; "
        "s=socket.socket(socket.AF_INET, socket.SOCK_STREAM if sys.argv[2]=='tcp' else socket.SOCK_DGRAM); "
        "s.settimeout(10); s.connect((sys.argv[1],514)); "
        "raw='<34>1 2026-12-04T06:00:00Z host.example test 123 ID47 - '+sys.argv[3]; "
        "s.sendall((raw+('\\n' if sys.argv[2]=='tcp' else '')).encode()); s.close()"
    )
    run(["/usr/sbin/ip", "netns", "exec", namespace, "/usr/bin/python3", "-c", code, address, protocol, message])


def check_dashboards(address: str, passwords: dict) -> None:
    certificate = "/var/lib/atls/setup/dashboards.crt"
    context = ssl.create_default_context(cafile=certificate)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
    )

    def request(path: str, body: dict | None = None, cookie: str = ""):
        headers = {"Content-Type": "application/json", "osd-xsrf": "atls-test"}
        if cookie:
            headers["Cookie"] = cookie
        data = json.dumps(body).encode() if body is not None else None
        with opener.open(urllib.request.Request(f"https://{address}:5601{path}", data=data, headers=headers),
                         timeout=30) as response:
            return response.status, response.headers, response.read()

    deadline = time.monotonic() + 180
    last_error = "no response"
    while time.monotonic() < deadline:
        try:
            if request("/app/login")[0] == 200:
                break
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            last_error = str(error)
        time.sleep(2)
    else:
        raise RuntimeError(f"Dashboards login is not available over verified HTTPS: {last_error}")
    for role, username in (("administrator", "searchadmin"), ("analyst", "searchanalyst")):
        status, headers, _ = request("/auth/login", {
            "username": username, "password": passwords[f"{role}_password"],
        })
        cookies = headers.get_all("Set-Cookie", [])
        authentication = [cookie for cookie in cookies if cookie.startswith("security_authentication=")]
        if status != 200 or not authentication or "secure" not in authentication[0].lower():
            raise RuntimeError(f"Dashboards {role} login did not return a secure session cookie")
        if role == "analyst":
            cookie = authentication[0].split(";", 1)[0]
            _, _, body = request("/api/console/proxy?path=atls-logs-write%2F_search&method=GET", {}, cookie)
            if json.loads(body)["hits"]["total"]["value"] < 2:
                raise RuntimeError("Dashboards analyst cannot retrieve existing logs")


def runtime_first_boot(config: dict, passwords: dict) -> None:
    run(["/usr/bin/systemctl", "start", "firewalld.service"])
    if os.environ.get("ATLS_DISPOSABLE_DASHBOARDS_TEST") == "yes":
        zone = Path("/etc/firewalld/zones/public.xml")
        zone.parent.mkdir(parents=True, exist_ok=True)
        zone.write_text(
            '<zone><short>ATLS management</short><service name="dhcpv6-client"/>'
            + "".join(
                f'<rule family="ipv4"><source address="192.0.2.0/24"/>'
                f'<destination address="{config["ingest_address"]}"/>'
                f'<port port="{port}" protocol="tcp"/><accept/></rule>'
                for port in (22, 9090)
            ) + "</zone>"
        )
        run(["/usr/bin/firewall-cmd", "--reload"])
    else:
        for port in (22, 9090):
            rule = (f'rule family="ipv4" source address="192.0.2.0/24" '
                    f'destination address="{config["ingest_address"]}" port port="{port}" protocol="tcp" accept')
            run(["/usr/bin/firewall-cmd", "--zone=public", f"--add-rich-rule={rule}"])
    baseline = run(["/usr/bin/firewall-cmd", "--zone=public", "--list-rich-rules"])
    try:
        result = api("activate-runtime", {"confirmation": "ACTIVATE LOGGING"})
    except RuntimeError:
        print(run(["/usr/bin/journalctl", "--no-pager", "-u", "atls-opensearch.service",
                   "-u", "atls-vector.service", "-n", "100"]), flush=True)
        raise
    if not result["enabled"] or result["services"] != {"opensearch": "active", "vector": "active"}:
        raise RuntimeError(f"Runtime is not active: {result}")
    rules = run(["/usr/bin/firewall-cmd", "--zone=public", "--list-rich-rules"])
    if any(line not in rules.splitlines() for line in baseline.splitlines() if line.strip()):
        raise RuntimeError("Activation modified existing management firewall rules")
    if rules.count('source address="0.0.0.0/0"') != 2:
        raise RuntimeError(f"Expected two any-sender rules: {rules}")
    secrets = set(run(["/usr/bin/podman", "secret", "ls", "--format", "{{.Name}}"]).splitlines())
    if secrets != {"atls-search-ca", "atls-search-node-cert", "atls-search-node-key",
                   "atls-vector-cert", "atls-vector-key"}:
        raise RuntimeError("Unexpected secrets remain after short-lived security bootstrap")
    run(["/usr/libexec/atls-setup", "activate-runtime"], {"confirmation": "ACTIVATE LOGGING"}, expected=2)
    run(["/usr/bin/systemctl", "stop", "atls-guardrails.timer"])
    expected: set[str] = set()
    for number in (18, 19):
        namespace, host, peer = f"atls-sender-{number}", f"atls-host-{number}", f"atls-peer-{number}"
        run(["/usr/sbin/ip", "netns", "add", namespace])
        run(["/usr/sbin/ip", "link", "add", host, "type", "veth", "peer", "name", peer])
        run(["/usr/sbin/ip", "link", "set", peer, "netns", namespace])
        run(["/usr/sbin/ip", "address", "add", f"198.{number}.0.1/24", "dev", host])
        run(["/usr/sbin/ip", "link", "set", host, "up"])
        run(["/usr/sbin/ip", "-n", namespace, "address", "add", f"198.{number}.0.2/24", "dev", peer])
        run(["/usr/sbin/ip", "-n", namespace, "link", "set", peer, "up"])
        run(["/usr/sbin/ip", "-n", namespace, "route", "add", "default", "via", f"198.{number}.0.1"])
        run(["/usr/bin/firewall-cmd", "--zone=public", f"--add-interface={host}"])
        for protocol in ("tcp", "udp"):
            message = f"runtime-test-{number}-{protocol}"
            expected.add(message)
            send_from_namespace(namespace, config["ingest_address"], protocol, message)
    assert_documents(expected, passwords["analyst_password"])
    if os.environ.get("ATLS_DISPOSABLE_DASHBOARDS_TEST") == "yes":
        before_alias = search_request("GET", "_alias/atls-logs-write")
        before_policy = search_request("GET", "_plugins/_ism/policies/atls-retention")
        status = api("dashboards-status")
        request = {
            "confirmation": "INSTALL PUBLIC DASHBOARDS", "address": status["address"],
            "trusted_cidr": status["trusted_cidr"], "public_hostname": "logs.example.com",
        }
        try:
            installed = api("install-dashboards", request)
        except RuntimeError:
            print(run(["/usr/bin/journalctl", "--no-pager", "-u", "atls-dashboards.service", "-n", "100"]),
                  flush=True)
            raise
        if not installed["enabled"] or installed["service"] != "active":
            raise RuntimeError(f"Dashboards did not become active: {installed}")
        if search_request("GET", "_alias/atls-logs-write") != before_alias:
            raise RuntimeError("Dashboards installation changed the log write alias")
        if search_request("GET", "_plugins/_ism/policies/atls-retention") != before_policy:
            raise RuntimeError("Dashboards installation changed the retention policy")
        assert_documents(expected, passwords["analyst_password"])
        check_dashboards(config["ingest_address"], passwords)
        for permanent in (False, True):
            args = ["/usr/bin/firewall-cmd", "--zone=public"]
            if permanent:
                args.append("--permanent")
            run([*args, "--query-port=5601/tcp"])
        print("DASHBOARDS-VM-FIRST-PASSED", flush=True)
    # An outage and process restart must replay the persistent Vector buffer.
    run(["/usr/bin/systemctl", "stop", "atls-opensearch.service"])
    for protocol in ("tcp", "udp"):
        message = f"runtime-test-replay-{protocol}"
        expected.add(message)
        send_from_namespace("atls-sender-18", config["ingest_address"], protocol, message)
    time.sleep(5)
    run(["/usr/bin/systemctl", "stop", "atls-vector.service"])
    run(["/usr/bin/systemctl", "start", "atls-opensearch.service", "atls-vector.service"])
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            health = search_request("GET", "_cluster/health?wait_for_status=yellow&timeout=5s")
            if health.get("status") in ("yellow", "green") and not health.get("timed_out"):
                break
        except (urllib.error.URLError, ConnectionError):
            pass
        time.sleep(2)
    else:
        raise RuntimeError("Search shard recovery did not complete after the test outage")
    assert_documents(expected, passwords["analyst_password"])
    journal = Path("/var/lib/atls/setup/runtime.json")
    record = json.loads(journal.read_text())
    record["phase"] = "preservation"
    journal.write_text(json.dumps(record))
    run(["/usr/bin/systemctl", "stop", "atls-vector.service"])
    if api("guard-runtime")["phase"] != "ready":
        raise RuntimeError("Disk recovery did not resume ingest below the low watermark")
    run(["/usr/bin/systemctl", "start", "atls-guardrails.timer"])
    private = Path("/var/lib/atls-runtime-test.json")
    private.write_text(json.dumps({"passwords": passwords, "messages": sorted(expected),
                                   "address": config["ingest_address"]}))
    private.chmod(0o600)
    print("RUNTIME-VM-FIRST-PASSED", flush=True)


def runtime_reboot() -> None:
    result = api("runtime-status")
    if not result["enabled"] or result["services"] != {"opensearch": "active", "vector": "active"}:
        raise RuntimeError(f"Runtime did not start offline after reboot: {result}")
    fixture = json.loads(Path("/var/lib/atls-runtime-test.json").read_text())
    assert_documents(set(fixture["messages"]), fixture["passwords"]["analyst_password"])
    if os.environ.get("ATLS_DISPOSABLE_DASHBOARDS_TEST") == "yes":
        installed = api("dashboards-status")
        if not installed["enabled"] or installed["service"] != "active":
            raise RuntimeError(f"Dashboards did not start after reboot: {installed}")
        check_dashboards(fixture["address"], fixture["passwords"])
        print("DASHBOARDS-VM-REBOOT-PASSED", flush=True)
    run(["/usr/bin/systemctl", "is-active", "--quiet", "atls-guardrails.timer"])
    print("RUNTIME-VM-REBOOT-PASSED", flush=True)


def archive_first_boot(config: dict) -> None:
    import atls_archive
    import atls_setup

    if Path("/usr/share/atls/archive-test-mode").exists():
        raise RuntimeError("Archive qualification must exercise a standard build without a test marker")
    plan = api("archive-storage-plan")
    if not plan["allocation_available"]:
        raise RuntimeError(f"Archive allocation is blocked: {plan}")
    request = {"preview_id": plan["preview_id"], "confirmation": plan["confirmation_phrase"]}
    if not api("prepare-archive-storage", request)["ready"]:
        raise RuntimeError("Archive storage did not become ready")
    installed = api("install-archive", {"confirmation": "INSTALL ARCHIVE", "retention_days": 30})
    if not installed["enabled"] or installed["service"] != "active":
        raise RuntimeError(f"Standard archive installation failed: {installed}")

    def wait_batch(message: str) -> dict:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            for batch in api("archive-batches", {"cursor": ""})["batches"]:
                response = atls_setup.archive_client().get_object(
                    Bucket=atls_setup.ARCHIVE_BUCKET, Key=batch["key"], IfMatch=batch["etag"])
                try:
                    events = atls_archive.decode_batch(response["Body"].read())
                finally:
                    response["Body"].close()
                if any(base64.b64decode(event["original_payload_base64"]).endswith(message.encode())
                       for event in events):
                    return batch
            time.sleep(2)
        raise RuntimeError(f"Installed archive did not preserve the raw message {message}")

    first = "archive-v1-before-outage"
    send_from_namespace("atls-sender-18", config["ingest_address"], "tcp", first)
    batch = wait_batch(first)
    alias_before = search_request("GET", "_alias/atls-logs-write")
    result = api("replay-archive", {
        "key": batch["key"], "etag": batch["etag"], "confirmation": "REPLAY ARCHIVE",
    })
    index = result["index"]
    search_request("POST", f"{index}/_refresh")
    replayed = search_request("GET", f"{index}/_search")
    if not any(base64.b64decode(hit["_source"]["original_payload_base64"]).endswith(first.encode())
               for hit in replayed["hits"]["hits"]):
        raise RuntimeError("Replay did not retain the original raw payload")
    if search_request("GET", "_alias/atls-logs-write") != alias_before:
        raise RuntimeError("Archive replay changed the live log write alias")
    print("ARCHIVE-VM-INSTALL-INGEST-REPLAY-PASSED", flush=True)

    run(["/usr/bin/systemctl", "stop", "atls-archive.service"])
    second = "archive-v1-during-outage"
    send_from_namespace("atls-sender-18", config["ingest_address"], "tcp", second)
    time.sleep(5)
    run(["/usr/bin/systemctl", "stop", "atls-vector.service"])
    run(["/usr/bin/systemctl", "start", "atls-archive.service"])
    deadline = time.monotonic() + 60
    while True:
        try:
            with atls_archive.s3_errors():
                atls_setup.archive_client().list_buckets()
            break
        except atls_archive.ArchiveError as error:
            if time.monotonic() >= deadline:
                raise
            print(f"Waiting for archive restart: {error}", flush=True)
            time.sleep(1)
    run(["/usr/bin/systemctl", "start", "atls-vector.service"])
    wait_batch(second)
    fixture = Path("/var/lib/atls-archive-test.json")
    fixture.write_text(json.dumps({"index": index, "key": batch["key"]}))
    fixture.chmod(0o600)
    print("ARCHIVE-VM-OUTAGE-RESTART-PASSED", flush=True)


def archive_reboot() -> None:
    result = api("archive-status")
    if not result["enabled"] or result["service"] != "active":
        raise RuntimeError(f"Archive did not start after reboot: {result}")
    fixture = json.loads(Path("/var/lib/atls-archive-test.json").read_text())
    if fixture["key"] not in {batch["key"] for batch in api("archive-batches", {"cursor": ""})["batches"]}:
        raise RuntimeError("Archive object did not survive reboot")
    if search_request("GET", f'{fixture["index"]}/_count')["count"] < 1:
        raise RuntimeError("Isolated replay index did not survive reboot")
    print("ARCHIVE-VM-REBOOT-PASSED", flush=True)


def main() -> None:
    if os.environ.get("ATLS_DISPOSABLE_STORAGE_TEST") != "yes" or not Path("/run/ostree-booted").exists():
        raise RuntimeError("Run only inside the purpose-built disposable bootc storage test VM")
    phase = Path("/var/lib/atls-storage-test-phase")
    current = phase.read_text().strip() if phase.exists() else "new"
    test_search = os.environ.get("ATLS_DISPOSABLE_SEARCH_TEST") == "yes"
    test_runtime = os.environ.get("ATLS_DISPOSABLE_RUNTIME_TEST") == "yes"
    test_archive = os.environ.get("ATLS_DISPOSABLE_ARCHIVE_TEST") == "yes"
    if test_runtime and not test_search:
        raise RuntimeError("Runtime qualification requires search qualification")
    if test_archive and not test_runtime:
        raise RuntimeError("Archive qualification requires runtime qualification")
    fingerprint = Path("/var/lib/atls-search-test-fingerprint")
    inventory = api("inventory")
    disks = [disk for disk in inventory["disks"] if disk["serial"] == "ATLS-STORAGE-TEST"]
    if current != "reboot-verified" and (len(disks) != 1 or disks[0]["path"] != "/dev/vdb"):
        raise RuntimeError("Required disposable test data disk identity is absent")
    if run(["/usr/sbin/getenforce"]).strip() != "Enforcing":
        raise RuntimeError("SELinux must remain enforcing")
    if current == "new":
        Path("/etc/atls").mkdir(mode=0o700, exist_ok=True)
        Path("/etc/atls/console-enrolled").touch(mode=0o600)
        config = {
            "profile": "small", "data_disk": "/dev/vdb", "retention_days": 7,
            "tcp514": False, "udp514": False, "ingest_address": "", "trusted_ingest_cidr": "",
        }
        if test_search:
            config.update(tcp514=True, udp514=True, ingest_address=inventory["ingest_addresses"][0],
                          trusted_ingest_cidr="0.0.0.0/0")
        passwords = {
            "administrator_password": secrets.token_urlsafe(24),
            "analyst_password": secrets.token_urlsafe(24),
        }
        if test_search:
            run(["/usr/libexec/atls-setup", "prepare-search"], passwords, expected=2)
        plan = api("preview", config)
        if not plan["provisioning"]["available"]:
            raise RuntimeError(f"Plan is blocked: {plan}")
        request = {
            "configuration": config,
            "preview_id": plan["provisioning"]["preview_id"],
            "confirmation": plan["provisioning"]["confirmation_phrase"],
        }
        if not api("prepare-storage", request)["ready"]:
            raise RuntimeError("Storage did not become ready")
        for name in ("search", "buffers"):
            mount = Path("/var/lib/atls/data") / name
            probe = mount / "quota-proof"
            probe.mkdir()
            run(["/usr/sbin/xfs_quota", "-x", "-c", f"project -s -p {probe} 900", str(mount)])
            run(["/usr/sbin/xfs_quota", "-x", "-c", "limit -p bhard=4m 900", str(mount)])
            rejected = False
            try:
                with (probe / "payload").open("wb", buffering=0) as output:
                    for _ in range(8):
                        output.write(b"x" * 1024**2)
            except OSError as error:
                if error.errno not in (errno.EDQUOT, errno.ENOSPC):
                    raise
                rejected = True
            if not rejected:
                raise RuntimeError(f"{name}: project hard quota did not reject excess writes")
            space = os.statvfs(mount)
            if (space.f_bavail * space.f_frsize < 1024**3 or
                    (probe / "payload").stat().st_blocks * 512 > 4 * 1024**2):
                raise RuntimeError(f"{name}: rejection was not an isolated 4 MiB project-quota limit")
            (probe / "payload").unlink()
            probe.rmdir()
        run(["/usr/libexec/atls-setup", "prepare-storage"], request, expected=2)
        run(["/usr/bin/systemctl", "start", "atls-vector-data-volume.service",
             "atls-opensearch-data-volume.service"])
        if test_search:
            result = api("prepare-search", passwords)
            if (not result["prepared"] or result["applications_enabled"] or
                    not result["retention_prepared"] or result["retention_days"] != 7):
                raise RuntimeError("Search credentials were not safely prepared")
            fingerprint.write_text(result["ca_fingerprint_sha256"])
            run(["/usr/libexec/atls-setup", "prepare-search"], passwords, expected=2)
            for path in Path("/var/lib/atls/setup").rglob("*"):
                if path.is_file() and any(password.encode() in path.read_bytes() for password in passwords.values()):
                    raise RuntimeError("A plaintext search password was persisted")
            for service in ("atls-vector.service", "atls-opensearch.service"):
                run(["/usr/bin/systemctl", "is-active", "--quiet", service], expected=3)
            print("SEARCH-VM-PREPARED-PASSED", flush=True)
        if Path("/etc/atls/enrolled").exists():
            raise RuntimeError("Storage preparation activated application enrollment")
        if test_runtime:
            runtime_first_boot(config, passwords)
        if test_archive:
            archive_first_boot(config)
        phase.write_text("prepared")
        print("STORAGE-VM-FIRST-PASSED", flush=True)
    elif current == "prepared":
        if not api("storage-status")["ready"]:
            raise RuntimeError("Storage did not persist across reboot")
        run(["/usr/libexec/atls-setup", "check-storage"])
        if test_search:
            result = api("search-status")
            if (not result["prepared"] or result["ca_fingerprint_sha256"] != fingerprint.read_text() or
                    not result["retention_prepared"] or result["retention_days"] != 7):
                raise RuntimeError("Verified search configuration did not persist across reboot")
            print("SEARCH-VM-REBOOT-PASSED", flush=True)
        if test_runtime:
            runtime_reboot()
        if test_archive:
            archive_reboot()
        if os.environ.get("ATLS_DISPOSABLE_DASHBOARDS_TEST") == "yes":
            journal = Path("/var/lib/atls/setup/dashboards.json")
            original = journal.read_text()
            Path("/var/lib/atls-dashboard-test-journal").write_text(original)
            interrupted = json.loads(original)
            interrupted["phase"] = "installing"
            journal.write_text(json.dumps(interrupted))
            phase.write_text("dashboards-interrupted")
        else:
            phase.write_text("reboot-verified")
        print("STORAGE-VM-REBOOT-PASSED", flush=True)
    elif current == "dashboards-interrupted":
        if os.environ.get("ATLS_DISPOSABLE_DASHBOARDS_TEST") != "yes":
            raise RuntimeError("Interrupted Dashboards test requires its explicit disposable test flag")
        result = api("dashboards-status")
        if not result.get("recovery_required"):
            raise RuntimeError("Interrupted Dashboards installation was not reported for recovery")
        run(["/usr/bin/systemctl", "is-active", "--quiet", "atls-dashboards.service"], expected=3)
        run(["/usr/bin/systemctl", "is-failed", "--quiet", "atls-dashboards-start.service"])
        runtime = api("runtime-status")
        if runtime["services"] != {"opensearch": "active", "vector": "active"}:
            raise RuntimeError("Interrupted Dashboards installation interfered with logging")
        fixture = json.loads(Path("/var/lib/atls-runtime-test.json").read_text())
        assert_documents(set(fixture["messages"]), fixture["passwords"]["analyst_password"])
        journal = Path("/var/lib/atls/setup/dashboards.json")
        journal.write_text(Path("/var/lib/atls-dashboard-test-journal").read_text())
        phase.write_text("reboot-verified")
        print("DASHBOARDS-VM-INTERRUPTED-PASSED", flush=True)
        print("STORAGE-VM-INTERRUPTED-PASSED", flush=True)
    elif current == "reboot-verified":
        if disks:
            raise RuntimeError("Detach the disposable data disk for the missing-disk check")
        run(["/usr/libexec/atls-setup", "check-storage"], expected=2)
        if test_search:
            run(["/usr/libexec/atls-setup", "search-status"], expected=2)
        result = subprocess.run(["systemctl", "start", "atls-vector-data-volume.service"], capture_output=True)
        if result.returncode == 0:
            raise RuntimeError("Volume preparation fell back to the OS without its data disk")
        if (Path("/var/lib/atls/data/buffers") / "data").exists():
            raise RuntimeError("Data directory fell back to the OS disk")
        if test_runtime:
            for name in ("opensearch", "vector"):
                run(["/usr/bin/systemctl", "is-active", "--quiet", f"atls-{name}.service"], expected=3)
            if not api("runtime-status").get("recovery_required"):
                raise RuntimeError("Missing data disk was not reported as requiring runtime recovery")
            if os.environ.get("ATLS_DISPOSABLE_DASHBOARDS_TEST") == "yes":
                run(["/usr/bin/systemctl", "is-active", "--quiet", "atls-dashboards.service"], expected=3)
            if test_archive:
                run(["/usr/bin/systemctl", "is-active", "--quiet", "atls-archive.service"], expected=3)
                run(["/usr/libexec/atls-setup", "archive-status"], expected=2)
                print("ARCHIVE-VM-MISSING-PASSED", flush=True)
            print("RUNTIME-VM-MISSING-PASSED", flush=True)
        print("STORAGE-VM-MISSING-PASSED", flush=True)
    else:
        raise RuntimeError(f"Unexpected test phase {current}")
    if os.environ.get("ATLS_DISPOSABLE_DASHBOARDS_TEST") == "yes" and current in ("new", "prepared"):
        run(["/usr/bin/systemctl", "reboot"])
    else:
        run(["/usr/bin/systemctl", "poweroff"])


if __name__ == "__main__":
    main()
