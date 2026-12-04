import os
from pathlib import Path
import secrets

import atls_dashboards
import atls_search


if os.environ.get("ATLS_DISPOSABLE_DASHBOARDS_TEST") != "yes":
    raise SystemExit("This fixture requires the disposable Dashboards test container")

root = Path("/certs")
directory = root / "dashboard-admin"


def api(method: str, resource: str, body: object) -> object:
    return atls_search.api(directory, method, resource, body)


preserved = {
    resource: api("GET", resource, None)
    for resource in (
        "_plugins/_security/api/internalusers/searchadmin",
        "_plugins/_security/api/internalusers/searchanalyst",
        "_alias/atls-logs-write",
        "_plugins/_ism/policies/atls-retention",
    )
}
password = secrets.token_hex(32)
atls_dashboards.provision_security(api, password)
for resource, expected in preserved.items():
    if api("GET", resource, None) != expected:
        raise AssertionError(f"Existing search state changed: {resource}")
try:
    atls_dashboards.provision_security(api, password)
except ValueError as error:
    if "already exists" not in str(error):
        raise
else:
    raise AssertionError("A repeated provisioning attempt must be refused")
atls_search.write_file(root / "dashboards/dashboard-config.json",
                       atls_dashboards.configuration(
                           "127.0.0.1", "logs.example.com", password, secrets.token_hex(32),
                       ))
print("Dashboards service identity added; existing accounts, alias and retention preserved")
