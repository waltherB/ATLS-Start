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


if os.environ.get("ATLS_DASHBOARDS_BOOTSTRAP") == "yes":
    atls_dashboards.bootstrap_default(api, "127.0.0.1", "localhost",
                                      str(root / "dashboards/dashboard.crt"), log_views=True)
    atls_dashboards.bootstrap_default(api, "127.0.0.1", "localhost",
                                      str(root / "dashboards/dashboard.crt"), log_views=True)
    mapping = api("GET", "_plugins/_security/api/rolesmapping/kibana_user", None)
    if mapping["kibana_user"]["users"] != ["searchadmin", "searchanalyst"]:
        raise AssertionError("Dashboards user mapping was not restored")
    for resource in (atls_dashboards.BOOTSTRAP_USER, atls_dashboards.BOOTSTRAP_ROLE,
                     atls_dashboards.BOOTSTRAP_MAPPING):
        atls_dashboards.require_absent(api, resource)
    print("Default Dashboards index pattern provisioned; temporary credentials removed")
    raise SystemExit(0)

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
