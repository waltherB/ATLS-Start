import json
import os
from pathlib import Path
import shutil
import tempfile
from unittest import mock

from components.host import atls_health, atls_search


if os.environ.get("ATLS_DISPOSABLE_HEALTH_TEST") != "yes":
    raise SystemExit("This fixture requires the isolated disposable-search test container")

with tempfile.TemporaryDirectory(dir="/certs") as work:
    directory = Path(work)
    shutil.copytree("/certs/admin", directory / "tls")
    if os.environ.get("PREPARED_SEARCH") == "yes":
        policy = json.loads(Path("/certs/bundle/retention-policy.json").read_text())
    else:
        policy = atls_search.retention_policy(7)
        atls_search.api(directory, "PUT", "_plugins/_ism/policies/atls-retention", policy)
    (directory / "retention-policy.json").write_text(json.dumps(policy))
    with mock.patch.object(atls_health.setup, "SEARCH", directory), \
         mock.patch.object(atls_health.Collector, "service", return_value="active"):
        collector = atls_health.Collector({}, 100)
        collector.check_search()
        if collector.current:
            raise RuntimeError(f"Unexpected retention incidents: {collector.current}")
        if collector.pending_retention and "atls-logs-000001" not in collector.pending_retention:
            raise RuntimeError("Unexpected unmanaged index in retention result")
        print("Collector verified real OpenSearch retention policy and ISM explain response")
