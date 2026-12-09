import base64
import gzip
import json
import os
import uuid
from pathlib import Path

from components.host import atls_archive, atls_search


if os.environ.get("ATLS_DISPOSABLE_ARCHIVE_REPLAY_TEST") != "yes":
    raise RuntimeError("Run only against the disposable OpenSearch security test instance")

index = "atls-replay-" + uuid.uuid4().hex
event_id = str(uuid.uuid4())
payload = b"unparsed synthetic archive replay"
event = {
    "event_id": event_id,
    "received_at": "2026-12-07T08:00:00Z",
    "timestamp": "2026-12-07T08:00:00Z",
    "source_address": "192.0.2.1",
    "transport": "syslog_tcp",
    "original_payload_base64": base64.b64encode(payload).decode(),
    "parse_status": "unparsed",
}
cisco_id = str(uuid.uuid4())
cisco_event = {
    **event,
    "event_id": cisco_id,
    "parse_status": "parsed",
    "syslog": {"appname": "%SYS-5-CONFIG_I", "message": "Configured from console"},
}
template = json.loads(Path("/component/opensearch/log-template.json").read_text())


def api(method, resource, body=None):
    return atls_search.api(Path("/test-search"), method, resource, body)


result = atls_archive.replay_batch(gzip.compress(json.dumps([event, cisco_event]).encode()), index, template, api)
if result["events"] != 2 or result["index"] != index:
    raise RuntimeError("Replay returned an incorrect result")
api("POST", f"{index}/_refresh")
document = api("GET", f"{index}/_doc/{event_id}")
stored = document["_source"]
if (base64.b64decode(stored["original_payload_base64"]) != payload or
        stored["parse_status"] != "unparsed" or stored["log_profile"] != "unparsed" or "timestamp" in stored):
    raise RuntimeError("Replay did not preserve the synthetic raw envelope")
cisco = api("GET", f"{index}/_doc/{cisco_id}")["_source"]
if cisco["log_profile"] != "cisco" or cisco["cisco"]["mnemonic"] != "CONFIG_I":
    raise RuntimeError("Replay did not enrich the synthetic Cisco record")
aliases = api("GET", f"{index}/_alias")
if aliases[index]["aliases"]:
    raise RuntimeError("Replay index must not join an existing write alias")
print("PASS isolated archive replay preserved raw payload and did not add a write alias")
