# Atea MaaS integration for `waltherB/ATLS-Start`

This package adapts the MaaS enrichment worker specifically to the public **ATLS Simple / ATLS-Start** appliance. It does **not** use the earlier `blackbox-demo-*` pods, Redpanda topic, Garage archive, or index names.

> **Current repository status:** ATLS-Start describes itself as an ARM64 logging development preview that must not be deployed to customers. MaaS integration does not change that status. Qualify the base appliance, this optional module, failure handling, resource usage, data processing, and upgrades before customer deployment.

## ATLS-Start alignment

The integration accounts for the repository's actual deployment model:

- RHEL 10 Image Mode / bootc appliance;
- rootful Podman and systemd/Quadlet-managed Vector/OpenSearch runtime;
- logging inactive until dedicated-disk setup, secured search preparation, and explicit Cockpit activation complete;
- secured OpenSearch with locally provisioned administrator/analyst accounts and TLS;
- optional Dashboards, separate from the enrichment worker;
- immutable `/usr` design, with runtime additions placed under writable `/var` and `/etc`;
- `atls-runtime.service` ordering rather than the old `blackbox-demo.target` or pod names.

The package is a host-side optional module:

```text
ATLS-Start Vector → secured OpenSearch event index
                              ↓
                    deterministic candidate query
                              ↓
              /var/lib/atls-maas/atls_maas_worker.py
                              ↓ HTTPS
                         Atea MaaS
                              ↓
                 validated ai.* document update
```

Raw ingestion is not changed. If MaaS is unavailable, Vector and OpenSearch continue operating.

## Package contents

| File | Purpose |
|---|---|
| `install-atls-start.py` | Verifies ATLS-Start, inspects actual indices/templates, adds mappings, creates the OpenSearch service account, and installs the service. |
| `atls_maas_worker.py` | Polls, claims, redacts, calls MaaS, validates, and enriches candidate events. |
| `systemd/atls-maas.service` | Hardened host systemd service ordered after `atls-runtime.service`. |
| `candidate-query.example.json` | Conservative deterministic prefilter; copy is installed for site-specific tuning. |
| `atls-maas.env.example` | Reference configuration. The installer writes the real root-owned file. |
| `tests/test_worker.py` | Mock OpenSearch/MaaS integration and installer tests. |

## Prerequisites

Complete the ATLS-Start Cockpit flow before installing this module:

1. Console administrator enrollment.
2. Dedicated data-disk preparation.
3. Secured OpenSearch preparation, including the administrator account and TLS.
4. Explicit logging activation.
5. At least one representative Cisco event indexed, unless using `--allow-empty-index` before first ingest.

Obtain from Atea MaaS onboarding:

- full inference endpoint, not merely the service base URL;
- exact API model identifier;
- API credential and required auth header/scheme;
- confirmation of OpenAI compatibility or the actual request/response contract;
- source/NAT IP allow-listing;
- private CA material if the endpoint does not use a publicly trusted chain;
- approved data classification and permitted event fields.

## 1. Find the OpenSearch CA certificate

Use the CA configured for the local OpenSearch REST endpoint—not the public Dashboards certificate. Candidate locations can be found without exposing file contents:

```bash
sudo find /etc/atls /var/lib/atls /etc/opensearch \
  -xdev -type f \( -iname '*ca*.pem' -o -iname '*ca*.crt' \) \
  -printf '%m %u:%g %p\n' 2>/dev/null
```

If the repository's setup code places it elsewhere, use that exact path.

## 2. Inspect the live ATLS-Start index and template

Do not guess an index name from the older ATLS implementation. The command prompts securely for the existing OpenSearch administrator password:

```bash
sudo ./install-atls-start.py inspect \
  --opensearch-ca-file /PATH/TO/ATLS-OPENSEARCH-CA.crt \
  --admin-user ACTUAL_ATLS_SEARCH_ADMIN
```

It lists only non-system indices and the composable index templates. Record:

- the event index or date-based index family;
- the corresponding index pattern, such as `logs-*`;
- the template name controlling those indices.

## 3. Install without starting

```bash
sudo ./install-atls-start.py install \
  --opensearch-ca-file /PATH/TO/ATLS-OPENSEARCH-CA.crt \
  --admin-user ACTUAL_ATLS_SEARCH_ADMIN \
  --index-pattern 'ACTUAL-ATLS-EVENT-PATTERN-*' \
  --index-template ACTUAL_ATLS_TEMPLATE \
  --maas-endpoint 'https://ONBOARDED-MAAS-ENDPOINT/v1/chat/completions' \
  --maas-model 'EXACT-API-MODEL-ID'
```

The installer prompts for both the OpenSearch administrator password and MaaS key. They are therefore not exposed in shell history or process arguments.

For a custom MaaS response shape:

```bash
sudo ./install-atls-start.py install \
  ... \
  --maas-api-style raw_json \
  --maas-response-pointer /output/result
```

For a private MaaS CA:

```bash
sudo ./install-atls-start.py install ... \
  --maas-ca-file /secure/input/maas-ca.crt
```

### Installer API operations

The installer performs the configuration calls in this order:

1. `GET /` — TLS/authentication and cluster identity.
2. `GET /_cat/indices` — identify live, non-system event indices.
3. `GET /_index_template` — identify the controlling composable template.
4. `GET` and `PUT /_index_template/{name}` — add explicit `ai.*` mappings without replacing existing settings/mappings.
5. `PUT /{pattern}/_mapping` — add the same mapping to existing indices.
6. `PUT /_plugins/_security/api/roles/atls_maas_enricher` — create an index-scoped role.
7. `PUT /_plugins/_security/api/internalusers/atls-maas` — generate a dedicated service credential.
8. `PUT /_plugins/_security/api/rolesmapping/atls_maas_enricher` — map only its backend role.
9. Validate the generated service account before enabling the unit.

The transient administrator password is never written to disk. The service gets only search/get/update rights for the configured event index pattern plus read-only composite cluster operations. It cannot administer OpenSearch security or index templates.

## 4. Review installed files and candidate logic

```bash
sudo stat /etc/atls-maas/maas.env
sudo sed -n '1,200p' /etc/atls-maas/candidate-query.json
sudo systemctl cat atls-maas.service
```

Installed locations:

```text
/etc/atls-maas/maas.env                 root:atls-maas 0640
/etc/atls-maas/opensearch-ca.crt        root:atls-maas 0640
/etc/atls-maas/candidate-query.json     root:atls-maas 0640
/var/lib/atls-maas/atls_maas_worker.py
/etc/systemd/system/atls-maas.service
```

The example candidate query selects high-severity events and selected normalized actions. Adapt it to the fields actually emitted by ATLS-Start's Vector pipeline and to verified Cisco message IDs. Keep deterministic rules ahead of MaaS to control cost and false positives.

## 5. Test in stages

Load the protected service environment without printing it:

```bash
sudo -u atls-maas bash -c '
  set -a
  source /etc/atls-maas/maas.env
  set +a
  exec /var/lib/atls-maas/atls_maas_worker.py doctor
'
```

Make one explicit, potentially billable synthetic MaaS call:

```bash
sudo -u atls-maas bash -c '
  set -a
  source /etc/atls-maas/maas.env
  set +a
  exec /var/lib/atls-maas/atls_maas_worker.py test-maas --yes
'
```

Process at most one event batch:

```bash
sudo -u atls-maas bash -c '
  set -a
  source /etc/atls-maas/maas.env
  set +a
  exec /var/lib/atls-maas/atls_maas_worker.py run --once
'
```

Inspect `ai.*` fields and confirm that raw fields remain unchanged before starting continuously.

## 6. Start and operate

```bash
sudo systemctl start atls-maas.service
sudo systemctl status atls-maas.service
sudo journalctl -u atls-maas.service -f
```

The installer enables but does not start the service unless `--start` is supplied.

Requeue events after correcting an error:

```bash
sudo -u atls-maas bash -c '
  set -a; source /etc/atls-maas/maas.env; set +a
  exec /var/lib/atls-maas/atls_maas_worker.py requeue failed
'
```

Requeue claims left stale by an unclean stop:

```bash
sudo -u atls-maas bash -c '
  set -a; source /etc/atls-maas/maas.env; set +a
  exec /var/lib/atls-maas/atls_maas_worker.py requeue stale --stale-minutes 30
'
```

## Result contract

The model must return one JSON object with exactly:

```json
{
  "scenario_id": "cisco_syslog_triage",
  "classification": "benign | suspicious | likely_incident | insufficient_data",
  "severity": "low | medium | high | critical",
  "confidence": 0.0,
  "summary": "Short factual summary",
  "observables": ["Only values present in input"],
  "recommended_next_actions": ["Manual validation only"],
  "missing_context": ["Required missing facts"],
  "safety_note": "Uncertainty and no-automatic-action note"
}
```

The worker rejects missing/extra keys, markdown instead of JSON, invalid enums, out-of-range confidence, and non-string arrays.

## Safety, failure and cost controls

- A MaaS failure sets `ai.processing_status=enrichment_failed`; it does not stop Vector or raw OpenSearch ingestion.
- The worker uses optimistic `_seq_no`/`_primary_term` claims to avoid duplicate processing by concurrent workers.
- Retry applies only to retryable HTTP failures and uses exponential backoff.
- Repeated failures open a circuit breaker.
- Credentials and probable secrets are redacted before transmission.
- Only allow-listed source fields are loaded from OpenSearch.
- Input/output limits and sequential processing bound consumption.
- Prompts, MaaS responses, and API keys are not written to the service log.
- `ai.*` remains advisory. Do not automate remediation based solely on model output.
- MaaS standard service does not imply fixed model latency or throughput; retain the fail-safe design.

## Local package validation

```bash
python3 -m py_compile atls_maas_worker.py install-atls-start.py
python3 -m unittest discover -s tests -v
```

The tests use local mock endpoints and consume no MaaS tokens.

## Source-image integration later

For a controlled ATLS-Start image release, move these artifacts into the repository's `components` tree and install them from `Containerfile` into `/usr/libexec` and `/usr/lib/systemd/system`. Do that only together with:

- pinned and reviewed artifacts;
- an explicit Cockpit optional-module workflow;
- rollback/removal support;
- ARM64 disposable-VM qualification;
- offline reboot and missing-disk tests;
- MaaS outage/recovery tests;
- SELinux enforcing validation;
- release/security acceptance gates.

The runtime installer is intentionally used for the current development preview so the MaaS experiment does not silently alter ATLS-Start's core logging activation path.
