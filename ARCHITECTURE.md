# ATLS Start: portable log appliance

Status: architecture and implementation plan with ARM64 and AMD64 logging development
preview; not customer-ready.
Prepared 2026-12-03. RHEL means Red Hat Enterprise Linux 10.

The current QCOW2 candidates support console enrollment of `atlsadmin`
(serial on ARM64, graphical on AMD64),
key-only remote SSH, and password-authenticated containerized Cockpit on
management TCP 9090. Cockpit is bundled offline, runs as a dedicated non-root
container account with an ephemeral home, and connects to the host bridge using
loopback SSH with pinned host keys. Host `cockpit-system` supplies the browser
shell; native `cockpit-ws` is excluded. The selected IPv4/CIDR restrict management
access; the DHCP address must remain stable. Console enrollment does not activate
logging services or create search accounts. See [README.md](README.md) for the
verified images, setup instructions, and qualification limits. Native container
builds and emulated VM checks do not qualify the intended production hypervisors.

The v6 image adds a read-only Cockpit planner and explicitly confirmed
dedicated-disk preparation. The latter creates LVM-isolated XFS search/buffer
filesystems, inherited hard project quotas and persistent UUID mounts, with
identity revalidation and a failure journal. Unsafe disks and stale/unconfirmed
plans are refused; missing/drifted storage blocks core service execution rather
than falling back to the OS disk. The earlier v5 image predates these features.
The source also prepares unique appliance PKI and local password-hashed search
accounts through Cockpit after storage verification. Its private, checksummed
bundle and failure journal are staging state, not active service configuration.
The generated configuration has been exercised against pinned OpenSearch with
verified TLS, password authentication, restricted roles and Vector buffer replay.
New bundles also stage a rollover-aware index template and an ISM policy that
retains completed indexes for the selected number of days since rollover.
The v6 image also adds separate, explicitly confirmed offline runtime activation,
live account/retention bootstrap and disk-admission monitoring. Certificate
managed 30-day HTTPS certificate renewal and replacement are implemented in the
development source. Broader rotation/recovery qualification, full audit
retention and release qualification remain unimplemented.
Successful preparation alone is not application enrollment or release
qualification. Disposable-VM tests cover actual ingest, outage replay, offline
reboot and missing-disk blocking with SELinux enforcing. The clean v6 QCOW2
passes console/Cockpit login tests; the earlier v5/user VM is unchanged.

## 1. Scope and recommended decisions

Build a single-customer, single-node appliance for sites without central logging.
Core logging must operate without an internet connection after installation;
optional remote AI requires connectivity to the configured API endpoint.

- Image-based RHEL 10 operating system managed with bootc.
- amd64/x86_64 and arm64/aarch64 builds.
- ISO installer, QCOW2, and VMDK deliverable targets.
- Application containers managed by Podman Quadlets, not Kubernetes or Compose.
- Cockpit is the only supported configuration interface.
- Version 1: Vector ingest, OpenSearch, OpenSearch Dashboards, local S3 archive,
  and guardrails, on one host. Size and explicitly enable services in Cockpit.
- Version 2: Keycloak/AD authentication and forensic S3 protection.
- A remote OpenAI-compatible log-analysis assistant remains future work.
- Local-first operation, with optional offsite forensic delivery.
- First boot: expose Cockpit only on the configured management network
  (all IPv4 networks by default; configurable at enrollment);
  leave Dashboards and all ingest listeners disabled until setup. The administrator enrolls
  locally at the console, then creates unique search admin and analyst accounts
  in Cockpit. The login preview implements only console enrollment and
  management access on TCP 22/9090. Optional public Dashboards installation is
  implemented as a development feature but is not customer-qualified;
  Cockpit-driven network reconfiguration remains unimplemented.

Recommended defaults are TLS for configured ingest, persistent bounded buffers,
seven or fourteen days of searchable logs depending on sizing profile, and
explicit retention budgets. All ingest is disabled until setup; plain TCP/UDP
require explicit opt-in and then accept any IPv4 sender on the selected ingest
address, without a sender allowlist. SSH/Cockpit management restrictions are unchanged.
Forensic retention is never silently shortened to keep ingestion running.

This design is not highly available. One appliance failure can stop ingest and
search. Local archives on the same appliance are not disaster-recovery backups.
There is no automatic customer-to-customer data reuse: decommission or securely
erase customer data and credentials before repurposing the appliance.

## 2. Component layout

```text
Customer senders
  | Syslog TLS/TCP/UDP, HTTPS JSON
  v
Vector: capture original payload + receive metadata, before parsing/filtering
  |
  +--> normalize/enrich --> persistent search buffer --> OpenSearch
  |                                                    |
  |                                             OpenSearch Dashboards
  |
  +--> persistent archive buffer --> local S3 operational archive [optional]
  |
  +--> persistent forensic buffer --> forensic S3 destination [optional]
                                      local or offsite
                                      |
                         offsite copy worker if local staging is selected

Cockpit + custom ATLS page
  --> authenticated, narrowly privileged configuration controller
  --> validated configuration, Quadlets, storage policy, health, updates

Optional Keycloak + PostgreSQL --> OIDC --> OpenSearch Dashboards
                    |
                 customer AD through LDAPS user federation

OpenSearch Dashboards --> approved, redacted request --> OpenAI-compatible API
       |                       |
       +--> alert-rule draft   +--> Cockpit configures endpoint and policies
                  |
           administrator review --> OpenSearch Alerting
```

### Runtime boundaries

| Component | Deployment | Persistent state |
| --- | --- | --- |
| Vector | Quadlet | Disk buffers and checkpoints |
| OpenSearch | Quadlet, single-node | Search indexes and security state |
| Dashboards | Quadlet | Saved objects in OpenSearch |
| Local S3 service | Optional Quadlet | Object data, versioning, service metadata |
| Keycloak + PostgreSQL | Optional separate Quadlets | Realm configuration and database |
| Forensic copy/verification worker | Optional Quadlet | Delivery ledger and manifests |
| Disk-admission monitor | Existing host configuration controller and timer | Guardrail state and journal alerts |
| AI integration | Optional Dashboards/OpenSearch extensions; extra Quadlet only if needed | Configuration, audit records, optional draft state |
| Cockpit web service | Non-root Quadlet; ARM64 QCOW2 login preview qualified | Host certificates and configuration |
| Configuration controller | Host system service | Desired configuration and revisions |

Kernel, systemd, Podman, bootc, networking, firewalld, SELinux, time sync, Cockpit
host bridge, and the narrowly privileged controller are OS infrastructure.
Containers must not receive the Podman socket or unrestricted host-root mounts.
The controller is the explicit host-side exception needed to manage the host.
Disk admission uses that same exception: XFS project quota checks and systemd/
firewall admission changes are host-controller operations, not a new privileged
application container. OpenSearch, Vector and Cockpit remain Quadlets. Optional
module/forensic alerting and delivery monitoring are not implemented.

Phase 0 must qualify containerized Cockpit with the RHEL 10 host bridge and custom
package on both architectures. Do not silently substitute native cockpit-ws:
if containerized Cockpit is unsuitable, obtain approval for a host-web-service
exception before implementing that alternative.

For the ARM64 implementation, the selected approach is an unprivileged Cockpit
web-service container using host networking and local SSH authentication to
the host bridge. Restrict password-based SSH access to loopback, disable remote
host selection, verify host keys, and bind the browser endpoint only to the
approved management network. Qualify login, network isolation, TLS certificate
persistence, and recovery before enabling it. This choice does not grant the
container an unrestricted host filesystem mount.

## 3. Immutable image and delivery

Use the RHEL 10 bootc base and bootc-image-builder. Build OS packages and vendor
Quadlets into the image; do not install packages interactively at customer sites.
Writable `/etc` and `/var` hold configuration and state; "immutable" does not mean
that log data or configuration is read-only.

Use architecture-native RHEL build/test workers for the initial supported
pipeline. Do not make cross-architecture emulation a production prerequisite.
Pin the OS base, builder, and application images by digest and record an SBOM,
licenses, checksums, and a release manifest. Validate image signatures at install
and update boundaries. Confirm Red Hat entitlement and redistribution terms
before distributing customer images; do not embed registry credentials.

| Deliverable | amd64 | arm64 | Qualification |
| --- | --- | --- | --- |
| ISO | Target | Target | Offline install and reboot on documented UEFI hardware/VM |
| QCOW2 | Target | Target | Native-architecture KVM/QEMU boot and persistence |
| VMDK | Target | Target, unqualified | Builder support plus an explicitly named compatible hypervisor |

A VMDK file is not an OVA or proof of VMware guest support. ARM VMDK generation
and a compatible ARM hypervisor must both be established. If either is missing,
the complete six-artifact requirement remains blocked; report that explicitly.
Do not label converted but unbooted disks as supported.

Ship required application images offline, preferably using qualified bootc bound
images. Test that installation, first boot, and enabled applications require no
registry access. Include optional-module images in the offline delivery bundle.
An enabled remote AI module needs its configured API endpoint, but not registry
access; loss of that endpoint must not affect core logging.
Updates are signed, versioned bundles imported through Cockpit or fetched from an
approved registry. No uncontrolled per-container auto-updates.

OS rollback does not roll back OpenSearch indexes or database migrations. Require
compatibility checks, state backups, and tested restore procedures before upgrades
that change persistent formats. Reserve room for current and rollback images.

## 4. Ingest and data model

Supported initial inputs:

| Input | Proposed port | Policy |
| --- | --- | --- |
| Syslog over TLS/TCP | 6514 | Preferred; server TLS, optional required client certificates |
| Syslog TCP | 514 | Disabled initially; any IPv4 sender when enabled on the selected ingest address |
| Syslog UDP | 514 | Disabled initially; any IPv4 sender when enabled; best effort |
| HTTP JSON over TLS | 8443 | Authenticated endpoint; bounded requests and rate limits |

Management and ingest interfaces/firewall zones are separate. OpenSearch, S3
administration, PostgreSQL, and Keycloak management are not publicly exposed.
Dashboards must support an explicitly enabled, internet-reachable HTTPS endpoint
for customer administrators and analysts, including users connecting from any
internet address. Its access policy is independent of the configured Cockpit
management network; public DNS and routing or forwarding are deployment
prerequisites. Authentication and authorization must protect the endpoint.
The development installer requires a public DNS hostname and explicit
confirmation before opening TCP 5601 to all internet addresses. Cockpit and
Dashboards use automatically renewed 30-day self-signed HTTPS certificates;
Cockpit controls can replace them with a matching customer certificate and
private key. Customer certificates are never silently replaced and are not
automatically renewed. Renewal changes the fingerprint, and self-signed
certificates are not trusted by browsers by default. Public exposure and
certificate workflows are implemented in the development source but remain
unqualified for customer use; public routing, certificate recovery, security,
and reboot behavior require disposable-VM tests.
Support RFC 3164/5424 and explicitly test supported TCP framing, including octet
counting. Define maximum event/request sizes and visible rejection counters.

Capture a raw envelope before normalization: event ID, original payload bytes
(base64 where necessary), receive time in UTC, source address, listener identity,
and transport metadata. Preserve the whole HTTP body before JSON decoding and
identify individual records within accepted batches. Keep sender timestamps
separate from trusted receive timestamps.

The envelope preserves application payloads, not Ethernet packets, TCP framing,
or TLS ciphertext. Phase 0 must prove that the selected Vector sources retain
the required bytes. If a built-in syslog decoder discards the original message,
use a raw-capable input/framing path before parsing; do not reconstruct "raw"
evidence from normalized fields. Any adapter requires an explicit design review.

The initial supported syslog payloads are UTF-8. Non-UTF-8 payload support is
explicitly excluded at the user's request and is not covered by raw/forensic
preservation guarantees. Isolated tests show that Vector 0.64.0 preserves an
invalid UTF-8 octet-counted payload and the separate LF-only TLS path preserves
binary bytes; this does not expand the support scope.
Tests qualify TLS certificate rejection, TCP framing and a 65,536-byte payload
limit, plus complete UDP datagrams up to the IPv4 maximum of 65,507 payload bytes.
Visible rejection counters and configurable limits remain required before release.

Development TCP/UDP fragments use loopback port 514 until the configuration
controller selects an ingest address and any-sender firewall policy. TCP accepts
octet-counted UTF-8 and newline-framed messages; UDP treats each datagram as one
event, including any embedded/trailing newlines. Both remain explicit opt-ins,
not default-open ports. UDP delivery is best effort.

Parsing failures remain visible and go to a bounded quarantine stream; they are
not discarded from enabled raw archives. HTTP authentication failures and
oversized/rejected requests are counted, but their bodies are not promised as
accepted log evidence.

Use at-least-once delivery where the source/sink pair supports it. Stable event
IDs make replay duplicates identifiable. Do not claim exactly-once delivery:
TCP receipt is not a durable application acknowledgement, and UDP cannot retry.
For HTTP, qualify the exact durability point of a successful response; document
whether it means durable local acceptance or completion by required destinations.

## 5. Search and retention

Run one OpenSearch node with the security plugin enabled, TLS, dedicated service
credentials, and no demo certificates/users. Default data indexes to one primary
shard and zero replicas; this avoids misleading replica health on one node but
provides no redundancy.

The development ARM64 backend test now exercises verified TLS, separate
certificate-authenticated ingest/read-only analyst identities, empty internal
users, strict envelope mappings, and a pre-provisioned write alias. A separate
512 MiB Vector disk buffer replays synthetic records after a simulated backend
outage and Vector restart. Generated-account authentication and actual scheduled
rollover/deletion have additional isolated tests. Current source installs these
through explicit runtime activation with quota-backed storage and boot guards.
Current newly prepared search configurations permit dynamic fields for optional
custom search transforms; earlier prepared configurations retain strict mappings
and are not migrated. Dynamic field growth and conflicting types require
operational monitoring and qualification.
Certificate lifecycle, full auditing, sustained capacity, and power-loss tests
remain release gates; the delivered login image predates runtime activation.

Use controlled mappings, bounded field counts and sizes, rollover write aliases,
and Index State Management (ISM). Start with size/age rollover, then delete
eligible closed generations after the configured retention. Avoid per-host
indexes and dynamic mappings that allow unbounded field growth.

Track index age, bytes, shard count, write failures, and ISM failures. Retention
is a target subject to approved capacity policies, not a guarantee of unlimited
capacity. ISM scheduling is asynchronous; enforce a separate storage budget.
Never delete OpenSearch data files directly.

Operational S3 archives and OpenSearch snapshots are different:

- Archives are compressed raw-envelope batches for later selective replay.
- Snapshots preserve supported OpenSearch recovery state in a separate repository.
- Neither an archive nor an in-place snapshot on the same disk is an offsite backup.
- Provide a Cockpit restore/replay workflow into a separate index namespace.

## 6. Storage layout and guardrails

Prefer a dedicated data disk. Use separate filesystems/LVs or enforced quotas for
search, buffers, operational archives, and forensic staging. Directory separation
alone does not provide capacity isolation. Installer disk selection must be
explicit; never automatically format the first extra disk.

Keep the OS, container image storage, and management/audit reserve isolated from
log growth. Bound journald and container logs. Set per-service CPU, memory, process,
and file-descriptor limits, retaining host and filesystem-cache headroom.

Monitor each pool independently. Initial thresholds, to be validated under load:

| Condition | Action |
| --- | --- |
| 70% used or less than 24h predicted capacity | Warning in Cockpit; configured external alert |
| 80% used | Critical alert; execute already-approved ordinary expiry |
| 85% used or less than 6h capacity | Stop optional replay/backfill; escalate; apply selected ingest policy |
| 90% used | Preservation mode: stop accepting reliable ingest before reserve exhaustion |
| Recovery below 75% with adequate free bytes | Resume only after storage/destination health checks |

Use both percentages and absolute byte reserves, plus hysteresis. Coordinate
OpenSearch low/high/flood-stage settings with these earlier appliance thresholds;
never disable flood-stage protection to conceal a full disk.
The controller must reconcile the full state rather than repeatedly restarting
services. Disk expansion is an explicit Cockpit operation with device validation.

### Recommended overflow modes

1. **Preservation (default):** bounded persistent buffers and backpressure; reject
   new HTTP work explicitly when unable to meet the configured durability policy.
   Pause/block reliable inputs as supported. UDP losses remain possible and must
   be reported as observed drops, not presented as an exact end-to-end loss count.
2. **Availability (explicit opt-in):** permit dropping according to a documented
   destination policy. Show loss counters, incident timestamps, and a persistent
   degraded-protection banner. Never claim complete forensic coverage in this mode.

When forensic protection is required, exhausting its spool blocks reliable
acceptance even if search remains healthy. Optional/best-effort offsite delivery
may decouple availability, but must clearly show the unprotected interval.
Do not assume Vector fan-out sinks are isolated: a blocked branch may backpressure
the entire topology. Prove the selected acknowledgement/buffering behavior in
failure tests and use a durable staging boundary if the chosen mode requires it.

Deletion never crosses policy boundaries. Operational expiry may delete only
eligible operational data. Emergency early search deletion requires explicit
prior opt-in and an audit trail. No automatic early forensic deletion or
retention reduction; a legal hold overrides expiry.

## 7. Small, medium, and large profiles

These are starting capacity budgets, not benchmarked throughput promises.
Rates are sustained raw payload volume; peak bursts, record size, parsing cost,
query concurrency, and storage latency must be measured during qualification.
CPU figures mean reserved vCPUs/cores, not heavily overcommitted capacity.

| Profile | Raw/day target | CPU | RAM | Search retention | Dedicated usable data | Minimum raw disk, rounded up |
| --- | --- | --- | --- | --- | --- | --- |
| Small | 10 GB | 4 | 16 GiB | 7 days | 1 TB SSD | 1.1 TB |
| Medium | 50 GB | 8 | 32 GiB | 14 days | 6 TB SSD | 6.2 TB |
| Large | 200 GB | 16 | 64 GiB | 14 days | 24 TB SSD/NVMe | 24.5 TB |

Reserve an additional 80 GiB OS disk. Initial OpenSearch heaps: 4/8/16 GiB,
respectively, subject to workload validation. Optional Keycloak/PostgreSQL and
S3 service memory must fit explicit reservations; reduce admitted load or enlarge
the profile if they do not fit. Large remains single-node, not HA.

Raw-disk minimums include filesystem/LVM overhead and profile headroom. The
planner checks the exact byte requirement and the setup preview displays it;
the table rounds up to a practical decimal-TB size.

Example data budgets (decimal GB/TB, excluding the OS):

| Profile | Search | Operational S3 | Total buffers | Unallocated/headroom |
| --- | --- | --- | --- | --- |
| Small | 250 GB | 500 GB | 100 GB | 150 GB |
| Medium | 2 TB | 2.5 TB | 0.5 TB | 1 TB |
| Large | 8 TB | 10 TB | 2 TB | 4 TB |

Assume up to 2x raw size for indexes initially and 30 days of operational archive
without counting on compression. Envelope/base64 overhead, index overhead,
merge space, duplicate records, object versions, and measured compressibility
must refine these figures before admission. For example, medium search payload
alone is `50 GB/day * 14 days * 2 = 1.4 TB`.

Allocate buffer quotas per enabled destination, not one shared unbounded pool.
Compute outage tolerance from raw rate plus envelope overhead; a desired 72-hour
offsite outage requires at least `raw bytes/second * 259200 * overhead factor`
for that destination alone. Search and operational-archive buffers are additional.
Cockpit must refuse a configuration whose total quotas/reserves exceed capacity.

A separate retained local forensic copy is NOT included in the operational S3
budget. Add its complete retention, versioning, and staging requirements, or use
an offsite destination with explicitly sized local outage buffers. Never silently
halve retention or count one physical copy as two independent copies.

## 8. Local S3 and forensic modules

### Operational archive

Qualify RustFS as the initial local S3 candidate, not an already-approved
production dependency. Its documentation advertises Object Lock; availability,
release maturity, ARM/AMD image manifests, licensing, resource use, and exact API
behavior remain release gates. If it fails, choose another maintained provider
through a recorded decision, not a silent fallback. Ceph is not the simple
single-node default for this appliance.

Archive-storage preparation requires currently unallocated VG capacity for the
archive filesystem plus profile headroom: 661.08 GB (small), 3,551.08 GB
(medium), or 14,201.08 GB (large). These are free-space prerequisites, separate
from the total raw-disk minimums in the profile table. A 1.1 TB disk does not
guarantee the required space remains after existing allocations; the preview's
shortfall is authoritative. The supported layout is a single PV in `atls_data`.
The single-host v1 scope includes local archive in standard ARM64 and AMD64
builds, with explicit storage and installation confirmation. This does not change
its qualification status; use disposable data until the release gates pass.
Forensic protection and Keycloak integration are deferred to version 2.

Use a private S3 endpoint with TLS, dedicated buckets, least-privilege service
identities, lifecycle configuration, and bounded multipart-upload cleanup.
Archive objects use collision-resistant keys containing appliance ID, receive
date, and batch ID. Configure bucket policies through Cockpit, not the vendor
console. Pin one qualified provider release for each appliance release.

### Forensic storage

Keep the forensic stream independent of parsing, filtering, and search retention.
Support a dedicated local locked bucket, a direct offsite S3 destination, or local
locked staging with verified offsite copies. Use separate credentials and ideally
separate administrative control for offsite storage.

- Enable versioning and validate bucket-default Object Lock retention before
  accepting forensic-protected traffic.
- Prefer COMPLIANCE retention when genuinely required; warn that it cannot be
  shortened through normal S3 administration. Do not enable long irreversible
  retention without confirmation and capacity calculation.
- Writer permissions cannot delete objects or bypass retention.
- Include payload hashes, batch event counts, time ranges, and signed manifests.
  Keep signing-key trust/verification material separate from ordinary data.
- Verify stored version IDs, hashes, retention metadata, and destination coverage;
  a successful upload response or multipart ETag alone is not integrity proof.
- For staged delivery, use a persistent delivery ledger, retries with backoff,
  idempotent object naming, and explicit verification before marking a copy safe.
- Do not expire the only staged copy before required offsite verification;
  retention expiry alone is not permission to remove undelivered evidence.
- Display oldest undelivered event age, pending bytes, last verified delivery,
  object-lock status, and gaps in protection.

Local Object Lock enforces S3 API policy, not protection from host root, physical
disk destruction, or a compromised storage server. Signed hashes detect certain
changes but do not prove that a sender supplied every event or that collection
never dropped one. No legal admissibility/compliance certification is implied.
Offsite storage in a separate trust domain is the recommended forensic option.

## 9. Cockpit configuration and identity

Build a dedicated ATLS Cockpit package; cockpit-podman alone is insufficient.
Expose a task-oriented interface rather than a collection of editable YAML files.

Pages: setup, overview/alerts, listeners/TLS, search/retention, storage/archives,
forensic protection, identity/AD, AI integration, updates/backup/restore, and
diagnostics.
Standard Cockpit pages handle approved host networking, time, and storage tasks.
Dashboards is for log investigation, not appliance configuration.

The custom controller owns versioned desired state and renders service configs,
Quadlet drop-ins, index policies, S3 settings, and identity settings. Use a typed
schema and documented APIs. Every change follows:

1. Authenticate and authorize; separate viewer, log analyst, and administrator.
2. Validate syntax, certificates, connectivity, quotas, and cross-field policies.
3. Show a redacted diff, restart impact, and irreversible-operation warnings.
4. Persist a revision and apply serialized changes with a recovery journal.
5. Run service-specific health checks; show applied/pending/failed states.
6. Roll back reversible changes where safe and report partial external changes.

Do not describe cross-service changes as fully atomic: S3 retention changes and
database migrations may be irreversible. Retain the last working configuration.
Detect out-of-band drift rather than overwriting it silently. Do not expose a
generic shell execution or arbitrary file-write API to the browser.
Audit who changed what and when, with secrets redacted; include host/control-plane
audit logs in enabled archives where possible, avoiding ingestion feedback loops.

Store secrets outside images and exported configuration, with restricted host
permissions and a qualified credential/Podman-secret mechanism. Provide Cockpit
rotation workflows; support customer CAs without disabling TLS verification.

### Authentication module

Use Keycloak with PostgreSQL for log-user identities and OpenSearch Dashboards
OIDC. Federate customer AD through validated LDAPS and map a small explicit set
of AD groups to log-reader/log-administrator roles. Check issuer, audience,
redirect URIs, and certificate trust. Use service credentials, not browser
sessions, for ingest and internal service communication.

Cockpit host login is a separate authentication boundary: Keycloak OIDC does not
automatically create valid host/PAM sessions. Recommend local host administrators
initially and optional AD membership through SSSD/realmd/PAM, with Kerberos SSO
where qualified. AD log-reader membership must not grant Cockpit host-admin access.
Unified Keycloak-based Cockpit login is a separate, unqualified enhancement.

Configure supported Keycloak realm/client/AD settings through the Cockpit
controller and Keycloak admin API; the Keycloak admin console is not required for
routine appliance setup. Keep a local break-glass host account and a separate
emergency search-administration procedure; test customer AD outages.

First boot uses unique per-installation enrollment credentials or a one-time
console enrollment flow, never a shared image password. Changing IP, DNS, TLS,
or authentication requires a reachability check and recoverable confirmation.
All routine post-enrollment configuration must be possible without SSH.

### AI-assisted log analysis and alerting

Provide an optional, disabled-by-default integration with the service's
OpenAI-compatible API. Administrators configure the endpoint in Cockpit;
authorized analysts use the assistant in OpenSearch Dashboards. The exact
endpoint paths, authentication, model names, request/response format, and support
for tool calls or streaming are **not yet specified**. Qualify against the actual
service before selecting an integration; do not assume every OpenAI-compatible
API has the same behavior.

Prefer the built-in OpenSearch Assistant Toolkit and ML Commons remote connector
where they satisfy the requirements. A connector alone only makes model calls; it
does not provide this entire user experience or enforce data-preview and alert
approval. If built-in tools cannot enforce those boundaries, add a restricted
Dashboards extension and, only if necessary, a dedicated Quadlet broker. Do not
enable unrestricted generic agent tools or direct connector/model access as a
workaround. Pin and test all plugin versions with the appliance's OpenSearch and
Dashboards versions and both CPU architectures.

**Cockpit configuration:** enable/disable, exact HTTPS API URL and model, TLS
trust/customer CA, credentials and rotation, approved source indexes/fields,
redaction policy, analyst roles, request/time/token budgets, usage and health.
Only administrators can change these settings. Show the data destination and
warn that approved content leaves the appliance. Use a narrowly scoped endpoint
allowlist plus network egress controls; never use a wildcard trusted-endpoint
pattern or disable certificate verification. Allow explicitly approved private
endpoints only after a security review and version-specific connector checks.
Do not expose credentials to the browser or logs. If ML Commons persists
connector credentials, qualify its encryption, access controls, backup/restore
and rotation behavior; do not claim a Podman secret alone protects stored copies.

**Analysis workflow:**

1. The analyst selects authorized log samples or aggregates and asks a question.
   Apply server-enforced index, document, and field permissions as that user;
   never use a broad service account to bypass their access.
2. Minimize and redact the selected data locally. Display the exact complete
   outgoing content, including question, context and any conversation history,
   destination and model. The user must approve each request before it is sent.
   Apply size and query limits and fail closed if redaction or preview fails.
3. Send only that approved content. No background ingest, unreviewed agent tool
   retrieval, automatic follow-up calls containing additional data, or other
   direct connector invocation may bypass this workflow.
4. Present the response as a suggestion, clearly identify the source/time range,
   and allow the analyst to inspect the underlying authorized records locally.
   Model answers can be incomplete or incorrect.

Treat logs and model output as untrusted, including prompt-injection attempts.
The model has no direct write, shell, arbitrary network, or notification access.
Prevent generated content from changing prompts, reading extra indexes, or
bypassing redaction or approval. No customer data is sent merely by enabling the
module or testing connectivity: use a synthetic test prompt.

**Alert workflow:** AI may draft a structured OpenSearch Alerting monitor, query,
trigger, schedule, severity and explanation from an approved analysis. Preview the
full draft, permitted index scope, test result, expected workload, and notification
destination. Validate the monitor against an allowlist and enforce the reviewing
administrator's permissions server-side. The AI cannot create or enable rules.
An administrator explicitly approves and enables each validated monitor through
the Dashboards workflow; record the exact revision and approver. Reject invented
fields, unsafe scripts, unauthorized destinations, or expensive schedules rather
than silently repairing them. Limit monitor count, frequency and notification
rate, and allow disable/rollback. Approved monitors run in OpenSearch without
calling the AI endpoint; AI outage does not stop existing alerts.

Audit enablement, policy changes, request approvals, selected scope, destination,
and rule approval without recording raw prompts, responses, secrets, or logs by
default. Conversation/draft storage is opt-in, access controlled, bounded and
subject to a configured retention; exclude it from support bundles by default.
Token/cost and error counters must not contain customer payloads. Treat remote
service retention, residency, and contractual data handling as customer approval
items; local redaction cannot guarantee removal of all sensitive information.

## 10. Phased implementation and acceptance gates

### Phase 0: feasibility and decisions

- Confirm RHEL content access, distribution terms, build workers, and hardware.
- Pin candidate application releases and inspect both architecture manifests.
- Boot a minimal RHEL 10 image on both architectures.
- Prove all six requested format/architecture artifacts or record blockers.
- Qualify Cockpit container/host-bridge operation and custom-package delivery.
- Prove raw payload preservation, HTTP acknowledgement semantics, Vector to
  OpenSearch compatibility, and fan-out backpressure behavior.
- Qualify local S3, Object Lock enforcement, and offsite API compatibility.
- For the AI module, qualify the API contract, OpenSearch Assistant/connector
  capabilities, preview enforcement, role isolation, and alert integration.
  Missing AI API details block that module, not the offline Level 1 appliance.

Exit: recorded tested versions, deployment matrix, threat/durability boundaries,
and explicit decisions for any unmet requirement. No production-support claim
based only on upstream feature lists.

### Phase 1: Level 1 appliance

- Containerfile, Quadlets, offline image bundling, CI artifact pipeline.
- Vector listeners, normalization/quarantine, persistent buffers.
- OpenSearch, Dashboards, TLS/bootstrap credentials, mappings and ISM.
- Custom Cockpit setup/configuration controller and health overview.
- Storage isolation, guardrails, admission checks, alerts and support bundle.

Exit: install offline; configure all listeners and retention using Cockpit only;
ingest and query test events; survive restart without losing acknowledged durable
events under the documented contract. Confirm full-disk behavior leaves Cockpit
available. Publish measured sizing limits, not assumed EPS figures.

### Phase 2: local archive

- Local S3 service, bucket lifecycle, archive browsing/status, credentials.
- Original-envelope archive batches, integrity checks, replay workflow.
- Optional separate OpenSearch snapshot repository and recovery workflow.

Exit: restore/replay known events and verify payloads/counts; expire only eligible
objects; prove S3 exhaustion cannot fill the OS or search filesystem.

### Phase 3: forensic module

- Raw fork, locked buckets, manifests, keys, offsite delivery ledger.
- Cockpit retention confirmation, outage policy, coverage and verification views.
- Initial deployment target: direct offsite S3, preservation mode, and 30-day
  COMPLIANCE retention. Validate the destination and calculate capacity before
  enabling protection; do not alter an existing bucket without confirmation.

Exit: attempt overwrite/version deletion/retention shortening using writer and
admin roles; test legal hold, multipart retries, tampering detection, deduplication,
and offsite outage recovery. Demonstrate preservation-mode acceptance stops
before spool exhaustion. Evidence reporting must expose any induced gap.

### Phase 4: optional AI assistant

- Cockpit connection/security controls and compatible OpenSearch integration.
- Dashboards redacted preview-and-approve analysis and alert-rule draft workflow.
- Administrator-only monitor approval, audit, budget and offline degradation.

Exit: capture outbound requests and verify each exactly matches an approved
redacted preview, including conversation context; verify unapproved, unauthorized,
or failed-redaction paths send nothing. Test malicious log instructions and model
output, index isolation, endpoint restrictions, secret rotation, budgets and
service failures. Prove an analyst or model cannot directly create/enable a
monitor; an administrator can review, test and enable one, and that monitor
continues to work while the API is offline.

### Phase 5: identity module

- Keycloak/PostgreSQL, OIDC, AD federation, group mappings.
- Cockpit-driven identity setup; optional host AD join and break-glass tests.

Exit: verify allowed/denied access, role isolation, certificate rotation, AD
outage behavior, and no accidental host-admin rights for log analysts.

### Phase 6: release qualification

- Native boot/install tests for every supported format/architecture combination.
- Sustained profile-load tests with concurrent queries and measured burst limits.
- Power-loss/reboot tests during buffering, uploads, indexing, and configuration.
- Exhaust each storage pool; simulate OpenSearch, S3, DNS, clock, AD, and TLS faults.
- Reconnect after an offsite outage; verify coverage, checksums, and queued retries.
- Verify remote AI failure cannot block ingestion, search, or existing alerts.
- OS/application upgrade, config migration, rollback, and state restore tests.
- Fully disconnected installation and signed offline-update rehearsal.
- Clean customer handover and secure decommissioning runbooks.

Exit: reproducible artifacts, checksums/SBOM, support matrix, passing acceptance
results, known limitations, and Cockpit-only operator documentation.

## 11. Source references

Upstream documentation supports the direction, not qualification of this appliance.
Recheck against pinned releases during Phase 0.

- [RHEL 10 bootc image creation and disk formats](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/using_image_mode_for_rhel_to_build_deploy_and_manage_operating_systems/creating-bootc-compatible-base-disk-images-by-using-bootc-image-builder)
- [RHEL 10 image-mode lifecycle](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/using_image_mode_for_rhel_to_build_deploy_and_manage_operating_systems/managing-rhel-bootc-images)
- [Vector S3 sink](https://vector.dev/docs/reference/configuration/sinks/aws_s3/)
- [Vector buffering model](https://vector.dev/docs/architecture/buffering-model/)
- [OpenSearch ISM policies](https://docs.opensearch.org/latest/im-plugin/ism/policies/)
- [OpenSearch cluster settings](https://docs.opensearch.org/latest/install-and-configure/configuring-opensearch/cluster-settings/)
- [OpenSearch OIDC authentication](https://docs.opensearch.org/latest/security/authentication-backends/openid-connect/)
- [OpenSearch Assistant for Dashboards](https://docs.opensearch.org/latest/dashboards/dashboards-assistant/index/)
- [OpenSearch remote model connectors](https://docs.opensearch.org/latest/ml-commons-plugin/remote-models/connectors/)
- [OpenSearch connector security and trusted endpoints](https://docs.opensearch.org/latest/ml-commons-plugin/remote-models/index/)
- [OpenSearch Alerting monitors](https://docs.opensearch.org/latest/observing-your-data/alerting/monitors/)
- [Cockpit packages](https://docs.cockpit-project.org/cockpit-guide/latest/guide/packages.html)
- [Cockpit Kerberos SSO](https://docs.cockpit-project.org/cockpit-guide/latest/guide/sso.html)
- [Keycloak administration and AD federation](https://www.keycloak.org/docs/latest/server_admin/index.html)
- [RustFS Object Lock](https://docs.rustfs.com/en/administration/data/object/object-lock)
