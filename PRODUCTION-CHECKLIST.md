# ATLS Start version 1 production checklist

This is a release checklist, not evidence that the appliance is qualified.
Complete it using a named release candidate and record the test results,
environment, date, and any approved exceptions for each item.
Do not use the development preview for customer data.

## Proposed pilot targets

- VMware on AMD64: installer ISO, small profile, 80 GB OS disk.
- KVM on ARM64: QCOW2, small profile, 80 GB OS disk.
- Broad Cisco support and Linux sources using journald and syslog-ng, 30-day
  retention, and two users. Specific Cisco platforms and TLS capabilities are
  not yet known. Log volume and peak rate are not yet known, so capacity and
  retention are not guaranteed.
- Interfaces exposed only to the customer network, with both TLS and plaintext
  syslog; online installation is acceptable. Allowed senders, TLS certificate
  provisioning, and client-authentication requirements still need agreement.
- Central backup software is planned; backup scope, recovery objectives,
  restore procedure, and alert destination are undecided.

These are proposed requirements, not tested or approved deployment targets.
The data disk is separate from the OS disk; size it from the storage preview
and measured workload. TLS syslog is not yet installed in the appliance. A
VMware environment is available; confirm an AMD64 target for the ISO test. The
available local Mac is ARM64; its QEMU tests do not qualify AMD64 VMware or
ARM64 KVM. An ARM64 KVM test target remains to be identified.

### Preliminary evidence

- 2026-12-10: the build-wrapper regression tests passed on macOS ARM64 for
  source commit `92cb3ea`. This does not build or validate an installer.
- 2026-12-10: the isolated ARM64 Vector TLS framing and certificate-rejection
  tests passed on the Linux build host for source commit `92cb3ea`. They do not
  demonstrate an installed TLS listener or qualify either pilot target.
- 2026-12-10: the ARM64 QCOW2 GPT has a root partition of exactly 80 GiB and
  an 81.5 GiB virtual disk. Builder manifests generated with 8 GiB and 80 GiB
  settings produced different root sizes despite both reporting
  `customizations.filesystem: not supported`. This does not resolve the warning
  or qualify AMD64 or ISO sizing.
- 2026-12-10: an ARM64 ISO manifest included an Anaconda `clearpart` setting
  for all partitions. The selected-disk behavior has not been tested; do not
  boot an installer on a system containing valuable disks.

## Version 1 scope and acceptance criteria

- [ ] Agree the supported AMD64 and ARM64 hardware or hypervisors, image
  format, network topology, storage, and offline-installation requirements.
- [ ] Confirm version 1 includes local accounts, Cisco and Linux syslog,
  OpenSearch, Dashboards, and the local operational archive. Defer Keycloak,
  AD federation, and forensic protection to version 2.
- [ ] Agree whether plaintext TCP/UDP on an isolated network is acceptable or
  whether syslog over TLS is required. Implement and qualify TLS in the
  appliance if it is required; the current TLS listener is an isolated test
  fragment, not an installed runtime feature.
- [ ] Agree expected average and peak log volume, event sizes, query load,
  retention, acceptable loss and duplication, backup recovery point and time,
  and outage duration. Record measurable pass/fail thresholds.
- [ ] Document that this is a single-node appliance: it is not highly available,
  UDP is best effort, and TCP receipt is not a durable application acknowledgement.

## Installation and storage

- [ ] Build and install the release candidate on each supported target without
  registry or internet access. Complete console enrollment, storage preparation,
  search setup, ingestion, archive installation, and Dashboards through the
  intended operator workflow.
- [ ] Verify the actual OS filesystem size and resolve or explain the image
  builder warning that `customizations.filesystem` is unsupported.
- [ ] Validate the small profile's CPU, memory, OS disk, data disk, and storage
  performance against the agreed workload; publish measured limits.
- [ ] Reproduce the small-profile storage plan on a fresh disk and document its
  required capacity, including filesystem overhead and archive headroom.
  In a reported deployment, a 1.1 TB disk did not leave enough archive space;
  1.5 TB worked. This observation is not a universal minimum or guarantee.
- [ ] Before allocating a new small-profile archive filesystem, verify at least
  661.08 GB of unallocated `atls_data` capacity: 511.08 GB for the filesystem
  plus 150 GB reserved headroom. The storage preview's actual result is
  authoritative. For an existing archive, verify the existing filesystem and
  quota instead of preparing a second one. Multi-PV expansion is not supported.
- [ ] Verify disk identity checks, destructive-action confirmation, quotas,
  missing-disk behavior, reboot persistence, and that data never falls back to
  the OS filesystem.

## Ingest, search, and dashboards

- [ ] Test representative sanitized Cisco platform and Linux syslog examples,
  including RFC 3164/5424 framing, timestamps, malformed messages, and the
  documented payload-size and UTF-8 limits.
- [ ] Measure classification accuracy with customer-representative messages.
  Cisco code matching and Unix service labels are format-based, not proof of
  sender identity or operating system.
- [ ] Confirm `atls-logs-*`, the `received_at` time field, starter searches,
  and dashboard panels work in a real browser for both administrator and
  read-only analyst roles.
- [ ] Test sustained target load, peak bursts, and concurrent searches. Record
  throughput, latency, buffer usage, and observed delivery gaps and duplicates.
- [ ] Verify rollover, configured retention and deletion, including failures.
  Document that retention is index-based and asynchronous, not exact per-event
  expiry or a capacity guarantee.
- [ ] Test search outages, partial indexing failures, buffer exhaustion,
  process crashes, abrupt power loss, and reboot. Compare generated event IDs
  and payloads against indexed and archived results under the agreed contract.

## Local archive

- [ ] Qualify the pinned RustFS version and the complete appliance installation,
  ingestion, browsing, and isolated replay workflow on the supported target.
- [ ] Verify original payloads and event counts after archive replay, including
  failed and partial replay, duplicate handling, and cleanup of replay indexes.
- [ ] Test lifecycle expiry, storage exhaustion, S3 outage, interrupted uploads,
  service restart, appliance reboot, and power loss. Confirm archive exhaustion
  cannot consume OS or search storage and that backpressure is visible.
- [ ] Implement and test rotation and recovery of archive credentials and its
  loopback certificate; the current certificate expires after 397 days.
- [ ] Enable the archive in standard builds only after its qualification gates
  pass. The current archive test-mode marker is not production approval.

## Security and operations

- [ ] Qualify search administrator and analyst permissions, host administrator
  separation, account lifecycle, password reset, and a tested emergency access
  procedure. Record any limits of shared local accounts.
- [ ] Qualify Cockpit and Dashboards certificate installation, trust, renewal,
  expiry alerts, replacement, and recovery. Implement and test rotation of
  internal OpenSearch and Vector credentials and certificates.
- [ ] Review and test firewall exposure and access controls. Plain TCP/UDP
  listeners currently accept any reachable IPv4 sender on the selected address;
  Dashboards installation opens TCP 5601 publicly. Apply and verify the agreed
  network restrictions and internet-facing protections.
- [ ] Test security auditing and its retention; ensure sensitive data and
  credentials are not exposed in logs or support bundles.
- [ ] Provide actionable health and alerts for failed ingest, rejected records,
  queue growth, archive delivery, storage, failed rollover, and certificate expiry.
  Verify alerts reach the agreed operator or monitoring system.
- [ ] Fill each storage pool and exercise guardrails, including 70%, 80%, 90%,
  and recovery below 75%. Verify Cockpit remains usable and the documented
  behavior for blocked TCP senders and UDP loss.

## Backup, upgrades, and release

- [ ] Implement and rehearse off-appliance backup and restore for the agreed
  recovery objectives, including search data, configuration, and necessary keys.
  A local archive on the same appliance is not a disaster-recovery backup.
- [ ] Test OS and application updates, persistent-data compatibility, rollback,
  and restore. Document how existing installations are upgraded; downloading a
  new image does not update a running appliance.
- [ ] Produce a versioned, reproducible release with pinned dependencies,
  checksums, SBOM, licenses, and signatures; verify signatures during installation
  and update. Confirm RHEL entitlement and redistribution requirements.
- [ ] Publish operator and support runbooks for installation, monitoring,
  capacity, outages, backup/restore, upgrades, certificate expiry, and secure
  decommissioning.
- [ ] Review the completed results and approved exceptions, then explicitly
  authorize the release for the documented deployment matrix.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the architecture and acceptance
gates and [README.md](README.md) for current implementation and test limits.
