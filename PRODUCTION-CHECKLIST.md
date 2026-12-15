# ATLS Start version 1 production checklist

This is a release checklist, not evidence that the appliance is qualified.
Complete it using a named release candidate and record the test results,
environment, date, and any approved exceptions for each item.
Do not use the development preview for customer data.

## Version 1 scope

- One host, ARM64 or AMD64, delivered as QCOW2 for the current test targets.
  VMware ISO installation is also a version 1 release target.
- Local accounts, logging, search, Dashboards, and local archive in standard builds.
- Explicit confirmation remains mandatory for disk erasure and service installation.
- Forensic protection and Keycloak integration are version 2 work, not v1 gates.
- No clustering or high availability. Local archive is not an independent backup.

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

VMware ISO installation is required for release; its proposed AMD64 pilot
configuration and the other pilot details still need confirmation. None of
these targets has been qualified for deployment.
The data disk is separate from the OS disk; size it from the storage preview
and measured workload. Mutual TLS syslog is now an explicit post-activation
configuration step; older images require an update. A
VMware environment is available; confirm an AMD64 target for the ISO test. The
available local Mac is ARM64; its QEMU tests do not qualify AMD64 VMware or
ARM64 KVM. An ARM64 KVM test target remains to be identified.

### Preliminary evidence

- 2026-12-15: AMD64 and ARM64 bootc test builds included and enabled
  `qemu-guest-agent` and `open-vm-tools`. An isolated AMD64 QEMU boot answered
  `guest-ping` over the virtio-serial agent channel; the native ARM64 agent
  answered `guest-ping` in an isolated container. An ARM64 VM boot and runtime
  testing of VMware tools are still required.
- 2026-12-15: On disposable ARM64 and AMD64 VMs, the new console `atls-network` command
  passed static IP configuration, allowed and denied Cockpit access, reboot
  persistence and rollback after an injected firewall reload failure.
- [ ] Qualify enrollment's all-IPv4 management default and a restricted CIDR
  on disposable VMs, including firewall persistence and remote access tests.
- 2026-12-14: the DHCP-fixed ISO was retested on vCenter 8.0.3 using UEFI,
  PVSCSI, and vmxnet3. It refused zero or two attached disks, and cancelling
  the one-disk prompt preserved the checked first 1 MiB of the OS VMDK. The
  checked first 1 MiB of both marked VMDKs was unchanged after two-disk refusal.
  An explicitly confirmed install completed with only the OS VMDK attached;
  after installation the detached extra VMDK's checked first 1 MiB still
  matched. The installed VM booted with that extra disk reattached, obtained
  DHCP, and reached the enrollment address prompt. These are boundary checks,
  not full-disk integrity checks; enrollment and the appliance workflow remain
  to be tested.
- 2026-12-14: rebuilt the AMD64 ISO with DHCP and boot-time autoconnect on
  the first linked interface
  (`sha256:f8ac9d4052fcb59c5c0ec7bdd789cb087826d7aa89032148c3a27cecb5a30e20`).
  A fresh UEFI/PVSCSI VMware installation with one vmxnet3 adapter obtained a
  DHCP lease without manual network changes on both first boot and a subsequent
  reboot, and reached the enrollment address prompt. This does not qualify
  enrollment, the appliance workflow, multiple interfaces, or other VMware
  configurations. The disposable VM and its VMDK were removed.
- 2026-12-14: on vCenter 8.0.3, the earlier AMD64 test ISO
  (`sha256:8534f680af654de5782b7e8c01ad7bb647c550612ff67d074f082b68dab255da`)
  booted with UEFI
  and VMware paravirtual SCSI. It refused zero or two attached disks and
  cancelled on a non-`ERASE` response. SHA-256 checks of the first 1 MiB of
  the disposable VMDKs confirmed those checked regions were preserved on
  two-disk refusal and on cancellation; this is not a full-disk integrity
  check. With only the disposable 96 GiB OS VMDK attached, explicit
  confirmation completed installation and the VM booted from that disk.
  The detached extra disk's first 1 MiB remained unchanged after installation.
  Device names changed between boots, so identify disks by their backing and
  size, not Linux device name.
- The unmodified VMware installation could not proceed through enrollment:
  its connected vmxnet3 adapter had an installer-created NetworkManager profile with
  `autoconnect=false` and no IPv4 address. Changing that setting only on the
  disposable installed VM resulted in a DHCP lease and an enrollment prompt.
  The rebuilt ISO was subsequently tested as described above; enrollment,
  Cockpit, the appliance workflow, and other VMware hardware configurations
  remain unqualified. The disposable VM and its two VMDKs were removed.
- 2026-12-14: a new AMD64 test ISO built from the TLS r2 application image
  (`sha256:8534f680af654de5782b7e8c01ad7bb647c550612ff67d074f082b68dab255da`)
  contained the configured disk guard, with no partitioning directives in the
  base Kickstart. Direct-kernel QEMU tests rejected zero, multiple, read-only,
  and removable disks; cancellation and a disk added at the confirmation prompt
  left both disposable disks unchanged. Explicit confirmation started
  partitioning the sole disposable target. A separate QEMU UEFI boot of the
  actual ISO displayed the erase prompt; cancellation left its disposable disk
  unchanged. These tests did not use a host disk. They do not qualify an entire
  installation, all VMware controller types, or disk changes after
  the guard's final check. The installer emitted the previously observed
  `grub2-probe` build warning, and cancellation still displays an Anaconda
  traceback. Do not attach, detach, or replace disks while installing.
- 2026-12-11: single-host v1 QCOW2 candidates include archive in standard builds,
  with forensic/Keycloak interfaces deferred. Native ARM64 and AMD64 each passed
  91 host unit tests, real build-context checks, and foundation Quadlet generation;
  26 Cockpit logic tests passed. Both QCOW2s passed integrity checks, contain an
  exactly 80 GiB root partition, and passed fresh enrollment and authenticated
  Cockpit/shell/ATLS asset checks. ARM64 used an exact cached package layer after
  Red Hat CDN HTTP 403; RPM entitlement and package freshness are unresolved.
- 2026-12-11: native local S3/Vector integration passed on both architectures,
  including restricted writer permissions, original raw envelopes, buffering
  through an S3 outage and Vector crash, and restart persistence. These rootless
  component tests disable SELinux labels on their disposable bind mounts.
- 2026-12-11: a private ARM64 bootc test image with the same application, 4 vCPUs,
  16 GiB RAM, a disposable 1.5 TB disk, and SELinux enforcing passed confirmed
  storage/search/runtime setup and standard archive installation. Raw ingest,
  isolated replay preserving the live write alias, archive outage with Vector
  restart, offline reboot, and missing-disk blocking passed. No host disk or
  existing appliance was provisioned. This does not qualify AMD64's full archive
  workflow, ARM64 KVM, production workloads, disk exhaustion, or abrupt power loss.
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
- 2026-12-10: an AMD64 development foundation built from the `92cb3ea`
  application snapshot with archive test mode disabled. All 48 checked
  application files matched the snapshot, and the health timer was enabled.
  The build required host networking after the default Podman bridge failed DNS;
  this is not installer or VMware qualification.
- The resulting AMD64 ISO contains `clearpart --all` and automatic
  partitioning without a specified disk. It can erase all accessible disks;
  safe installation-disk selection and disposable multi-disk testing are
  required before customer deployment.
- 2026-12-10: the AMD64 ISO's kernel and initramfs reached the Anaconda
  installer in an emulated, diskless, offline QEMU VM. This bypassed the ISO's
  firmware boot path and did not install the OS or test VMware.
- 2026-12-10: an experimental interactive AMD64 installer built on the supplied
  RHEL VMware host omitted `clearpart` and `autopart`. In an emulated VM it
  stopped at disk selection and two disposable disks remained unchanged up to
  that point. However, Anaconda preselected both disks; interactive mode alone
  is not a safe installation-disk guard. No installation was attempted, and
  VMware boot and actual target-disk isolation remain untested.
- 2026-12-10: a revised experimental Kickstart, supplied separately to the
  installer in an emulated QEMU VM, reached disk selection with one disposable
  disk. With two disposable disks it stopped during pre-installation, reported
  the one-disk requirement, and both disk SHA-256 hashes were unchanged. The
  first prototype incorrectly counted Anaconda's zram device as a disk; the
  revised experiment excludes that RAM device. The revised Kickstart also
  completed an interactive installation of an older foundation to a disposable
  80 GiB disk, but its first boot entered emergency mode after the default
  interactive partitioning created a separate `/home` filesystem that failed
  to mount. A bootc-compatible partitioning workflow must be qualified. This
  is not a release image, does not test the ISO boot path or VMware, and does
  not qualify installation.
- A follow-up experimental Kickstart showed the detected disk and required the
  operator to type `ERASE` before automatic partitioning. Cancelling stopped the
  installer and left the disposable test disk's SHA-256 unchanged. Confirming
  installed the older foundation with no separate `/home`; on first boot the
  enrollment service started. Full enrollment remains unverified. The
  corresponding source configuration is experimental and not qualified.
- 2026-12-10: the generated AMD64 test ISO's Kickstart was tested in QEMU
  using direct kernel boot. Zero and multiple disks were rejected; cancelling
  preserved both disposable disks; confirming began partitioning the selected
  disposable disk. In a separate emulated BIOS boot, the erase prompt appeared
  and cancellation preserved the disk, but the VGA console showed a traceback
  without the cancellation message. A revised Kickstart tested via direct
  kernel boot displayed the cancellation message on VGA; Anaconda still prints
  a traceback afterward. These tests do not qualify VMware, full enrollment,
  or a customer image.
- The rebuilt AMD64 development ISO emitted a `grub2-probe` canonical-path
  error during image building, even though the builder reported success. Its
  significance must be resolved during release qualification.
- The rebuilt AMD64 test ISO completed an installation to an 80 GiB disk under
  emulated UEFI QEMU. On first boot with a separate 1 GiB disposable disk
  attached, console enrollment with default network settings and no SSH key
  completed, console login succeeded, and the Cockpit service reported active.
  `lsblk` showed the second disk and a 73.5 GiB root partition; the second
  disk's SHA-256 remained unchanged after shutdown. Boot messages interleaved
  with enrollment prompts, and an SELinux cgroup mount warning appeared.
  Browser access, SSH-key enrollment, data storage preparation and real
  capacity were not tested. This is not VMware or customer qualification.

## Version 1 scope and acceptance criteria

- [ ] Agree the supported AMD64 and ARM64 hardware or hypervisors, image
  format, network topology, storage, and offline-installation requirements.
- [ ] Confirm version 1 includes local accounts, Cisco and Linux syslog,
  OpenSearch, Dashboards, and the local operational archive. Defer Keycloak,
  AD federation, and forensic protection to version 2.
- [ ] Qualify the installed mutual-TLS syslog listener on both customer targets,
  including certificate import/replacement, rejected senders, archive delivery,
  reboot, expiry and disk preservation. The source now integrates TCP 6514 into
  Cockpit, the firewall and runtime guards; isolated TLS tests alone do not
  qualify customer deployments. Decide whether plaintext TCP/UDP is acceptable.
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
- [ ] Boot the release ISO and complete installation, enrollment, reboot, and
  the appliance setup workflow on the supported VMware target. Resolve the
  installer build warning and verify that the intended OS disk alone is changed.
- [ ] Enforce and test the installer rule requiring only the OS disk to be
  attached. Test zero, one, multiple, removable and unsupported disks, and
  confirm the separate data disk can be attached safely after installation.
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
- [ ] Qualify archive installation, ingest, browsing, and replay from the standard
  ARM64 and AMD64 QCOW2 images. Archive is included without a test-mode marker;
  build availability is not production approval.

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
