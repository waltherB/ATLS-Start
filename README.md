# ATLS Start

This project provides a **logging development preview**. It must not be
deployed to customers. See
[ARCHITECTURE.md](ARCHITECTURE.md) for the approved design and acceptance gates.
The [production checklist](PRODUCTION-CHECKLIST.md) tracks the remaining version 1
release work.

Version 1 targets a **single host on ARM64 or AMD64**, with local accounts,
logging, search, Dashboards, and **local archive included in standard images**.
VMware ISO installation is also a release target and remains unqualified.
Forensic protection and Keycloak integration are deferred to version 2.
Local archive is not an independent backup, WORM storage, or high availability.
Including a feature does not qualify it for customer data.

### Current single-host v1 candidates (2026-12-11, TLS r2)

Fresh QCOW2 candidates are available on the designated AMD64 test host:

- `/var/lib/libvirt/images/atls-start-arm64-v1-tls-20261211-r2.qcow2`
- `/var/lib/libvirt/images/atls-start-amd64-v1-tls-20261211-r2.qcow2`

Both are owned by `qemu:qemu`, mode `0600`, and passed QCOW2 integrity checks.
Their actual GPT root partitions are exactly 80 GiB. Both images are also
available locally at
`output/atls-single-host-v1-tls-20261211-r2/arm64/qcow2/disk.qcow2` and
`output/atls-single-host-v1-tls-20261211-r2/amd64/qcow2/disk.qcow2`.
The checksum manifest is saved on the test host as
`/home/waba/atls-v1-tls-20261211-r2/SHA256SUMS`. SHA-256:

```text
38a99dc1461a1531e575352e1ffe6fef7a9b594fe7fedae4434a59654d464002  ARM64
66dcee25a5f8387a081ac8ba3d851088006164142ada47935dc3f6259cdfd1f7  AMD64
```

Use fresh UEFI VMs with 4 vCPUs, 16 GiB RAM, and an empty separate data disk
for the small profile. A 1.5 TB sparse data disk passed the installed ARM64
archive test; the storage preview remains authoritative for capacity.
Complete console enrollment, then explicitly prepare storage and search,
activate logging, allocate archive storage, and confirm archive installation
in Cockpit. Including archive does not automatically erase or format a disk.
TLS syslog configuration is included: import the dedicated server certificate,
key and client CA after logging activation. The bundled receiver supports mutual
TLS 1.2; forced TLS 1.3 is not supported.

Logging activation remains a one-time initialization, not a reboot/start button.
Opening Logging or Local archive now loads current status automatically.
Activated logging and installed archive services hide repeat setup forms;
prepared archive storage no longer runs an allocation preview that reports a
conflict. These fixes are in the new images, not automatically installed on
existing appliances. These images are not an in-place upgrade or a
customer-qualified release.

Verification performed for TLS and these r2 candidates:

- The TLS implementation passed 95 host unit tests on each native Linux
  architecture. The current UI changes passed all 32 Cockpit logic tests,
  including automatic status, repeat-setup prevention and inspection failures.
- Both foundation images generated Cockpit, archive and Vector services.
  Shipped setup and changed UI files matched the tested source; images contain
  no completed enrollment/runtime markers or guest syslog PKI/private TLS state.
- Fresh enrollment and password-authenticated Cockpit, shell/browser assets,
  and the TLS/archive-standard interface passed on both r2 QCOW2 architectures.
  Served HTML and logging/archive JavaScript matched the tested source byte-for-byte.
  ARM64 also compared the served TLS certificate to the full console fingerprint.
  These checks used a raw-serial driver on ARM64 and QMP keyboard input on AMD64;
  AMD64 first-start image loading needed a longer wait before HTTPS was ready.
- The installed ARM64 appliance delivered 30 external mutual TLS messages across
  initial configuration, server certificate/key replacement and reboot, all
  searchable and archived byte-for-byte. Missing/untrusted client certificates,
  wrong server names and plaintext on 6514 were rejected. A further three TCP
  and three UDP plaintext messages also reached search and archive. Native
  AMD64 isolated TLS exchange, certificate rejection and raw preservation passed.
  These pipeline checks preceded the UI-only r2 rebuild; a full workload was
  not repeated inside each fresh QCOW2.

Earlier archive qualification, with unchanged archive backend:

- ARM64 and AMD64 component tests passed authenticated local S3,
  restricted writer permissions, raw Vector archiving, buffered recovery after
  an archive outage and Vector crash, and restart persistence.
- A separate, never-shipped ARM64 test image exercised the unchanged application
  with 4 vCPUs, 16 GiB RAM, a disposable 1.5 TB disk, and SELinux enforcing.
  Confirmed storage/search/runtime setup, archive installation, raw ingest,
  isolated replay without changing the live write alias, outage/Vector restart,
  offline reboot, and missing-disk blocking passed. It did not attach host disks.

Both r2 builds reused their previously installed TLS image/package layers and
rebuilt the application offline; no RPM packages were refreshed. This does not
establish package freshness or resolve the earlier ARM64 RPM entitlement HTTP 403.
AMD64 full-appliance archive integration, production hypervisors, rotation/recovery of internal
certificates and credentials, independent backup/restore, upgrade/rollback,
measured capacity, disk exhaustion, and abrupt power loss remain release gates.
Earlier preview artifacts and their limitations below are historical.

The image includes local-console administrator enrollment, key-only remote SSH,
an offline-bundled non-root Cockpit web container, and an ATLS setup/status
page. Host packages `cockpit-bridge` and `cockpit-system` provide the bridge and
browser shell; native `cockpit-ws` is excluded because the web service runs in
the container. Cockpit authenticates to the host bridge through loopback SSH.
New bootc builds include and enable `qemu-guest-agent` for QEMU/KVM and
`open-vm-tools` for VMware. QEMU/KVM must expose the guest-agent virtio serial
channel; VMware uses its own tools protocol, not the QEMU agent. These agents
allow privileged hypervisor-initiated guest operations, so trust and restrict
hypervisor administration. Previously built images are unchanged.
The ATLS Start page groups setup into storage, search, logging, Dashboards and
certificates, archive, and advanced sections.
Vector/OpenSearch remain inactive until separate Cockpit setup and activation.
Do not install this development preview on a customer machine.

The v6 image includes **dedicated-disk setup, secure search preparation,
and explicitly confirmed logging activation** in Cockpit.
The previously delivered v5 login-only QCOW2 predates these features and is
unchanged. Preparation creates isolated search/buffer filesystems
with hard quotas. A separate step prepares private search certificates and
password-hashed local accounts. A further activation step loads bundled images,
bootstraps OpenSearch, installs retention, and enables only the saved listeners.
See the setup sections below. These additions are development features,
not customer-release qualification.

The installed TCP/UDP-to-search pipeline has disposable-VM ingest, outage/replay,
offline reboot and missing-disk qualification with SELinux enforcing. Separate
isolated tests exercise TLS framing/certificate rejection and accelerated scheduled retention.
Mutual TLS syslog can be configured after logging activation on the Logging page;
see the TLS section below. Forensic storage is deferred to version 2.
Dashboards is an optional, explicitly installed service; its setup
requires a public DNS hostname and opens HTTPS on TCP 5601 to all internet
addresses. Public DNS/routing and network controls are deployment prerequisites.
Generated Cockpit and Dashboards certificates are self-signed, valid for 30 days,
and renewed automatically when fewer than seven days remain. Cockpit can replace
either certificate with a matching customer certificate/private key; customer
certificates are never silently replaced and are not auto-renewed. Browsers do
not trust self-signed certificates by default, and renewal changes fingerprints.
Scheduled renewal waits for an ongoing setup or certificate operation; systemd
reports a failure if the renewal service exceeds its 30-minute start timeout.
Legacy management-only Dashboards installations remain restricted and are not
opened publicly by an upgrade. No pipeline is enabled automatically on first boot.
For this experiment, boot startup checks that its installation journal is
complete and its specific firewall rules are present. Failed or interrupted
installation requires inspection, not a blind retry. This is not a qualified
recovery procedure or an upgrade path for the existing v6 appliance.
Production delivery guarantees, disk exhaustion, and power-loss recovery remain
unqualified. Optional modules
such as forensic delivery and Keycloak are deferred to version 2.

### Health and alerts

The health timer runs after console enrollment and collects approximately every
minute. Cockpit refreshes the last report every 30 seconds; administrative
access is required. Active incidents and up to 100 recovered incidents are
stored locally and changes are written to the system journal. A missing, stale,
or unreadable report is shown as monitoring unavailable.

Checks include the enrolled management address, configured service and listener states, disk quota and OS
usage, Vector sink errors and buffer usage, receiver errors and discarded
events, unparsed syslog, failed OpenSearch ISM actions, archive service and
lifecycle configuration, and certificate expiry. Disk and queue warnings begin
at 70%, critical at 80%; critical clears below 75% and warning clears below
65%. The existing disk guardrail independently pauses ingest at 90% and
resumes only below 75%. A queue also warns after three consecutive increases
of at least 0.1 percentage points while at least 10% full. Customer and internal
certificates warn at 30 days and are critical at seven; generated Cockpit and
Dashboards certificates warn at three days and are critical at one.

Vector metrics are exposed only on loopback TCP 9598. Queue usage can be
unavailable until Vector emits its first buffer sample; this is reported, not
treated as zero. The collector does not send email or external notifications,
and does not perform synthetic end-to-end probes. Unparsed records are
preserved, not necessarily rejected. UDP losses before receipt cannot be
measured by the appliance, and TCP receipt is not a durable acknowledgement.
This monitoring is a development feature and still requires the failure
injection and customer-environment qualification in the production checklist.

The new cluster name and Vector monitoring configuration apply to newly
prepared installations. Existing prepared configurations retain their original
cluster name; there is no qualified upgrade or automatic migration for an
already installed appliance.

New builds pin OpenSearch 3.10.1, OpenSearch Dashboards 3.10.0, and Vector
0.64.0. Isolated ARM64 and AMD64 tests used synthetic data; the AMD64
3.9-to-3.10 upgrade and snapshot restore did not qualify a production rollback.
The restore recreated security configuration separately and requires replay of
events written after the snapshot.

## Build the foundation

Requires Podman, access to `registry.redhat.io`, and appropriate Red Hat
entitlement/repository access. The script selects pinned RHEL bootc and
bootc-image-builder images for a native `arm64` or `amd64` Podman host. AMD64
support is experimental and requires its own appliance qualification.
Registry authentication and RHEL package repository entitlement are separate:
an HTTP 403 from `cdn.redhat.com` during `dnf install` means the build host's
repository access must be resolved. Do not copy subscription credentials into
the image or this project.

```sh
python3 -m venv .cache/s3-download
.cache/s3-download/bin/pip download --only-binary=:all: --require-hashes \
  -r requirements-s3.txt -d .cache/s3-wheels
podman pull quay.io/cockpit/ws@sha256:74a49f766f55b2aaaf9d23c9b25aaa5763ddbc941ca6087fcecac24cf98cd909
podman pull docker.io/opensearchproject/opensearch@sha256:0e48d603b6989584d182de97f2e431042d9a6de024eb548a2faee4771c44bee1
podman pull docker.io/timberio/vector@sha256:f38b11a74abbf2f4ca9b73b239abc58534616f86a7cf574bc3805da81cf92a74
podman pull docker.io/opensearchproject/opensearch-dashboards@sha256:33cec52faeab18a0a766f13d2d3b47ec90c0d9ba5d698e68e61bc2865f3d9765
podman pull docker.io/rustfs/rustfs@sha256:cbe0f3db10595b7b5a9020f80b31430e9d92f69db7914e2d11fc5c14add0c25d
bash scripts/build-foundation container
```

The image pull commands above are for ARM64; the AMD64 pinned digests are
specified in `scripts/build-foundation`. Pull those AMD64 images on an AMD64
build host before running the build script.

This builds `localhost/atls-start-foundation:dev-<arch>` in the current user's
Podman storage and bundles pinned Cockpit, OpenSearch, Vector, Dashboards and
RustFS images offline. Bundling RustFS does not install or activate an archive.
Archives are exported by verified image ID rather than a Docker manifest digest:
OCI conversion can change that manifest's digest. Runtime Quadlets use the pinned
architecture-specific image IDs and never pull from a registry.
The intermediate archive is cached in `.cache/images/`. S3 client wheels are
downloaded separately before the build and hash-checked again during offline
installation into the image; credentials are not needed for this download.
Package versions are resolved from configured RHEL repositories
at build time; pinning the base image alone does not make the build reproducible.
Update and requalify the pinned digests and package sources for each release.
The build context excludes macOS AppleDouble (`._*`) and `.DS_Store` files.
When transferring source from macOS with `tar`, also set `COPYFILE_DISABLE=1`;
AppleDouble files beside Quadlets can prevent service generation entirely.

Experimental disk conversion requires a native Linux host with rootful Podman
and privileged containers. Authenticate rootful Podman separately, build the
foundation as root (including all application pulls above), then run one of:

```sh
bash scripts/build-foundation iso
bash scripts/build-foundation qcow2
bash scripts/build-foundation vmdk
```

Run these commands as root; the script never invokes `sudo` itself. Builder
output is written to a new `output/<arch>-<format>` directory. It will not
overwrite an existing output directory, including one left by a failed build.
Set `ATLS_OUTPUT_ROOT` to use a separate output tree. A rootless foundation build
must be exported with `podman save` and imported with rootful `podman load`
before rootful disk conversion; the two Podman image stores are separate.

Local archive needs no build-time opt-in. Build the foundation and convert that
same rootful image (native builders are required for each architecture):

```sh
sudo bash scripts/build-foundation container
sudo env ATLS_OUTPUT_ROOT="$PWD/output/single-host-v1" bash scripts/build-foundation qcow2
```

The QCOW2 is written to
`output/single-host-v1/arm64-qcow2/qcow2/disk.qcow2` on an ARM64 builder,
or the corresponding `amd64-qcow2` directory on AMD64.
The obsolete `ATLS_ENABLE_UNQUALIFIED_ARCHIVE` variable is rejected; remove it.
Archive storage preparation and installation still require separate explicit
confirmation after logging is active. Until the release gates pass, use
disposable test data only. Foundation builds verify that the installed Quadlets
generate both Cockpit and archive services before producing an image.
Remove or move only the specific unwanted directory before retrying. The AMD64
ISO installer is experimental and can erase the selected OS disk. Test only with
disposable disks; never attach disks containing valuable data. Attach exactly one
non-removable writable OS disk during installation. The installer shows its
identity and requires `ERASE` before partitioning; attach the data disk only
after installation. Do not attach, detach, or replace disks while the installer
is running. Cancellation or a failed guard displays a message followed by an
Anaconda traceback; restart the installer to retry. USB installer media and
removable OS disks are not supported by this guard. ARM64 ISO builds are disabled
until a safe installer is qualified; use QCOW2 instead. Previously built ISOs do
not have this guard and can erase all accessible disks. A successful build alone
does not prove that an image boots, installs offline, or is supported on a
particular hypervisor.

New AMD64 ISO builds configure DHCP and boot-time autoconnect on the first
network interface with a link. Connect only the intended management interface
to a trusted DHCP network during installation; the installer does not offer a
network-interface selection. Older ISOs may not activate networking on boot.

On a host with QEMU, `qemu-img`, `expect`, and `bsdtar`, the experimental
AMD64 ISO's guard can be checked with automatically created disposable VM
disks. The confirmation test intentionally partitions one of those disks:

```bash
expect tests/installer-guard.exp /path/to/install.iso RHEL-10-3-BaseOS-x86_64
```

Use the ISO's actual volume label if different. This boots its kernel directly;
it does not test firmware boot, complete installation, or VMware.

On Linux with Python 3.11 or later, QEMU, and `xorriso`, an extended disposable
disk test additionally checks read-only and removable disk rejection and a disk
added while awaiting confirmation:

```bash
python3 tests/installer_guard.py /path/to/install.iso RHEL-10-3-BaseOS-x86_64
```

The test intentionally partitions its own disposable 80 GiB sparse disk; it
does not use an existing host disk. It also boots the kernel directly and does
not qualify firmware boot or VMware.

## Testing development previews

AMD64 builds are experimental and not yet qualified in VMware. Use an AMD64 UEFI
VM with 4 vCPUs, 16 GiB RAM and an empty separate data disk for the small
profile; thin provisioning is suitable for testing. A 1.1 TB disk proved too
small for one archive test; 1.5 TB worked, but is not a guaranteed minimum.
Size the disk using the storage preview. The initial
enrollment prompts appear on the graphical VM console. The development image is
`output/logging-preview-amd64-v1/atls-simple-amd64-logging-preview.qcow2`;
its matching `.vmdk` is stream-optimized for import or conversion into VMware's
native disk format, not a directly writable virtual disk. Both have adjacent
SHA-256 checksum files. UEFI boot and the graphical enrollment prompt were
checked in an emulated disposable VM; VMware operation, authenticated Cockpit
and logging have not been qualified on AMD64. Local archive installation and
forensic delivery remain disabled.

The latest development test image is
`output/logging-preview-v9/atls-simple-arm64-logging-preview.qcow2` with its
adjacent SHA-256 checksum. Console enrollment, authenticated Cockpit access,
and the archive and forensic page assets were checked in disposable VMs.
Archive allocation and forensic delivery remain disabled; forensic destination
preparation and the read-only archive storage preview are available for testing.
This is not a production release or an in-place upgrade.

The verified QCOW2 is
`output/logging-preview-v6/atls-simple-arm64-logging-preview.qcow2`.
Its SHA-256 checksum is in the adjacent `.qcow2.sha256` file.
A newer development image is available at
`output/logging-preview-v8/atls-simple-arm64-logging-preview.qcow2` with its
adjacent checksum. It includes the scheduled-certificate lock fix and removes
the Dashboards setting rejected by the bundled image. Console enrollment,
authenticated Cockpit login, the 80 GiB root partition and installed fix files
were checked on disposable overlays. Its certificate controls do not work
because their element IDs are mismatched; the correction is in the source but
not this image. Dashboards installation and certificate renewal have not been
qualified end-to-end in this image.
The earlier preview 7 test build is available at
`output/logging-preview-v7/atls-simple-arm64-logging-preview.qcow2`, also with
an adjacent checksum. It includes the original public Dashboards and certificate
controls and has passed the enrollment-console and authenticated Cockpit login
checks. Its public Dashboards installation fails because the generated
configuration contains an unsupported setting; failed installations require
inspection, not a blind retry. Certificate replacement still needs end-to-end
VM testing. It is not a qualified release; test it only in a disposable VM.
The v6 image above remains the previously verified baseline.
Use a fresh ARM64 UEFI VM with **4 vCPUs, 16 GiB RAM**, virtio disk/network and a
PL011 serial console (`ttyAMA0`, 115200 baud). The image includes an 80 GiB OS
filesystem. Add a **separate, empty 1.1 TB or larger data disk** for the small
profile; a thin-provisioned virtual disk is suitable for testing. The nominal
1 TB usable budget needs additional raw capacity for formatting/LVM overhead.
Preparing that data disk is destructive and requires a separate confirmation.
There is no supported in-place upgrade of an enrolled v5 VM.

Do not use v4 for browser testing: its missing `cockpit-system` package caused an
authenticated landing-page HTTP 404 even though password authentication worked.
Do not use the v3 preview: it allowed a serial login process to steal the console
from enrollment when the administrator paused. The fix orders enrollment before
`getty-pre.target`, the barrier used by all getty instances, rather than only
before `getty.target`. Earlier images are unchanged. Disk-image builds use
`image-builder.toml` to select this console after the builder's generic defaults.

1. Connect the VM to a DHCP network and open its **serial console**.
   In UTM, add Serial with **Built-in Terminal** and **Automatic Serial Device**,
   save the configuration, then open **Terminal 1** from the VM's Displays menu.
2. Select its assigned management IPv4 address and the trusted IPv4 management
   CIDR. Choose an address already listed; this prompt does not assign a static
   IP. The default CIDR `0.0.0.0/0` allows all IPv4 networks to reach management
   TCP ports 22 and 9090, including the internet if routed. Enter a narrower CIDR
   to restrict access; use upstream network controls as appropriate.
3. Paste your **public** SSH key if you want remote SSH; skipping it means no
   remote SSH access. Never paste a private key.
4. Choose the password for **`atlsadmin`** at the console. There is no default
   password or shared credential. Password input displays no characters; Enter
   advances to the retype prompt. No ordinary `login:` prompt should appear
   until enrollment finishes.
5. Open **`https://<selected-management-IP>:9090/`** and log in as `atlsadmin`
   with that password. Check the self-signed certificate fingerprint against
   the one printed at enrollment. Open **ATLS Start** for the status preview.
   The container's systemd unit is **`atls-cockpit.service`**, not `cockpit.service`;
   use `systemctl status atls-cockpit.service` for diagnostics.
6. For SSH, use `ssh atlsadmin@<selected-management-IP>` with the enrolled key.
   Remote password authentication and root SSH login are disabled. The same
   administrator password works at the console and for sudo.

Use bridged networking or hypervisor forwarding that preserves an allowed
management source address. This default applies only to newly enrolled images;
existing appliances keep their configured rules. The selected DHCP address must
remain stable unless changed using the console command below. A Cockpit network-configuration wizard
is not implemented. Generated Cockpit certificates renew automatically;
customer certificates require manual replacement before expiry. SSH waits for
network-online on subsequent boots. Management over IPv6 is not enabled.

### Changing the management IPv4 address

Images built with `atls-network` can change the enrolled address to a manual
IPv4 configuration from the VM console:

```bash
sudo atls-network --address 192.0.2.20/24 --gateway 192.0.2.1 \
  --dns 192.0.2.53 --trusted-cidr 192.0.2.0/24
```

Replace the example addresses. Repeat `--dns` for additional servers. Omit
`--trusted-cidr` to retain the enrolled management-client network; ensure it
includes the clients that need SSH and Cockpit. Confirm the change at the prompt.
The command updates NetworkManager, SSH, Cockpit, the restricted firewall rules
and the generated Cockpit certificate; verify the new fingerprint printed on the
console before trusting it. Connectivity is interrupted during the change.

The command currently supports an enrolled appliance with an Ethernet connection
and a generated Cockpit certificate, before logging, Dashboards or TLS syslog are
configured. It refuses custom IPv4 routes, multiple global IPv4 addresses,
customer certificates and inconsistent manually edited management configuration.
It does not configure IPv6. If a change
fails, it attempts to restore the prior configuration. If interrupted or rollback
fails, use `sudo atls-network --rollback` from the VM console; do not remove its
recovery journal. Recovery retains the journal if the restored profile, address,
firewall rules or local management listeners cannot be verified; local checks do
not prove remote connectivity. Until recovery completes, interface changes, logging
activation, listener configuration, Dashboards installation and certificate
replacement or renewal are blocked to protect the saved configuration.
Existing images do not include this command; rebuilding is
required. Isolated ARM64 and AMD64 VM tests passed address change, allowed and
denied Cockpit access, reboot persistence and an injected-failure rollback.
This is development validation, not customer release qualification.

Console enrollment enables **only host/Cockpit access**, not Vector, OpenSearch,
Dashboards, or plugins. Ingest remains disabled, and OpenSearch admin/analyst
accounts do not exist yet. Do not create the application readiness markers by
hand.

### Public Dashboards and HTTPS certificates

After logging is active, **OpenSearch Dashboards** in Cockpit can install the
bundled service. Enter the deployment's public DNS hostname and confirm
`INSTALL PUBLIC DASHBOARDS`. This opens public TCP 5601; DNS, routing/NAT and
upstream firewall policy must direct that hostname to the appliance. Dashboards
uses the appliance's authenticated administrator and analyst accounts. The
installer refuses unexpected existing public firewall access and preserves
other firewall rules.

The **HTTPS certificates** controls show each certificate's source, expiry and
SHA-256 fingerprint. Generated Cockpit and Dashboards certificates last 30 days
and renew when fewer than seven days remain. To use a customer certificate,
upload its PEM certificate (or full chain) and matching unencrypted private key.
Cockpit certificates must cover the enrolled management IP; Dashboards
certificates must cover the configured public hostname. Uploaded certificates
must have at least seven days remaining. A customer certificate is not
automatically replaced or renewed; replace it manually before expiry.
Self-signed certificates require trust/fingerprint verification in client
browsers. Schema-v1 management-only Dashboards installations remain restricted
and are not opened publicly by an upgrade.

The QCOW2 was booted in disposable overlays under QEMU/HVF on Apple Silicon.
The console regression test includes a virtio graphical device and a 15-second
pause at the first prompt. It fails on v3 with a competing login prompt and
passes on v5. The clean v6 image also passes console enrollment and authenticated
Cockpit shell/asset login tests. Earlier login qualification covered invalid-CIDR
rejection, console enrollment/login, SSH-key login,
Cockpit password authentication, the authenticated root landing page and required
browser assets, host-package loading, the console TLS
fingerprint, incorrect-password/root-SSH/external-password/host-selection
rejection, and access/certificate persistence after a clean shutdown and second
boot. SELinux remained enforcing; no login-time AVC denials were observed.
The same checks passed with the guest isolated from external networks.
Upstream/base-image shutdown diagnostics remain outside this login qualification.
ISO, VMDK, other hypervisors, and customer deployment are not boot-qualified.

On Apple Silicon macOS with Homebrew QEMU and Expect, reproduce the focused
console-ordering check without changing the source disk:

```sh
expect tests/enrollment-console.exp output/logging-preview-v8/atls-simple-arm64-logging-preview.qcow2
```

The test uses a disposable overlay, isolated networking, no published ports,
and stops before account/password setup. It removes its VM and temporary files.

The authenticated landing-page regression also boots a disposable overlay and
enrolls a temporary administrator, then verifies password login, the shell HTML,
required JavaScript/CSS, and the ATLS page over fingerprint-verified TLS:

```sh
expect tests/cockpit-login.exp output/logging-preview-v8/atls-simple-arm64-logging-preview.qcow2
```

It fails on v4 with the authenticated HTTP 404 and passes on v5 and v6. It uses isolated
guest networking and temporary loopback TCP port 19090, and removes its VM,
credentials, and temporary files. This is HTTP/resource qualification, not an
automated browser-rendering test.

### Dedicated-disk setup (current source)

Open **ATLS Start > 1. Storage** after rebuilding the source. Older
images use the previous ATLS Simple name.
Choose a sizing profile, explicitly select an empty dedicated disk, and review
the retention target and optional plaintext TCP/UDP 514 proposals. Both listeners
default to disabled. The form never automatically selects a data disk.

The host helper `/usr/libexec/atls-setup` exposes:

- `inventory`: read-only hardware discovery, including assigned IPv4 addresses.
- `preview`: a JSON request on standard input, with administrative authorization
  for read-only disk-signature inspection. It re-reads current hardware.
- `prepare-storage`: explicitly confirmed, serialized storage preparation on an
  enrolled bootc appliance only. It refuses to run on the native build host.
- `storage-status`: privileged verification of the persisted storage state.
- `check-storage`: the same verification, exiting nonzero unless storage is
  ready. Core Quadlets use this as an execution condition.
- `prepare-search`: prepares private certificates and password-hashed search
  configuration after dedicated storage is verified.
- `search-status`: verifies the prepared bundle without exposing credentials.
- `activate-runtime`: explicitly confirmed, one-time bootstrap and activation.
- `runtime-status`: verifies runtime configuration and reports services/disk usage.
- `start-runtime`: guarded boot-time startup; refuses incomplete activation.
- `guard-runtime`: serialized disk-admission check used by the controller timer.

The version-1 request has exactly these fields:

```json
{
  "profile": "small",
  "data_disk": "/dev/vdb",
  "retention_days": 7,
  "tcp514": false,
  "udp514": false,
  "ingest_address": "",
  "trusted_ingest_cidr": ""
}
```

Enabled listener proposals require a currently assigned unicast IPv4 address.
TCP/UDP 514 remain disabled initially; when explicitly enabled they accept any
IPv4 sender on that address, without a sender-IP allowlist. Cockpit shows this
exposure in the reviewed plan. Plaintext is unauthenticated and unencrypted:
any reachable sender can inject logs or consume ingest capacity.
SSH/Cockpit management restrictions remain separate and unchanged.

The version-1 wire field `trusted_ingest_cidr` is retained for compatibility:
new enabled proposals use `0.0.0.0/0`, and disabled proposals use an empty string.
Older sender-specific configuration records remain readable and are not silently
widened. Preview/storage preparation do not start a listener or change firewall rules.

Disks with partitions, mapped devices, filesystems, mounts, swap, read-only or
removable flags are excluded. Even a seemingly empty candidate must pass a fresh
`wipefs --json --no-act` inspection. Unknown disks, signatures, incomplete
metadata, and failed probes never produce a successful resource check.
The preview remains read-only. Disk preparation is a separate destructive
operation, never an automatic consequence of previewing.

Preliminary checks use the architecture's small/medium/large profiles, including
dedicated usable budgets of 1/6/24 decimal TB and 4/8/16 vCPUs. Raw disks must
additionally cover filesystem/LVM overhead, including for the future archive
filesystem, without consuming the profile's headroom. Provision at least 1.1 TB
raw for small, 6.2 TB for medium, or 24.5 TB for large; these practical decimal-TB
sizes round up the calculated minimum. The preview reports the selected profile's
minimum and blocks smaller disks. These total-disk minimums do not guarantee that
the archive can be prepared later: archive preparation separately requires enough
unallocated `atls_data` capacity for its filesystem and reserved headroom.
Previously prepared disks will need a fresh free-space check before any archive
allocation. Configured RAM
is 16/32/64 GiB; the usable `MemTotal` check allows 1 GiB for kernel/firmware
reservations. At least 20 GiB must remain free on OS `/var`. This is a preliminary
free-space floor, not a replacement for the 80 GiB root filesystem now requested
by `image-builder.toml`.
The existing small login-preview VM will therefore need larger resources.

Retention plus one additional active-index day must fit the search budget using
the profile's daily raw rate and a preliminary 2x sizing factor. Archive capacity
is reserved for separate, optional storage preparation.
Real search and buffer hard quotas are enforced after confirmed storage
preparation. Disk-admission monitoring starts only after separate runtime
activation, as described below.

RustFS is being evaluated for the local operational archive. A disposable ARM64
test of 1.0.7 verified TLS, invalid-credential rejection, lifecycle configuration,
object upload/download, restart persistence, and 30-day COMPLIANCE retention
enforcement on a test bucket. A restricted writer was denied reads, deletion
and writes outside its assigned prefix. A separate disposable Vector test stored
compressed raw envelopes and recovered one buffered event after an S3 outage and
Vector crash. A separate disposable OpenSearch test replayed a synthetic raw
envelope into a new isolated index without attaching a write alias. These are
component tests, not an end-to-end appliance qualification. Standard builds
include confirmed installation, archive browsing and replay. No special
test-build marker is required; this does not qualify the appliance.
Lifecycle expiry, storage exhaustion, reboot and crash recovery, certificate
rotation, replay access and appliance integration remain unqualified. The
loopback archive certificate currently expires after 397 days and has no rotation
procedure. Replay creates a separate index without automatic cleanup; its
SHA-256 report is not an authenticity guarantee. The forensic target is direct
offsite S3 with preservation mode and 30-day COMPLIANCE retention; forensic
delivery is not implemented or enabled.
Cockpit's local archive storage preview checks the existing disk identity, LVM
layout and unallocated bytes against the archive filesystem's full allocation
and reserved headroom. The preview is read-only; a separate confirmation creates
a dedicated, quota-limited archive filesystem without installing RustFS. An
already prepared disk may need expansion before
archive allocation because older setup plans did not reserve filesystem overhead.
Opening **Local archive** now loads storage and service status automatically.
If the archive filesystem is already prepared, no new allocation is needed:
the capacity-preview/preparation controls are disabled rather than reporting
the existing filesystem as a conflict. An installed archive hides its installation
form and enables batch browsing when the service is active. New installations
still require explicit storage and service confirmations; including the archive
in the image does not format storage or start ingestion automatically.
The archive prerequisite is free VG capacity after existing allocations, not the
disk's nominal size. Required unallocated capacity is 661.08 GB for small
(511.08 GB archive filesystem plus 150 GB headroom), 3,551.08 GB for medium, and
14,201.08 GB for large. In the reported 1.1 TB test deployment, only 310.89 GB
was free, leaving a 350.19 GB shortfall; a 1.5 TB disk worked in a subsequent
test. This is not a guaranteed minimum for every deployment. The preview's
additional-space requirement is authoritative. The current workflow supports one PV in
`atls_data`; adding another PV to that VG is not a supported way to meet this
prerequisite.
An experimental allocator and recovery journal have been exercised on an isolated
loop-backed LVM fixture, including quota enforcement, remount, and an injected
failure. A disposable bootc VM with SELinux enforcing also verified creation,
restart persistence and rejection of an unmounted archive, using a reduced test
profile. A separate disposable bootc VM exercised the privileged Cockpit preview
and confirmation, rejected an incorrect confirmation and a repeat preparation,
and verified the filesystem after a subsequent boot and after an unmount. Both VM
tests used reduced test profiles; they did not enable an archive service. Preview 9
still has allocation disabled and requires a rebuilt image for this change.
An initial forensic upload verifier checks bucket versioning and retention,
conditionally creates an object, and reads back its exact version to verify its
SHA-256 and retention. It is not connected to ingestion or a delivery ledger;
it does not yet provide an installable forensic service.

Forensic protection and Keycloak are deferred to version 2. Version 1 does not
load the forensic client, request destination credentials, or expose forensic
preparation/status through the setup CLI. Experimental verifier helpers remain
in the source for future development; they are not an installed forensic service.

To repeat the isolated test on a non-root native ARM64 or AMD64 Podman host with
OpenSSL and `boto3` installed in a Python environment, pull the pinned native
images first. For ARM64:

```sh
podman pull docker.io/rustfs/rustfs@sha256:cbe0f3db10595b7b5a9020f80b31430e9d92f69db7914e2d11fc5c14add0c25d
podman pull docker.io/timberio/vector@sha256:f38b11a74abbf2f4ca9b73b239abc58534616f86a7cf574bc3805da81cf92a74
python tests/host/rustfs_security.py
```

For AMD64, use these images with the same test:

```sh
podman pull docker.io/rustfs/rustfs@sha256:d56a18b722567850f35bb11f9767d145809e5a98548d4fd3b20fd77318db8774
podman pull docker.io/timberio/vector@sha256:505ae9239405e3ce0b0016671cc6dd5b488a69c18addc98339f352903942992c
python tests/host/rustfs_security.py
```

The test creates and removes its own containers, volume, credentials, and
certificate; it does not connect to or alter an existing bucket. It uses
`label=disable` for disposable test bind mounts, not as a production SELinux
configuration.

The isolated replay test runs with the existing security integration harness:

```sh
ATLS_TEST_ARCHIVE_REPLAY=yes bash scripts/test-opensearch-security
```

It uses a disposable in-memory OpenSearch data volume. The replay primitive
validates gzip and envelope structure and calculates a batch hash; that hash
does not authenticate the stored object. Incomplete replay leaves its separate
index for inspection. Replay indexes do not currently have an automatic cleanup
policy or a Cockpit cleanup workflow.

`preview` returns `schema_version: 1`, `mode: "preview-only"`, normalized
configuration, proposed budgets/thresholds, the freshly inspected disk identity,
explicit blockers, confirmation metadata, and unapplied operations.
A zero exit status means a valid preview response, not admission:
inspect `resource_checks_passed` and `blockers`. Invalid input or inspection
failure exits nonzero with a diagnostic. Even a passing preview is not permission
to format a disk: provisioning must revalidate storage, obtain explicit
confirmation, and enforce real filesystem quotas/reserves before activation.

#### Confirmed storage preparation

When a plan passes and preparation is available, Cockpit displays the actual disk
path, serial, kernel device number and generation, and a confirmation phrase.
Review them carefully. Type the exact `ERASE ...` phrase to enable the operation.
The browser submits exactly `configuration`, `preview_id` and `confirmation`;
the latter two values must come from the reviewed preview. The preview digest
binds normalized configuration, fresh disk metadata and the current boot ID.
It is a drift check, not a substitute for administrative authorization.

Preparation takes controller/device locks and revalidates the device and
signatures. Non-empty disks, stale/missing confirmation, existing journals,
conflicting volume groups/Podman volumes and existing destinations are refused.
LVM commands are restricted to the selected device and do not use force-wipe
flags. Only a genuinely new setup is supported; existing storage is never adopted
or reformatted automatically.

The selected whole disk becomes an `atls_data` LVM physical volume/group, with
separate XFS logical volumes mounted at:

- `/var/lib/atls/data/search`, containing the OpenSearch-owned `data` directory.
- `/var/lib/atls/data/buffers`, containing the Vector-owned `data` directory.

Each directory has an inherited XFS project hard quota. Limits round **down** to
filesystem block boundaries, never above the selected decimal-byte budget.
Filesystem allocations include additional formatting space; archive capacity
and data headroom initially remain unallocated in the volume group. A separate
confirmed operation can allocate the archive filesystem; it does not install
or activate an archive service.

UUID-based mounts persist in an appended managed `fstab` block, with
`prjquota,nodev,nosuid,noexec`. `nofail` preserves host management when the disk is
missing. Quadlet bind volumes require their corresponding mount, and core service
execution additionally verifies filesystem UUIDs, mount protections, quota
enforcement/inheritance, and existing Podman volume bindings. Missing/drifted data
storage must not silently redirect container writes onto the OS disk.

The root-only journal `/var/lib/atls/setup/storage.json` records configuration,
disk identity, audit login UID, steps, filesystem UUIDs and errors. The previous
`fstab` is saved beside it. Files are replaced atomically with filesystem syncs;
this is **not** an atomic multi-step disk operation. A failed/interrupted prepare
requires inspection and recovery; there is no automatic destructive rollback or
blind retry. Do not delete the journal and repeat formatting.

Only verified preparation creates `/etc/atls/storage-ready`.
It does **not** create `/etc/atls/enrolled`, generate search credentials, start
Vector/OpenSearch, or change firewall rules. Search credentials have a separate
preparation step below, followed by separate runtime activation.

Run the focused Python tests in the pinned RHEL image with rootless Podman:

```sh
bash scripts/test-setup
```

Tests use read-only source mounts, no network, no host devices and no privilege
escalation. Hardware and signature probes are mocked; a separate read-only
inventory check was exercised on the ARM64 RHEL builder.
The browser form was also exercised with a synthetic Cockpit bridge, including
disk exclusion, opt-in listeners, stale-plan invalidation, exact erasure
confirmation, storage-success feedback and a narrow viewport.
This does not qualify privileged Cockpit setup inside a rebuilt appliance VM.

Real provisioning was separately exercised in a purpose-built, disposable
ARM64 QEMU/HVF VM with 4 vCPUs, 16 GiB RAM and an empty 1.1 TB virtual data disk,
with SELinux enforcing and networking isolated. It verified both filesystems,
actual rejection of writes exceeding a temporary 4 MiB project quota while the
filesystem still had free space, reboot persistence, and failure to start a data
volume after removing the data disk. No shared-host or user-appliance disk was
provisioned. Power-loss/crash recovery is not yet qualified.

The fixture uses `tests/host/storage_vm.py` in a **private test-only image** with
an automatically executing root test unit. Never ship that image. Run its three
boots with `expect tests/storage-provision.exp PRIVATE-TEST-IMAGE.qcow2`; never
use a customer image or real block-device passthrough. The harness creates and
removes disposable QCOW2 files. This is not a storage-adoption or recovery tool.

#### Secure search preparation

After storage preparation, open **Secure search preparation** and check the
current configuration status. Enter and confirm different, unique passwords
for `searchadmin` (full search-cluster access) and `searchanalyst` (read-only
`atls-logs-*`). These are **not** Cockpit/host accounts or passwords.
`searchadmin` can also create Dashboards saved objects in the global and its
private tenant; `searchanalyst` remains read-only.
Use 15 to 128 characters without control characters and save them in a password
manager. Acknowledge the configuration-only operation before submitting.
The form clears password fields after success or failure.

New Dashboards installations create the shared `atls-logs-*` index pattern
with `received_at` as its time field and use it as the default when no default
is already configured. Existing operator-selected defaults are preserved.
This applies when Dashboards is installed; existing appliances are not changed.
Installation uses a temporary bootstrap identity and removes it afterward;
an interrupted installation or cleanup failure requires recovery inspection.
New search installations classify parsed records using an OpenSearch ingest
pipeline. Cisco-style `%FACILITY-SEVERITY-MNEMONIC:` codes (including codes
parsed as the syslog app name) are indexed in `cisco.facility`,
`cisco.severity`, and `cisco.mnemonic`; `log_profile` is `cisco`. This is a
message-format match, not proof of device identity. Known Unix service names
such as `sshd`, `sudo`, and `systemd` are labeled `unix_service`; that label
does not prove the sender runs Linux. Other parsed records are labeled `other`
and malformed syslog is labeled `unparsed`. The original payload remains in
`original_payload_base64`; enrichment does not alter the local archive, and
replay through the prepared pipeline re-applies it.

On new installations with this pipeline, Dashboards also creates the shared
**ATLS log overview** dashboard and starter searches for Cisco events and
severity 0-3, Unix services, authentication-related services, other parsed
syslog, and unparsed syslog. The authentication view identifies service logs,
not confirmed authentication successes or failures. Existing saved objects
with the same IDs are not overwritten. Use the `received_at` time picker;
`syslog.timestamp` is sender-reported (or inferred for RFC 3164) and can be
affected by clock, year, or timezone configuration. Classifications are based
on synthetic examples and should be validated against each customer's devices.
Existing appliances and previously prepared search bundles are not migrated.

A successfully prepared data disk intentionally fails the empty-disk picker:
it now contains ATLS filesystems. Use **Check prepared storage** to verify it
instead of preparing or erasing it again.

The current source fixes a Cockpit deferred-error handling bug that could leave
search preparation displaying "Generating..." after the controller had exited.
Rejected requests and malformed responses now display an error and restore the
status-check buttons. The previously delivered v6 QCOW2 does not contain this UI
fix; it needs an updated Cockpit package or a rebuilt image. After updating,
check search status before retrying preparation. A recovery-required result needs
inspection, not deletion of journals or another preparation attempt.

For an existing v6 VM, a user-local package at
`~/.local/share/cockpit/atls/` can override the immutable packaged UI without
root access. Log out of Cockpit, log in again and hard-refresh after installing
it. This override persists and takes precedence over future image updates;
move it outside the Cockpit package directory when upgrading to an image that
includes the fix.

The privileged `prepare-search` request contains exactly
`administrator_password` and `analyst_password`. Passwords travel on the
Cockpit process's standard input, not command-line arguments. Only salted
PBKDF2-HMAC-SHA256 hashes are persisted: 600,000 iterations, a random 32-byte
salt, and a 256-bit derived key, in OpenSearch's Password4j compressed format.
This uses Python's existing standard library, not an additional password-hashing
package. Unicode password authentication is covered by the integration test.

An enrolled bootc appliance and healthy dedicated storage are required.
Preparation holds the same controller lock as disk setup and refuses existing
search state or credentials. The root-only bundle at
`/var/lib/atls/setup/search/` includes:

- A unique appliance CA (10-year lifetime) and separate RSA-3072 node,
  bootstrap administrator, and Vector client keys/certificates (397-day leaves).
- Loopback-only OpenSearch configuration with verified HTTP/transport TLS.
- Local-password authentication alongside certificate-authenticated ingest.
- Least-privilege ingest/analyst roles, a local search-administrator role,
  strict log mappings, and security configuration without demo users.
- A rollover-aware index template, initial write-alias definition and generated
  ISM retention policy derived from the storage plan's selected retention days.
- Enabled internal security auditing with request bodies and sensitive headers
  excluded. Audit retention and audit-pipeline qualification remain release gates.

CA signing and bootstrap administrator keys are separate from service credentials;
they must never be mounted into normal service containers. The bundle is staging
state only: preparation does **not** create Podman secrets, install live service
configuration, start applications, open firewall ports, or create enrollment/ready
markers. No search endpoint is made available by this step.

The root-only `search.json` journal beside the bundle records the audit login UID,
phase, CA fingerprint and file checksums, never plaintext passwords.
`search-status` checks file contents, ownership, private modes, certificate expiry,
and storage health; it returns only redacted status, account names and the public
CA fingerprint. An interrupted/failed setup or orphaned bundle requires inspection,
not blind retries. Search password reset, CA import, backup/restore and search
certificate rotation are not implemented; do not use this preview for customer data.

After building the current foundation container on the ARM64 builder, run:

```sh
ATLS_TEST_SEARCH_ENROLLMENT=yes bash scripts/test-opensearch-security
```

The optional disposable Dashboards experiment additionally requires the pinned
ARM64 `opensearch-dashboards` 3.10.0 image:

```sh
podman pull docker.io/opensearchproject/opensearch-dashboards@sha256:33cec52faeab18a0a766f13d2d3b47ec90c0d9ba5d698e68e61bc2865f3d9765
ATLS_TEST_SEARCH_ENROLLMENT=yes ATLS_TEST_DASHBOARDS=yes bash scripts/test-opensearch-security
```

This test provisions a temporary service identity and role mappings in a
disposable OpenSearch cluster and checks HTTPS, login and analyst restrictions.
It does not install Dashboards on an appliance, qualify Cockpit installation,
or test migration of existing data.
For repeated Dashboards-only checks, set `ATLS_TEST_ISM_LIFECYCLE=no` to skip
the long accelerated retention test; the default is to run it.

This tests the actual production bundle generator in an isolated container, then
bootstraps the pinned OpenSearch with its generated configuration. It checks unique
CAs/salted hashes, absence of plaintext passwords in bundles, verified TLS,
password authentication (including Unicode and wrong-password rejection), role
separation, actual Vector indexing, and disk-buffer replay. Only synthetic test
credentials are used; disposable containers, secrets, volumes and keys are removed.
It also round-trips the exact production ISM policy, then exercises real scheduled
rollover/deletion in a separate test namespace with a one-document rollover
threshold and a one-second post-rollover retention interval. The test verifies
that the write alias survives and fresh production-policy data remains present.
This tests the lifecycle mechanism without claiming a completed seven-day soak.
The browser confirmation/clearing flow is separately exercised with a synthetic
Cockpit bridge; this is not authenticated in-appliance browser qualification.

The real guarded host API was also exercised in the disposable bootc VM with
SELinux enforcing: setup is refused before storage is ready, preparation persists
no plaintext passwords, repeat preparation is refused, verified credentials and
the CA fingerprint survive reboot, and verification fails with the data disk
removed. Enable `ATLS_DISPOSABLE_SEARCH_TEST=yes` alongside the storage-test
environment flag in the private test unit to include these checks. Never ship
that automatically executing root-test image.

The private storage fixture can also exercise standard archive installation,
raw ingest, isolated replay, archive outage with Vector restart, offline reboot,
and missing-disk blocking. Set `ATLS_DISPOSABLE_ARCHIVE_TEST=yes` together with
the storage, search, and runtime test flags in its private test unit; supply the
same archive flag when invoking the storage harness so it creates a 1.5 TB
disposable sparse data disk. It must not contain the obsolete archive-test-mode
marker. Never ship this private root-test image or attach a real data disk.

New search journals use version 2 and include the retention artifacts. Version-1
credential bundles remain verifiable without being rewritten; their status
explicitly reports that retention is not prepared. They are not activation-ready.

#### Controlled runtime activation (current source)

After both preparation steps, open **Logging**. Runtime and TLS status load
automatically. A fresh appliance still requires one explicit activation:
review the saved plaintext listener plan and type `ACTIVATE LOGGING`. This separate
privileged operation refuses build hosts, legacy bundles, existing application
data, conflicting secrets, repeat activation and unassigned ingest addresses.
There is no automatic activation on first boot and no implicit data adoption.
Once logging is activated, the activation form is hidden and services start
automatically on subsequent boots. Do not activate again after a reboot or image
update. TLS on TCP 6514 is configured separately after this one-time initialization;
an empty plaintext listener plan does not mean an installed TLS listener is disabled.

On newly prepared installations, **Logging > Search processing** configures a label,
Cisco classification choice, and custom Vector Remap Language (VRL) independently
for each existing TCP, UDP and mutual-TLS syslog input. Cisco recognition uses the existing
OpenSearch enrichment pipeline; it is enabled by default. Local archive events
continue to use the original envelope. VRL runtime errors are logged to the
Vector journal and the unmodified search copy is indexed. Intentional drops or
duplicates are not errors. Invalid VRL is rejected before ingest is stopped.
Applying a valid change briefly stops ingest; TCP senders must retry and UDP
may be lost. An interrupted or failed change needs runtime recovery inspection.

New search installations allow automatic mapping of custom fields. Conflicting
field types, mapping limits, or changes to required fields can cause indexing
failures; monitor search sink errors and test custom transforms first. This
feature verifies the active index, rollover template, and enrichment pipeline;
previously prepared installations are not migrated. Rebuild the appliance image
for these controls.

**Logging > Additional listeners** can add named TCP, UDP or mutual-TLS inputs on
detected interfaces, using IPv4 or IPv6 and a trusted sender CIDR. They inherit
their transport's search processing unless an independent label, Cisco choice and
VRL transform are configured in **Search processing**. Disable an independent
setting before removing its listener. The guard checks interface addresses about
once per minute and reconfigures listeners when they change, briefly interrupting
all ingest. This feature is experimental and has not been qualified on an
appliance; test it on a disposable appliance before production use. A configured
initial plaintext or TLS listener is required. Additional TLS listeners require
the existing TLS configuration and share its certificate, key and trusted client
CA. Its certificate must include each bound listener IP as an IP subject
alternative name; replacement certificates must cover the existing and current
interface addresses. If an address changes to one not covered by the certificate,
the guard stops ingest and requires recovery inspection.

The experimental **Configure interface addressing** section supports DHCP or
static IPv4 and automatic or static IPv6 on active, interface-bound Ethernet
connections. On the management interface it permits IPv6 changes only, preserving
the IPv4 connection; changes to management IPv4 and automatic tracking of its
DHCP address are not yet implemented. It refuses primary-ingest interfaces,
interfaces with additional listeners, secondary connections with configured
gateways, DNS, routes or routing rules, and management connections with those
settings configured for IPv6. Changes disable default
routes and automatic DNS for changed address families. Remove additional listeners before changing that
interface and recreate them afterward. A NetworkManager checkpoint rolls back
unconfirmed temporary changes after five minutes; inspect connectivity and
confirm to persist them. If a checkpoint has ended or confirmation was
interrupted, inspect the active and saved connection before acknowledging it.
The recovery journal persists across reboot; an ended checkpoint does not prove
which settings were saved, particularly if reboot interrupted confirmation.
If an older experimental image left an interface change pending, return to that
image to inspect or cancel it before using the updated controller.
This controller has not been qualified on an appliance; test on a disposable appliance before
production use.

`bash scripts/test-network-checkpoints` exercises static dual-stack checkpoints,
timeout, NetworkManager restart, rollback and confirmation, including preserving
management IPv4, using dummy interfaces in a rootless, network-isolated container.
An isolated ARM64 VM also passed a static management IPv6 change with DHCP IPv4,
Cockpit connectivity and reboot. These tests do not qualify DHCP lease changes,
SLAAC or general appliance recovery.

Activation loads the offline archives and verifies the expected image IDs,
creates only the normal node/Vector Podman secrets, installs root-owned runtime
configuration, and starts the OpenSearch Quadlet. A short-lived, non-root, capability-dropped
bootstrap container receives only security configuration and the bootstrap
administrator certificate/key, not the CA signing key or data/Podman socket.
The host controller uses verified loopback TLS to install and read back the ISM
policy and initial write alias. It then starts Vector if a listener was selected,
waits for the selected sockets, and adds only destination-bound ingest rich rules
to the existing public firewall zone. It never reloads or replaces management
rules. OpenSearch stays on loopback. Dashboards is a separate, optional public
HTTPS service installed only after activation.

Runtime configuration is checksummed in root-only
`/var/lib/atls/setup/runtime.json`. Successful completion creates the runtime-ready
marker. A host controller boot unit verifies storage, the prepared credentials
and runtime files before starting Quadlets offline. Failure/interruption blocks
blind retries. Handled activation failures stop applications and remove only the
ingest rules owned by this attempt; credentials/data are retained for inspection.
This is not a transactional rollback or a recovery/reset interface.

The existing host configuration controller also performs disk admission via a
systemd timer, rather than a separate privileged application container: reading
XFS project quotas and changing host admission/systemd state are controller work.
It checks search/buffer project usage and OS `/var` usage every minute, warns at
70%, reports critical at 80%, and stops Vector/removes runtime ingest rules at
90%. It resumes only when **all** three are below 75%. Search remains running so
normal retention can reclaim eligible indexes; configured retention is never
shortened. There are no optional services to pause at the planned 85% threshold.
Hard quotas remain the final boundary between checks, not a no-loss guarantee.

Vector's search buffer is capped at 80% of its dedicated quota, with blocking
backpressure when full. Stopping Vector can disconnect TCP senders, and UDP
cannot retry. A buffer-only preservation condition may need manual investigation
before space can fall below the resume watermark. Do not delete buffers or
forensic evidence to clear an alert. Controller/guardrail failures stop ingest
and require inspection rather than silently continuing on unverified storage.

The runtime status panel reports the saved exposure, service states, quota/OS
usage and preservation state. It is not a continuous end-to-end health probe.
Capacity/load, power-loss, long retention/audit retention, rotation and recovery
qualification remain release gates. Existing v5/user VMs are not updated by
source changes or by downloading v6.

The installed guarded API and actual Quadlets passed three boots in the private
ARM64 VM with SELinux enforcing and external networking disabled:
activation without registry access, TCP/UDP ingestion from two independent
sender subnets, unchanged management rich rules, analyst queries, bootstrap-secret
cleanup, persistent-buffer replay after backend/process restart, low-watermark
resume, offline reboot with queryable retained data, and missing-disk startup
blocking without OS fallback. Exact 70/80/90% and below-75% hysteresis boundaries
have focused controller tests; the VM test does not fill a 250 GB search quota.
The confirmation/exposure/preservation UI also passed synthetic-bridge browser
checks at a narrow viewport, not authenticated browser-driven provisioning.

##### Rollover and retention semantics

The generated ISM policy rolls over `atls-logs-write` when its current index is
at least one day old **or** reaches 10 GiB of primary-shard data. Only after a
successful rollover can that completed index become eligible for deletion,
using the selected number of days **since rollover**, not sender timestamps or
index creation. The active write index is never deliberately deleted for age.
The initial index is `atls-logs-000001`; each new generation receives the policy
through its ISM template.

This is batch/index retention, not exact per-event expiry. The oldest events can
remain for the selected retention plus the active index's lifetime and scheduling
delays. ISM is asynchronous and does not replace hard disk quotas or the planned
guardrail monitor. A stopped/failing backend can extend retention; rollover or
deletion failures must be surfaced rather than deleting data files directly.
These artifacts are staged only until controlled application bootstrap is available.

## Verification

```sh
bash tests/build-foundation.sh
bash tests/build-context.sh
```

The build-wrapper tests use a fake Podman. The build-context test requires
native Linux Podman and exports a minimal scratch filesystem to check that
required files are included but macOS metadata is excluded. Neither test builds
or boots RHEL images. The ARM64 QCOW2 login qualification above does not replace the
remaining format/architecture, offline-installation, and appliance release gates.

On an ARM64 Linux host with rootless Podman and `jq`, run the isolated Vector
tests after pulling the pinned official test image:

```sh
podman pull docker.io/timberio/vector@sha256:f38b11a74abbf2f4ca9b73b239abc58534616f86a7cf574bc3805da81cf92a74
bash scripts/test-vector
```

The test container has no network and only read-only access to the Vector test
files. It disables its SELinux label for these test mounts; it does not change
host SELinux policy. The tests cover valid and malformed syslog and exact
non-UTF-8 input bytes; they do not establish production delivery guarantees.

The read-only Cockpit page has isolated JavaScript tests. On an ARM64 Linux host
with rootless Podman:

```sh
podman pull docker.io/library/node@sha256:dbfc182a6fa77abdfded8170166d26879e4ed30401683c2e46f1acd5ba55805d
bash scripts/test-cockpit
```

Like the Vector tests, this container has no network and uses read-only test
mounts with its SELinux label disabled. It does not test browser login or the
Cockpit web-service container.

To check that the pinned Cockpit web-service image starts and serves TLS inside
a network-isolated test container:

```sh
podman pull quay.io/cockpit/ws@sha256:74a49f766f55b2aaaf9d23c9b25aaa5763ddbc941ca6087fcecac24cf98cd909
bash scripts/test-cockpit-web
```

This tests the non-root, read-only runtime, ephemeral account home, configuration
mounts, and TLS endpoint. Its fixture mounts disable SELinux labels only for the
isolated test; it changes no host users or services. Certificate trust and host
login are covered separately by the QCOW2 qualification above. If the host has
no `/usr/lib/os-release`, the test uses the web-service image's OS metadata;
this fallback does not validate the appliance's OS metadata.

To run the ARM64 Vector-to-OpenSearch compatibility test:

```sh
podman pull docker.io/opensearchproject/opensearch@sha256:0e48d603b6989584d182de97f2e431042d9a6de024eb548a2faee4771c44bee1
bash scripts/test-opensearch-integration
```

The test uses the Vector image above and creates a temporary OpenSearch container
with a 1.5 GiB memory limit. It runs with `--network none`, shares that isolated
network namespace with Vector, publishes no host ports, and stores synthetic
events only. OpenSearch security is disabled **only for this isolated test**.
The test is not a production security, TLS, durability, or retention check.

### TLS syslog qualification

#### Installed appliance configuration

After storage/search preparation and logging activation, open **Logging > Mutual
TLS syslog** in Cockpit. Both plaintext listeners may remain disabled. Enter an
assigned, non-loopback ingest IPv4 address and the allowed sender IPv4 CIDR, then
import:

- A server certificate PEM/full chain covering the ingest IP in its SAN.
- Its matching, unencrypted private key.
- One trusted root CA certificate (`CA:TRUE`), never the CA private key. The server
  chain and sender client certificates must chain to this CA.

Type `CONFIGURE TLS SYSLOG` to apply. Certificates must have at least seven days
remaining. The helper validates material before stopping ingest, stores private
files root-only, mounts Podman secrets in Vector, and opens source/destination-
restricted TCP 6514 rules in the runtime and permanent firewall. It adds TLS
events to the existing raw-envelope/search pipeline and the local archive when
installed. Plaintext listeners, management access, search data and retention are
not reconfigured.

Senders must verify the server certificate/IP and present a trusted client
certificate with client-auth usage. The bundled receiver uses TLS 1.2 and
LF-delimited messages; forced TLS 1.3 connections are currently rejected.
TCP receipt is not a durable application acknowledgement; configure
sender-side queues and retries. The existing 65,536-byte framing limit applies.

Use the same form to replace certificates or change the TLS address/sender CIDR.
This briefly stops all Vector ingest; senders must retry. Replacement removes
the previous TLS firewall rule before installing the new one. Imported
certificates are not automatically renewed: health checks alert on server/CA
expiry. Runtime startup verifies the journal, file hashes, secret-mount override,
certificate validity and listener binding. Disk preservation and missing-storage
guards also stop TLS ingest. A failed/interrupted change fails closed and needs
administrator recovery inspection; do not delete journals or blindly repeat it.

Administrative CLI equivalents are `atls-setup syslog-tls-status` and
`atls-setup configure-syslog-tls`. The latter reads a JSON object from standard
input with exactly `confirmation`, `address`, `trusted_cidr`, `certificate`, `key`,
and `client_ca`; PEM values are strings and the confirmation is
`CONFIGURE TLS SYSLOG`. Do not put keys in command-line arguments or shell history.

Previously built QCOW2 files do not acquire this feature automatically; rebuild
or update their bootc image. Existing plaintext-only journals remain compatible.
The application-only bootc update is tagged
`localhost/atls-single-host-v1-tls-20261211:{arm64,amd64}` and reuses the previously
tested foundation/package layers; no shared CA or private key is baked into it.
Verification on 2026-12-11 passed 95 host unit tests on each architecture and 28
Cockpit logic tests, the ARM64 TLS framing/rejection suite, and an isolated native
AMD64 TLS exchange with exact envelope preservation. An installed ARM64 appliance
passed certificate/key replacement and reboot with 30/30 external TLS messages
both searchable and archived byte-for-byte, plus a 3 TCP/3 UDP plaintext
regression check in both destinations. Missing/untrusted client certificates,
plaintext on 6514 and wrong server names were rejected. This is not a full
AMD64 appliance lifecycle or customer-hypervisor qualification.

#### Isolated component tests

With the pinned Vector and Node images above, rootless Podman, and OpenSSL on
an ARM64 Linux host:

```sh
bash scripts/test-vector-tls
```

The test generates one-day test certificates and removes them and its containers
on exit. Vector has `--network none`; the client shares only that isolated
namespace. No host ports, firewall rules, SSH settings, or host users are changed.
Read-only test mounts disable SELinux labels only for the test containers.

The `components/vector/syslog-tls.yaml` template listens on loopback in isolation;
appliance setup substitutes the assigned ingest address. It
requires a trusted client certificate, limits concurrent connections to 32 and
TLS handshakes to five seconds, and uses LF-delimited raw bytes. The event limit
is 65,536 payload bytes; oversize frames are dropped, not truncated, with a Vector
diagnostic. These are development limits, not yet Cockpit-configurable. The LF
delimiter is excluded from evidence; all other payload bytes, including CR and
invalid UTF-8, are retained. Embedded LF requires a different framing protocol.
Certificates are imported explicitly rather than automatically provisioned.
A separate disk-buffered search sink is tested below.

Tests check fragmented/coalesced writes, multibyte text, exact binary/CR payloads,
the exact size boundary and boundary-plus-one rejection, post-rejection recovery,
and rejection of plaintext, missing/untrusted client certificates, wrong server
names, and untrusted server certificates.

**Accepted scope exclusion:** non-UTF-8 syslog payloads remain unsupported and
are not covered by raw/forensic preservation guarantees. Vector 0.64.0
preserved an invalid UTF-8 octet-counted payload in the isolated TLS test;
this does not qualify binary syslog support. Visible rejection counters in
Cockpit remain an acceptance gate.

### Plain syslog on TCP and UDP 514

Plaintext TCP and UDP are **disabled by default**. When explicitly enabled,
they accept **any IPv4 sender on the selected ingest address**, without a sender
allowlist. They provide no encryption or sender authentication. UDP is best
effort and has no delivery acknowledgement. Management access remains restricted.

```sh
bash scripts/test-vector-network
```

With the same pinned Vector/Node images, this rootless ARM64 test runs both
listeners on port 514 in an isolated network namespace with no host ports.
Vector runs as UID/GID 65532 with a read-only root filesystem, dropped
capabilities except `NET_BIND_SERVICE`, and no privilege escalation.

The TCP fragment accepts UTF-8 octet-counted and newline-framed syslog, rejects
frames above 65,536 payload bytes, and handles fragmented/coalesced writes.
UDP uses one datagram per event and a 65,536-byte receive buffer (above normal
IP UDP payload limits); the test checks an exact 65,507-byte IPv4 payload, plus
embedded/trailing newlines. Both parse RFC 3164/5424 and preserve distinct
`syslog_tcp`/`syslog_udp` transport labels. Each source passes through a trusted
transport-tagging transform into the shared raw-envelope transform.

The development fragments bind only loopback. Runtime activation renders copies
using the saved ingest address and applies separate per-protocol, any-sender
firewall rules; preparing a plan or disk alone never exposes these listeners.

### TLS-enabled OpenSearch backend

After pulling the same pinned OpenSearch, Vector, and Node images:

```sh
bash scripts/test-opensearch-security
```

Set `ATLS_TEST_HEALTH_CHECK=yes` to also exercise the collector's retention
checks against that isolated OpenSearch instance. This requires the pinned
RHEL bootc test image used by the host tests.

This ARM64 rootless test enables the OpenSearch security plugin with generated,
one-day test certificates, verified HTTP/transport TLS, and no demo configuration
or shared internal users. It uses no host ports or network access. The temporary
backend is limited to 1.5 GiB RAM; helper containers run sequentially. Test keys,
buffer files, search data, and containers are removed on exit.

The development configuration in `components/opensearch/` defines:

- A certificate-authenticated ingest identity that can bulk-index only into
  pre-provisioned `atls-logs-*` indices, not read, delete, or administer them.
- A separate read-only analyst identity and an administrative certificate.
- Strict envelope mappings and a write alias provisioned by the test admin.

The reusable `components/vector/search-sink.yaml` fragment uses verified TLS and
a dedicated client certificate, keeps `event_id` in both `_source` and `_id`,
and has a bounded 512 MiB disk buffer with backpressure. In addition to normal
delivery, the test suspends only its disposable OpenSearch Java process, feeds
more synthetic records, lets Vector reach its shutdown deadline, then resumes
OpenSearch and restarts Vector with the same buffer and no new input. The test
asserts replayed document counts and exact payloads, plus allowed/denied REST and
bulk operations for each identity.

Expected timeout/shutdown errors appear during the simulated outage. This is
not a power-loss, full-disk, partial-bulk-failure, or exactly-once qualification.
The test uses stdin, not the TLS ingest listener. Current source includes gated
Quadlets, explicit activation and live retention installation as described above.
Dashboards and public certificate workflows are implemented but remain
development-only and require disposable-VM qualification. Quota-backed storage and
secure local-account preparation have separate tests. The default certificate-only test disables audit logging;
the generated-configuration mode enables it. Full production auditing remains a
release gate.

### Core Quadlet packaging

On the ARM64 RHEL build host:

```sh
bash scripts/test-quadlets
```

This invokes the installed Podman Quadlet generator and `systemd-analyze verify`
against temporary output only. It never installs or starts host units.

Vendor definitions in `components/quadlet/` are copied into
`/usr/share/containers/systemd/`. The Vector/OpenSearch units have no automatic-start installation
targets and require the `/etc/atls/enrolled` marker, per-service `ready` markers,
runtime configuration, and pre-provisioned Podman secrets. **Do not create
markers manually:** the Cockpit controller validates and bootstraps configuration
before activating services. A separate verified controller boot unit handles
subsequent starts only after successful activation.

The units use pinned ARM64 images with `Pull=never`, non-root container users,
explicitly owned persistent named volumes, resource/restart limits, and
read-only configuration mounts with SELinux labeling enabled. Vector's root
filesystem is read-only. Search keys are mounted with Podman secrets, not
embedded in the image or command-line values. Vector wants (but does not
require) OpenSearch, so a search outage need not stop buffering.

The base Vector unit mounts only its search-client credentials. Enabling TLS
ingest will additionally require the opt-in `syslog-tls.container.conf` template
as an `atls-vector.container.d` drop-in, with separate server credentials and a
separate ingest-client CA. Plaintext listeners do not require these server
secrets. The generator test checks both configurations.

The secure-backend test also exercises non-root Vector, its read-only root
filesystem, Podman secret mounts, explicitly owned named buffers, and replay
across container replacement. Actual rootful Vector/OpenSearch startup,
SELinux-enforcing activation, offline image loading and logging-service boot
tests passed in the separate private VM fixture described above. The current
source binds named data volumes to the dedicated quota-backed filesystems;
existing volumes with conflicting bindings are refused. Storage preparation
and missing-disk isolation have separate disposable-VM qualification above.

The ARM64 OCI foundation and login-preview QCOW2 have been rebuilt with these
templates and their packaged units verified with Podman 6.1.4. Only Cockpit has
automatic post-console-enrollment startup in the delivered login preview, using
its own console-enrollment marker. Current-source runtime startup additionally
requires explicit logging activation. Earlier ISO/QCOW2/VMDK artifacts have not
been regenerated.
