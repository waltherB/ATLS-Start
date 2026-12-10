# Changelog

## 0.2.0-atls-start — 2026-12-09

- Rebased the integration on `waltherB/ATLS-Start` instead of the earlier ATLS Podman/pod layout.
- Added live discovery of secured OpenSearch indices and composable templates.
- Added OpenSearch Security API provisioning of a dedicated, index-scoped worker role and internal user.
- Added explicit TLS CA handling and secure credential prompts.
- Added a hardened host systemd service ordered after `atls-runtime.service`.
- Installed runtime files only under writable `/var` and `/etc` locations suitable for the bootc development appliance.
- Removed assumed legacy index, pod, broker, and archive names.
- Added ATLS-Start marker verification and a no-start-by-default installation flow.
- Expanded mock tests to cover index/template discovery and security provisioning.
