import json
import os
from pathlib import Path
import secrets
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from components.host.atls_search import USERS, build_bundle, verify_bundle, write_file
    from components.host.atls_setup import command
else:
    from atls_search import USERS, build_bundle, verify_bundle, write_file
    from atls_setup import command


if os.environ.get("ATLS_DISPOSABLE_SEARCH_TEST") != "yes":
    raise SystemExit("This fixture requires the isolated disposable-search test container")

root = Path("/certs")
credentials = {
    "administrator": secrets.token_urlsafe(24) + "\u00e6",
    "analyst": secrets.token_urlsafe(24) + "\u00f8",
}
assets = Path("/usr/share/atls/opensearch")
bundle = root / "bundle"
manifest = build_bundle(bundle, assets, credentials, command, retention_days=7)
verify_bundle(bundle, manifest, command)
for relative in manifest:
    content = (bundle / relative).read_bytes()
    assert all(password.encode("utf-8") not in content for password in credentials.values())
peer = root / "bundle-peer"
peer_manifest = build_bundle(peer, assets, credentials, command, retention_days=7)
verify_bundle(peer, peer_manifest, command)
assert (bundle / "tls" / "ca.crt").read_bytes() != (peer / "tls" / "ca.crt").read_bytes()
assert (bundle / "security" / "internal_users.yml").read_bytes() != (peer / "security" / "internal_users.yml").read_bytes()
for name in ("ca.crt", "node.crt", "node.key", "admin.crt", "admin.key", "vector.crt", "vector.key"):
    write_file(root / name, (bundle / "tls" / name).read_text())
write_file(root / "credentials.json", json.dumps({
    role: {"username": USERS[role], "password": credentials[role]} for role in USERS
}))
print("Distinct appliance CAs, salted password hashes, and verified private bundles generated")
