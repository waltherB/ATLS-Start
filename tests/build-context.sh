#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
command -v podman >/dev/null || { echo "Podman is required" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

mkdir -p "$work/context/components/quadlet" "$work/context/components/host" \
    "$work/context/.cache/images" "$work/context/.cache/s3-wheels"
cp "$project_dir/.containerignore" "$work/context/"
printf 'FROM scratch\nCOPY components/ /components/\nCOPY .cache/ /.cache/\n' \
    > "$work/context/Containerfile"
for path in components/quadlet/test.container components/host/test \
    .cache/images/cockpit-amd64.oci .cache/s3-wheels/test.whl; do
    printf 'fixture\n' > "$work/context/$path"
    printf 'AppleDouble fixture\n' \
        > "$work/context/$(dirname "$path")/._$(basename "$path")"
    printf 'Finder fixture\n' > "$work/context/$(dirname "$path")/.DS_Store"
done

podman build --output "type=local,dest=$work/rootfs" "$work/context"
for path in components/quadlet/test.container components/host/test \
    .cache/images/cockpit-amd64.oci .cache/s3-wheels/test.whl; do
    [[ -s "$work/rootfs/$path" ]] || {
        echo "Build context excluded required file: $path" >&2
        exit 1
    }
done
metadata=$(find "$work/rootfs" \( -name '._*' -o -name .DS_Store \) -print)
[[ -z $metadata ]] || {
    printf 'Build context included macOS metadata:\n%s\n' "$metadata" >&2
    exit 1
}
echo "Build context includes required files and excludes macOS metadata"
