#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/atls-build-test.XXXXXXXX")
cleanup() {
    rm -f -- "$tmp/bin/podman" "$tmp/bin/uname" "$tmp/bin/id" \
        "$tmp/project/scripts/build-foundation" "$tmp/project/Containerfile" \
        "$tmp/project/image-builder.toml" \
        "$tmp/project/image-builder-amd64.toml" \
        "$tmp/project/image-builder-amd64-iso.toml" \
        "$tmp/project/.cache/images/cockpit-arm64.oci" \
        "$tmp/project/.cache/images/opensearch-arm64.oci" \
        "$tmp/project/.cache/images/vector-arm64.oci" \
        "$tmp/project/.cache/images/dashboards-arm64.oci" \
        "$tmp/project/.cache/images/rustfs-arm64.oci" \
        "$tmp/project/.cache/images/cockpit-amd64.oci" \
        "$tmp/project/.cache/images/opensearch-amd64.oci" \
        "$tmp/project/.cache/images/vector-amd64.oci" \
        "$tmp/project/.cache/images/dashboards-amd64.oci" \
        "$tmp/project/.cache/images/rustfs-amd64.oci" \
        "$tmp/project/output/arm64-qcow2/qcow2/disk.qcow2" \
        "$tmp/project/output/amd64-qcow2/qcow2/disk.qcow2" \
        "$tmp/custom-output/arm64-qcow2/qcow2/disk.qcow2" \
        "$tmp/calls" "$tmp/stdout" "$tmp/stderr"
    rmdir "$tmp/custom-output/arm64-qcow2/qcow2" \
        "$tmp/custom-output/arm64-qcow2" "$tmp/custom-output"
    rmdir "$tmp/project/output/arm64-qcow2/qcow2" 2>/dev/null || true
    rmdir "$tmp/project/output/arm64-qcow2" 2>/dev/null || true
    rmdir "$tmp/project/output/amd64-qcow2/qcow2" 2>/dev/null || true
    rmdir "$tmp/project/output/amd64-qcow2" 2>/dev/null || true
    rmdir "$tmp/project/output/arm64-vmdk" 2>/dev/null || true
    rmdir "$tmp/project/output/arm64-iso" 2>/dev/null || true
    rmdir "$tmp/project/output/amd64-iso" 2>/dev/null || true
    rmdir "$tmp/project/.cache/images" "$tmp/project/.cache/s3-wheels" "$tmp/project/.cache"
    rmdir "$tmp/project/output" 2>/dev/null || true
    rmdir "$tmp/project/scripts" "$tmp/project" "$tmp/bin" "$tmp"
}
trap cleanup EXIT

mkdir -p "$tmp/bin" "$tmp/project/scripts" "$tmp/project/.cache/s3-wheels"
cp "$project_dir/scripts/build-foundation" "$tmp/project/scripts/"
cp "$project_dir/Containerfile" "$tmp/project/"
cp "$project_dir/image-builder.toml" "$tmp/project/"
cp "$project_dir/image-builder-amd64.toml" "$tmp/project/"
cp "$project_dir/image-builder-amd64-iso.toml" "$tmp/project/"

cat > "$tmp/bin/podman" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CALLS"
case "$1" in
    info)
        case "$3" in
            *Host.Arch*) printf '%s\n' "$TEST_ARCH" ;;
            *Store.GraphRoot*) printf '%s\n' "$TEST_GRAPH_ROOT" ;;
            *) exit 1 ;;
        esac
        ;;
    image)
        if [[ $2 == inspect ]]; then
            printf '%064d\n' 1
        else
            [[ ${TEST_IMAGE_EXISTS:-yes} == yes ]]
        fi
        ;;
    save)
        [[ ${TEST_SAVE_FAIL:-no} != yes ]] || exit 1
        while [[ $# -gt 0 ]]; do
            if [[ $1 == --output ]]; then printf 'offline image\n' >"$2"; break; fi
            shift
        done
        ;;
    build) ;;
    run)
        [[ ${TEST_RUN_FAIL:-no} != yes ]] || exit 1
        if [[ ${TEST_NO_ARTIFACT:-no} != yes ]]; then
            while [[ $# -gt 0 ]]; do
                if [[ $1 == --volume && $2 == *:/output ]]; then
                    output=${2%:/output}
                    break
                fi
                shift
            done
            mkdir -p "$output/qcow2"
            printf 'test artifact\n' > "$output/qcow2/disk.qcow2"
        fi
        ;;
    *) exit 1 ;;
esac
EOF
cat > "$tmp/bin/uname" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$TEST_OS"
EOF
cat > "$tmp/bin/id" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$TEST_UID"
EOF
chmod +x "$tmp/bin/podman" "$tmp/bin/uname" "$tmp/bin/id"

export PATH="$tmp/bin:$PATH"
export CALLS="$tmp/calls"
export TEST_ARCH=arm64 TEST_GRAPH_ROOT="$tmp" TEST_OS=Linux TEST_UID=0
script="$tmp/project/scripts/build-foundation"

run() {
    bash "$script" "$@" >"$tmp/stdout" 2>"$tmp/stderr"
}

run container
grep -q 'registry.redhat.io/rhel10/rhel-bootc@sha256:fb2022' "$tmp/calls"
grep -q 'localhost/atls-start-foundation:dev-arm64' "$tmp/calls"
grep -q -- '--build-arg ATLS_ENABLE_UNQUALIFIED_ARCHIVE=0' "$tmp/calls"

: > "$tmp/calls"
ATLS_ENABLE_UNQUALIFIED_ARCHIVE=1 run container
grep -q -- '--build-arg ATLS_ENABLE_UNQUALIFIED_ARCHIVE=1' "$tmp/calls"
if ATLS_ENABLE_UNQUALIFIED_ARCHIVE=2 run container; then
    echo "Expected invalid archive test mode to be rejected" >&2
    exit 1
fi

: > "$tmp/calls"
run qcow2
grep -q 'registry.redhat.io/rhel10/bootc-image-builder@sha256:b6b139' "$tmp/calls"
grep -q -- '--type qcow2 localhost/atls-start-foundation:dev-arm64' "$tmp/calls"
grep -q -- 'image-builder.toml:/config.toml:ro' "$tmp/calls"
if run qcow2; then
    echo "Expected existing output to be rejected" >&2
    exit 1
fi
ATLS_OUTPUT_ROOT="$tmp/custom-output" run qcow2
[[ -s $tmp/custom-output/arm64-qcow2/qcow2/disk.qcow2 ]]
custom_output=$(cd -- "$tmp/custom-output" && pwd -P)
grep -Fq -- "$custom_output/arm64-qcow2:/output" "$tmp/calls"

: > "$tmp/calls"
export TEST_ARCH=amd64
run container
grep -q 'registry.redhat.io/rhel10/rhel-bootc@sha256:89ea7e' "$tmp/calls"
grep -q -- '--build-arg ATLS_ARCH=amd64' "$tmp/calls"
run qcow2
grep -q 'registry.redhat.io/rhel10/bootc-image-builder@sha256:1035b6' "$tmp/calls"
grep -q -- 'image-builder-amd64.toml:/config.toml:ro' "$tmp/calls"
export TEST_ARCH=arm64
export TEST_SAVE_FAIL=yes
if run container; then
    echo "Expected a failing Cockpit offline export to fail the build" >&2
    exit 1
fi
unset TEST_SAVE_FAIL
export TEST_RUN_FAIL=yes
if run vmdk; then
    echo "Expected a failing image builder to fail the wrapper" >&2
    exit 1
fi
unset TEST_RUN_FAIL
export TEST_NO_ARTIFACT=yes
export TEST_ARCH=amd64
if run iso; then
    echo "Expected a missing artifact to fail the wrapper" >&2
    exit 1
fi
grep -q 'experimental installer erases the confirmed OS disk' "$tmp/stderr"
grep -q -- 'image-builder-amd64-iso.toml:/config.toml:ro' "$tmp/calls"
unset TEST_NO_ARTIFACT
export TEST_ARCH=arm64
if run iso; then
    echo "Expected unguarded ARM64 ISO builds to be rejected" >&2
    exit 1
fi
grep -q 'ARM64 ISO builds are disabled' "$tmp/stderr"

export TEST_ARCH=unsupported
if run container; then
    echo "Expected unsupported architecture to be rejected" >&2
    exit 1
fi
export TEST_ARCH=arm64 TEST_OS=Darwin
if run iso; then
    echo "Expected non-Linux disk build to be rejected" >&2
    exit 1
fi
export TEST_OS=Linux TEST_UID=1000
if run iso; then
    echo "Expected non-root disk build to be rejected" >&2
    exit 1
fi
export TEST_ARCH=amd64 TEST_UID=0 TEST_IMAGE_EXISTS=no
if run iso; then
    echo "Expected missing foundation image to be rejected" >&2
    exit 1
fi
if run invalid; then
    echo "Expected invalid format to be rejected" >&2
    exit 1
fi

echo "Foundation build wrapper tests passed"
