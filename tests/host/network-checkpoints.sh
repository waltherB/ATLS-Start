#!/usr/bin/env bash
set -euo pipefail

[[ -f /run/.containerenv ]] || { echo "A disposable container is required" >&2; exit 1; }
[[ $(ip -o link show | wc -l) -eq 1 ]] || { echo "Expected an isolated network namespace" >&2; exit 1; }
[[ -z $(ip route show default) ]] || { echo "Unexpected default route" >&2; exit 1; }

nmcli connection add type dummy ifname atls-management con-name atls-management \
    ipv4.method manual ipv4.addresses 192.0.2.10/24 ipv6.method disabled >/dev/null
nmcli connection add type dummy ifname atls-secondary con-name atls-secondary \
    ipv4.method manual ipv4.addresses 198.51.100.10/24 \
    ipv6.method manual ipv6.addresses 2001:db8:1::10/64 >/dev/null
nmcli connection up atls-management >/dev/null
nmcli connection up atls-secondary >/dev/null

device_path() {
    busctl --json=short call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
        org.freedesktop.NetworkManager GetDeviceByIpIface s atls-secondary |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["data"][0])'
}

checkpoint() {
    busctl --json=short call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
        org.freedesktop.NetworkManager CheckpointCreate aouu 1 "$(device_path)" "$1" 0 |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["data"][0])'
}

address_present() {
    ip -j address show dev "$1" | python3 -c \
        'import json,sys; ip=sys.argv[1]; sys.exit(not any(a.get("local") == ip for d in json.load(sys.stdin) for a in d["addr_info"]))' "$2"
}

assert_addresses() {
    address_present atls-management 192.0.2.10
    address_present atls-secondary "$1"
    address_present atls-secondary "$2"
}

wait_for_addresses() {
    for attempt in {1..30}; do
        if address_present atls-management 192.0.2.10 &&
           address_present atls-secondary "$1" && address_present atls-secondary "$2"; then
            return
        fi
        sleep 1
    done
    echo "Expected interface addresses were not restored" >&2
    exit 1
}

apply_temporary() {
    nmcli device modify atls-secondary ipv4.method manual ipv4.addresses 198.51.100.20/24 \
        ipv6.method manual ipv6.addresses 2001:db8:1::20/64 >/dev/null
    assert_addresses 198.51.100.20 2001:db8:1::20
    [[ $(nmcli -g ipv4.addresses connection show atls-secondary) == "198.51.100.10/24" ]]
}

checkpoint 4 >/dev/null
apply_temporary
wait_for_addresses 198.51.100.10 2001:db8:1::10
assert_addresses 198.51.100.10 2001:db8:1::10
[[ $(nmcli -g ipv4.addresses connection show atls-secondary) == "198.51.100.10/24" ]]

checkpoint 60 >/dev/null
apply_temporary
systemctl restart NetworkManager
wait_for_addresses 198.51.100.10 2001:db8:1::10
assert_addresses 198.51.100.10 2001:db8:1::10
[[ $(nmcli -g ipv4.addresses connection show atls-secondary) == "198.51.100.10/24" ]]

path=$(checkpoint 60)
apply_temporary
nmcli connection modify atls-secondary ipv4.method manual ipv4.addresses 198.51.100.20/24 \
    ipv6.method manual ipv6.addresses 2001:db8:1::20/64
busctl --json=short call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
    org.freedesktop.NetworkManager CheckpointRollback o "$path" |
    python3 -c 'import json,sys; result=json.load(sys.stdin)["data"][0]; sys.exit(not result or any(result.values()))'
assert_addresses 198.51.100.10 2001:db8:1::10
[[ $(nmcli -g ipv4.addresses connection show atls-secondary) == "198.51.100.10/24" ]]

path=$(checkpoint 60)
apply_temporary
nmcli connection modify atls-secondary ipv4.method manual ipv4.addresses 198.51.100.20/24 \
    ipv6.method manual ipv6.addresses 2001:db8:1::20/64
busctl call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
    org.freedesktop.NetworkManager CheckpointDestroy o "$path" >/dev/null
systemctl restart NetworkManager
wait_for_addresses 198.51.100.20 2001:db8:1::20
assert_addresses 198.51.100.20 2001:db8:1::20
[[ $(nmcli -g ipv4.addresses connection show atls-secondary) == "198.51.100.20/24" ]]

python3 /tests/network-ifconfig.py
echo "NetworkManager checkpoint timeout, restart and confirmed persistence tests passed"
