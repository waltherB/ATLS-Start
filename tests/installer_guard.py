#!/usr/bin/env python3
"""Exercise an AMD64 installer with disposable virtual disks only."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import tempfile
import time


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def wait_for(process, patterns, timeout):
    output = bytearray()
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while time.monotonic() < deadline:
            if not selector.select(timeout=1):
                if process.poll() is not None:
                    break
                continue
            data = os.read(process.stdout.fileno(), 65536)
            if not data:
                break
            output.extend(data)
            for index, pattern in enumerate(patterns):
                if pattern in output:
                    return index
    raise RuntimeError(f"Installer did not reach {patterns!r}: {bytes(output[-3000:])!r}")


def send_key(process, value):
    process.stdin.write(value + b"\n")
    process.stdin.flush()


def qmp_add_disk(path):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(30)
        connection.connect(str(path))
        with connection.makefile("rwb") as stream:
            json.loads(stream.readline())
            for request in (
                {"execute": "qmp_capabilities", "id": "capabilities"},
                {"execute": "device_add", "id": "add",
                 "arguments": {"driver": "virtio-blk-pci", "drive": "late", "id": "late-device",
                               "bus": "hotport"}},
            ):
                stream.write(json.dumps(request).encode() + b"\n")
                stream.flush()
                while True:
                    response = json.loads(stream.readline())
                    if response.get("id") == request["id"]:
                        if "error" in response:
                            raise RuntimeError(f"QMP failed: {response['error']}")
                        break


def run_scenario(name, base, disk_a, disk_b, work, timeout):
    monitor = work / "monitor.sock"
    command = [*base, "-qmp", f"unix:{monitor},server=on,wait=off"]
    if name in ("multiple", "cancel", "confirm", "hotplug"):
        command.extend(["-drive", f"file={disk_a},if=virtio,format=raw"])
    if name == "multiple":
        command.extend(["-drive", f"file={disk_b},if=virtio,format=raw"])
    if name == "readonly":
        command.extend(["-drive", f"file={disk_a},if=virtio,format=raw,readonly=on"])
    if name == "removable":
        command.extend(["-device", "qemu-xhci,id=usb", "-drive",
                        f"file={disk_a},if=none,id=usb-disk,format=raw",
                        "-device", "usb-storage,bus=usb.0,drive=usb-disk,removable=on"])
    if name == "hotplug":
        command.extend(["-device", "pcie-root-port,id=hotport",
                        "-drive", f"file={disk_b},if=none,id=late,format=raw"])

    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
    try:
        if name in ("zero", "multiple"):
            result = wait_for(process, [b"Exactly one OS disk must be attached",
                                        b"Type ERASE to continue"], timeout)
            if result != 0:
                raise RuntimeError(f"{name}: unexpected erase prompt")
        elif name in ("readonly", "removable"):
            result = wait_for(process, [b"Unsupported read-only or removable disk",
                                        b"Type ERASE to continue"], timeout)
            if result != 0:
                raise RuntimeError(f"{name}: unexpected erase prompt")
        else:
            wait_for(process, [b"Type ERASE to continue"], timeout)
            if name == "hotplug":
                qmp_add_disk(monitor)
                time.sleep(10)
            send_key(process, b"CANCEL" if name == "cancel" else b"ERASE")
            expected = {
                "cancel": b"Installation cancelled; disk was not erased",
                "hotplug": b"Storage changed; restart installation",
                "confirm": b"Creating disklabel on /dev/vda",
            }[name]
            wait_for(process, [expected], timeout)
            if name == "confirm":
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    with disk_a.open("rb") as stream:
                        if stream.read(4096) != bytes(4096):
                            break
                    time.sleep(1)
                else:
                    raise RuntimeError("Confirmed partitioning did not change the intended disk")
        print(f"PASS {name}", flush=True)
    finally:
        process.terminate()
        try:
            process.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
        monitor.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso", type=Path)
    parser.add_argument("label")
    parser.add_argument("--qemu", default="/usr/libexec/qemu-kvm")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--scenarios", nargs="+",
                        choices=("zero", "multiple", "cancel", "readonly", "removable", "hotplug", "confirm"),
                        default=("zero", "multiple", "cancel", "readonly", "removable", "hotplug", "confirm"))
    args = parser.parse_args()
    iso = args.iso.resolve(strict=True)
    if not args.label or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for c in args.label):
        parser.error("label must contain only letters, digits, dot, underscore or hyphen")
    if "," in str(iso):
        parser.error("ISO path must not contain a comma")

    with tempfile.TemporaryDirectory(prefix="atls-installer-guard-") as directory:
        work = Path(directory)
        for source, target in (("/images/pxeboot/vmlinuz", "vmlinuz"),
                               ("/images/pxeboot/initrd.img", "initrd.img")):
            subprocess.run(["xorriso", "-osirrox", "on", "-indev", str(iso),
                            "-extract", source, str(work / target)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        disk_a, disk_b = work / "disk-a.raw", work / "disk-b.raw"
        for disk in (disk_a, disk_b):
            with disk.open("wb") as stream:
                stream.truncate(64 * 1024 * 1024)
                stream.seek(512)
                stream.write(f"Disposable ATLS test disk {disk.name}".encode())
        before_a, before_b = digest(disk_a), digest(disk_b)
        base = [
            args.qemu, "-machine", "q35,accel=tcg", "-cpu", "max", "-m", "4096", "-smp", "4",
            "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot",
            "-kernel", str(work / "vmlinuz"), "-initrd", str(work / "initrd.img"),
            "-append", f"inst.stage2=hd:LABEL={args.label} inst.ks=hd:LABEL={args.label}:/osbuild.ks console=ttyS0,115200n8 inst.text",
            "-drive", f"file={iso},media=cdrom,readonly=on", "-nic", "none",
        ]
        for scenario in (name for name in args.scenarios if name != "confirm"):
            run_scenario(scenario, base, disk_a, disk_b, work, args.timeout)
            if digest(disk_a) != before_a or digest(disk_b) != before_b:
                raise RuntimeError(f"{scenario}: a disposable disk was modified")
        if "confirm" in args.scenarios:
            with disk_a.open("wb") as stream:
                stream.truncate(80 * 1024 ** 3)
            run_scenario("confirm", base, disk_a, disk_b, work, args.timeout)
            if digest(disk_b) != before_b:
                raise RuntimeError("Confirmation modified the unattached second disk")
        print("PASS disposable disks preserved except the confirmed target", flush=True)


if __name__ == "__main__":
    main()
