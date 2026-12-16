import json
from pathlib import Path
import tempfile
import time

from components.host import atls_ifconfig as interface


if not Path("/run/.containerenv").is_file():
    raise SystemExit("A disposable container is required")

with tempfile.TemporaryDirectory() as work:
    directory = Path(work)
    interface.JOURNAL = directory / "change.json"
    interface.setup.RUNTIME_STATE = directory / "runtime.json"
    interface.setup.MANAGEMENT_ZONE = directory / "public.xml"
    interface.setup.MANAGEMENT_ZONE.write_text(
        '<zone><rule family="ipv4"><source address="0.0.0.0/0"/>'
        '<destination address="192.0.2.10"/><port port="9090" protocol="tcp"/><accept/></rule></zone>')
    original_command = interface.setup.command

    def command(args, timeout=180):
        if args[:3] == [interface.NMCLI, "-g", "connection.type"]:
            return "ethernet\n"
        return original_command(args, timeout)

    interface.setup.command = command
    requested = {"ipv4": {"method": "manual", "address": "198.51.100.30/24"},
                 "ipv6": {"method": "manual", "address": "2001:db8:1::30/64"}}

    def preview():
        return interface.inspect({"interface": "atls-secondary"})

    def apply():
        state = preview()
        return interface.apply({"interface": "atls-secondary", "revision": state["revision"],
                                "settings": requested, "confirmation": "CONFIGURE INTERFACE"})

    def wait_ipv4(address, name="atls-secondary"):
        for _ in range(30):
            output = original_command(["/usr/bin/nmcli", "-g", "IP4.ADDRESS", "device", "show", name])
            if address in output:
                return
            time.sleep(1)
        raise AssertionError(f"Address {address} was not assigned: {output}")

    def wait_ipv6(address, name="atls-secondary"):
        for _ in range(30):
            entries = interface.setup.network_inventory()
            if any(item["name"] == name and any(
                entry["address"] == address and entry["ready"] for entry in item["addresses"]
            ) for item in entries):
                return
            time.sleep(1)
        raise AssertionError(f"Address {address} was not ready")

    management = interface.inspect({"interface": "atls-management"})
    assert management["management"] is True
    try:
        interface.apply({"interface": "atls-management", "revision": management["revision"],
                         "settings": requested, "confirmation": "CONFIGURE INTERFACE"})
    except interface.setup.SetupError as error:
        assert "management IPv4 connection" in str(error)
    else:
        raise AssertionError("Management IPv4 was not protected")
    management_settings = {"ipv4": {"method": "keep", "address": ""},
                           "ipv6": {"method": "manual", "address": "2001:db8:2::10/64"}}
    assert interface.apply({"interface": "atls-management", "revision": management["revision"],
                            "settings": management_settings, "confirmation": "CONFIGURE INTERFACE"})["phase"] == "pending"
    original_command(["/usr/bin/nmcli", "device", "modify", "atls-management",
                      "ipv4.ignore-auto-dns", "yes"])
    try:
        interface.finish({"confirmation": "CONFIRM INTERFACE"}, commit=True)
    except interface.setup.SetupError as error:
        assert "IPv4 connection changed" in str(error)
    else:
        raise AssertionError("Unexpected management IPv4 change was not rejected")
    assert interface.finish({"confirmation": "CANCEL INTERFACE"}, commit=False)["phase"] == "idle"
    wait_ipv4("192.0.2.10/24", "atls-management")
    management = interface.inspect({"interface": "atls-management"})
    assert interface.apply({"interface": "atls-management", "revision": management["revision"],
                            "settings": management_settings, "confirmation": "CONFIGURE INTERFACE"})["phase"] == "pending"
    original_command(["/usr/bin/nmcli", "device", "modify", "atls-management",
                      "ipv6.routes", "2001:db8:abcd::/48 2001:db8:2::2"])
    wait_ipv6("2001:db8:2::10/64", "atls-management")
    try:
        interface.finish({"confirmation": "CONFIRM INTERFACE"}, commit=True)
    except interface.setup.SetupError as error:
        assert "IPv6" in str(error) or "ipv6" in str(error)
    else:
        raise AssertionError("Unexpected active IPv6 route was not rejected")
    assert interface.finish({"confirmation": "CANCEL INTERFACE"}, commit=False)["phase"] == "idle"
    wait_ipv4("192.0.2.10/24", "atls-management")
    management = interface.inspect({"interface": "atls-management"})
    assert interface.apply({"interface": "atls-management", "revision": management["revision"],
                            "settings": management_settings, "confirmation": "CONFIGURE INTERFACE"})["phase"] == "pending"
    wait_ipv6("2001:db8:2::10/64", "atls-management")
    assert interface.finish({"confirmation": "CONFIRM INTERFACE"}, commit=True)["phase"] == "idle"
    assert "2001:db8:2::10/64" in original_command(
        ["/usr/bin/nmcli", "--escape", "no", "-g", "ipv6.addresses", "connection", "show", "atls-management"])
    assert json.loads(original_command(["/usr/sbin/ip", "-j", "-4", "addr", "show", "dev", "atls-management"]))[0][
        "addr_info"][0]["local"] == "192.0.2.10"

    assert apply()["phase"] == "pending"
    wait_ipv4("198.51.100.30/24")
    assert "198.51.100.20/24" in original_command(
        ["/usr/bin/nmcli", "-g", "ipv4.addresses", "connection", "show", "atls-secondary"])
    original_command(["/usr/bin/nmcli", "device", "modify", "atls-secondary",
                      "ipv4.addresses", "198.51.100.40/24"])
    wait_ipv4("198.51.100.40/24")
    try:
        interface.finish({"confirmation": "CONFIRM INTERFACE"}, commit=True)
    except interface.setup.SetupError as error:
        assert "do not match" in str(error)
    else:
        raise AssertionError("Unexpected active address change was not rejected")
    assert interface.finish({"confirmation": "CANCEL INTERFACE"}, commit=False)["phase"] == "idle"
    wait_ipv4("198.51.100.20/24")

    assert apply()["phase"] == "pending"
    wait_ipv4("198.51.100.30/24")
    wait_ipv6("2001:db8:1::30/64")
    assert interface.finish({"confirmation": "CONFIRM INTERFACE"}, commit=True)["phase"] == "idle"
    assert "198.51.100.30/24" in original_command(
        ["/usr/bin/nmcli", "-g", "ipv4.addresses", "connection", "show", "atls-secondary"])
    assert "2001:db8:1::30/64" in original_command(
        ["/usr/bin/nmcli", "--escape", "no", "-g", "ipv6.addresses", "connection", "show", "atls-secondary"])
    assert not interface.JOURNAL.exists()
    interface.setup.command(["/usr/bin/systemctl", "restart", "NetworkManager"])
    wait_ipv4("198.51.100.30/24")
    wait_ipv6("2001:db8:1::30/64")

    original_bus = interface.bus

    def short_checkpoint(*args):
        if "CheckpointCreate" in args:
            args = (*args[:-2], "4", args[-1])
        return original_bus(*args)

    interface.bus = short_checkpoint
    requested["ipv4"]["address"] = "198.51.100.40/24"
    requested["ipv6"]["address"] = "2001:db8:1::40/64"
    assert apply()["phase"] == "pending"
    wait_ipv4("198.51.100.40/24")
    for _ in range(20):
        if interface.status()["phase"] == "ended":
            break
        time.sleep(1)
    assert interface.status()["phase"] == "ended"
    wait_ipv4("198.51.100.30/24")
    wait_ipv6("2001:db8:1::30/64")
    assert interface.acknowledge({"confirmation": "ACKNOWLEDGE INTERFACE"})["phase"] == "idle"
    interface.bus = original_bus
    requested["ipv4"] = {"method": "auto", "address": ""}
    requested["ipv6"] = {"method": "auto", "address": ""}
    assert apply()["phase"] == "pending"
    assert interface.finish({"confirmation": "CANCEL INTERFACE"}, commit=False)["phase"] == "idle"
    wait_ipv4("198.51.100.30/24")
    wait_ipv6("2001:db8:1::30/64")

    requested["ipv4"] = {"method": "manual", "address": "198.51.100.40/24"}
    requested["ipv6"] = {"method": "manual", "address": "2001:db8:1::40/64"}
    assert apply()["phase"] == "pending"
    wait_ipv4("198.51.100.40/24")
    wait_ipv6("2001:db8:1::40/64")

    def restart_during_confirmation(*args):
        if "CheckpointDestroy" in args:
            original_command(["/usr/bin/systemctl", "restart", "NetworkManager"])
            raise interface.setup.SetupError("NetworkManager restarted during confirmation")
        return original_bus(*args)

    interface.bus = restart_during_confirmation
    try:
        interface.finish({"confirmation": "CONFIRM INTERFACE"}, commit=True)
    except interface.setup.SetupError as error:
        assert "rollback could not be verified" in str(error)
    else:
        raise AssertionError("Interrupted confirmation was incorrectly reported as successful")
    finally:
        interface.bus = original_bus
    assert interface.status()["phase"] == "ended"
    assert json.loads(interface.JOURNAL.read_text())["phase"] == "committing"
    assert interface.acknowledge({"confirmation": "ACKNOWLEDGE INTERFACE"})["phase"] == "idle"
    assert json.loads(original_command(["/usr/sbin/ip", "-j", "-4", "addr", "show", "dev", "atls-management"]))[0][
        "addr_info"][0]["local"] == "192.0.2.10"

print("Isolated ATLS interface apply, rollback and confirmation tests passed")
