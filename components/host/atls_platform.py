import platform
import sys
from pathlib import Path


IMAGE_IDS = {
    "arm64": {
        "cockpit": "74d7df2bde914d1bfcca8b8e1ffdf8fccc29fe020192ac7c4873bf99381751a5",
        "opensearch": "15da44504fd754c818ddd2b8c2067da802075c38b038203c3283f670eb2f26cc",
        "vector": "93d635c8c6ee4be95aa5bbc619c51bd511b3d447172c2b234b1c905ad0747b22",
        "dashboards": "6439fd5f76f03931d401fc5403fd8049840c791a4fd8b7d3baf5040177f9f266",
        "rustfs": "76e467ade73b068c8ff814d870c37e6e4d704c95f9b40e7edca4d0ef06d458c1",
    },
    "amd64": {
        "cockpit": "0a6c8fd42630b2ed9269c05282c423c07116933c6092d900d2d6f98a3bcdd6c7",
        "opensearch": "e4a2c787ea4683935fda54b05239ad4d768c8c9ccb0293d40a9ae15b8a8ee28d",
        "vector": "1ba77c377f4d346ca23ce4285d8029522ce6c238cd1836fa43263e48e6f0804c",
        "dashboards": "683c58d6c9cacd0ecf8e2964f1bf545246e7dc7da054d6b5b3d55313efeb8cf5",
        "rustfs": "4e6d414b92e62aa96a4a1b7bbe7e2f147f661ea23ffc11b3faef7e2c69a97b2e",
    },
}


def architecture() -> str:
    machine = platform.machine()
    if machine in ("aarch64", "arm64"):
        return "arm64"
    if machine in ("x86_64", "amd64"):
        return "amd64"
    raise RuntimeError(f"Unsupported appliance architecture: {machine}")


def image_path(name: str) -> str:
    if name not in IMAGE_IDS[architecture()]:
        raise ValueError(f"Unsupported appliance image: {name}")
    return f"/usr/share/atls/images/{name}-{architecture()}.oci"


def configure_quadlets(directory: Path, arch: str) -> None:
    if arch not in IMAGE_IDS or arch != architecture():
        raise RuntimeError("Build architecture does not match the container")
    for service, image in (("cockpit", "cockpit"), ("opensearch", "opensearch"),
                           ("vector", "vector"), ("dashboards", "dashboards"), ("archive", "rustfs")):
        path = directory / f"atls-{service}.container"
        text = path.read_text()
        old_image = IMAGE_IDS["arm64"][image]
        if text.count("ConditionArchitecture=arm64") != 1 or text.count(f"Image={old_image}") != 1:
            raise RuntimeError(f"Unexpected Quadlet template: {path.name}")
        text = text.replace("ConditionArchitecture=arm64",
                            f"ConditionArchitecture={'x86-64' if arch == 'amd64' else 'arm64'}")
        text = text.replace(f"Image={old_image}", f"Image={IMAGE_IDS[arch][image]}")
        path.write_text(text)


def configure_console(path: Path, arch: str) -> None:
    if arch not in IMAGE_IDS or arch != architecture():
        raise RuntimeError("Build architecture does not match the container")
    text = path.read_text()
    if text.count("TTYPath=/dev/console") != 1:
        raise RuntimeError("Unexpected enrollment service template")
    if arch == "amd64":
        path.write_text(text.replace("TTYPath=/dev/console", "TTYPath=/dev/tty1"))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "configure-quadlets":
        configure_quadlets(Path("/usr/share/containers/systemd"), sys.argv[2])
        configure_console(Path("/usr/lib/systemd/system/atls-enroll.service"), sys.argv[2])
    elif len(sys.argv) == 2 and sys.argv[1] == "cockpit-image":
        print(IMAGE_IDS[architecture()]["cockpit"])
    elif len(sys.argv) == 2 and sys.argv[1] == "cockpit-archive":
        print(image_path("cockpit"))
    else:
        raise SystemExit("Unsupported platform operation")
