from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from components.host import atls_platform


class PlatformTests(unittest.TestCase):
    def test_quadlets_and_archives_follow_the_machine_architecture(self) -> None:
        source = Path(__file__).resolve().parents[2] / "components" / "quadlet"
        for machine, arch, condition in (("x86_64", "amd64", "x86-64"),
                                         ("aarch64", "arm64", "arm64")):
            with self.subTest(machine=machine), tempfile.TemporaryDirectory() as work:
                directory = Path(work) / "quadlet"
                shutil.copytree(source, directory)
                with mock.patch.object(atls_platform.platform, "machine", return_value=machine):
                    atls_platform.configure_quadlets(directory, arch)
                    console = Path(work) / "atls-enroll.service"
                    shutil.copy(source.parent / "host" / "atls-enroll.service", console)
                    atls_platform.configure_console(console, arch)
                    self.assertIn(f"TTYPath=/dev/{'tty1' if arch == 'amd64' else 'console'}",
                                  console.read_text())
                    for service, image in (("cockpit", "cockpit"), ("opensearch", "opensearch"),
                                           ("vector", "vector"), ("dashboards", "dashboards"),
                                           ("archive", "rustfs")):
                        unit = (directory / f"atls-{service}.container").read_text()
                        self.assertIn(f"ConditionArchitecture={condition}", unit)
                        self.assertIn(f"Image={atls_platform.IMAGE_IDS[arch][image]}", unit)
                        self.assertEqual(atls_platform.image_path(image),
                                         f"/usr/share/atls/images/{image}-{arch}.oci")
                    with self.assertRaises(RuntimeError):
                        atls_platform.configure_quadlets(directory, "amd64" if arch == "arm64" else "arm64")

    def test_unknown_architecture_is_rejected(self) -> None:
        with mock.patch.object(atls_platform.platform, "machine", return_value="unknown"):
            with self.assertRaisesRegex(RuntimeError, "Unsupported appliance architecture"):
                atls_platform.architecture()
