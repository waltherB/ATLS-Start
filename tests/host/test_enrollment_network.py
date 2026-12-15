import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET


class EnrollmentNetworkTests(unittest.TestCase):
    def test_management_cidr_selection_and_firewall_rules(self) -> None:
        source = (Path(__file__).resolve().parents[2] / "components/host/atls-enroll").read_text()
        functions = source[source.index("normalize_cidr() {"):source.index("printf '\\n\\n'")]
        selection = source[source.index("default_cidr="):source.index("printf 'Paste your SSH")]
        firewall = source[source.index('cat >"$work/public.xml" <<EOF'):
                          source.index("install -d -m 0755 /etc/firewalld/zones")]
        for answer, expected in (("\n", "0.0.0.0/0"),
                                 ("192.0.2.19/24\n", "192.0.2.0/24"),
                                 ("invalid\n198.51.100.15/24\n", "198.51.100.0/24")):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as work:
                result = subprocess.run(
                    ["bash", "-eu", "-c",
                     functions + '\nmanagement_ip=192.0.2.10\nassigned=192.0.2.10/24\n' + selection + firewall],
                    input=answer, text=True, capture_output=True,
                    env={**os.environ, "work": work}, check=True,
                )
                root = ET.parse(Path(work) / "public.xml").getroot()
                rules = root.findall("rule")
                self.assertEqual(len(rules), 2)
                self.assertEqual({rule.find("port").get("port") for rule in rules}, {"22", "9090"})
                for rule in rules:
                    self.assertEqual(rule.find("source").get("address"), expected)
                    self.assertEqual(rule.find("destination").get("address"), "192.0.2.10")
                self.assertEqual("Warning: SSH and Cockpit" in result.stdout, expected == "0.0.0.0/0")


if __name__ == "__main__":
    unittest.main()
