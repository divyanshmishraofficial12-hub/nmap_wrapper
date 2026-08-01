import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import nmap_wrapper


class NmapWrapperTests(unittest.TestCase):
    def test_build_nmap_command_includes_target_and_flags(self):
        command = nmap_wrapper.build_nmap_command(
            "192.168.1.1",
            ["-Pn"],
            ["-sS"],
            [],
            [],
            [],
            "-T4",
            ["-oN", "scan.txt"],
        )
        self.assertEqual(command[:3], ["nmap", "-Pn", "-sS"])
        self.assertEqual(command[-3:], ["-oN", "scan.txt", "192.168.1.1"])

    def test_requires_sudo_for_privileged_scans(self):
        self.assertTrue(nmap_wrapper.requires_sudo(["-sS", "-O"]))
        self.assertFalse(nmap_wrapper.requires_sudo(["-Pn", "-sV"]))

    def test_target_file_is_converted_to_iL(self):
        target_path = Path(__file__).resolve()
        target_args = nmap_wrapper.build_target_args(str(target_path))
        self.assertEqual(target_args, ["-iL", str(target_path)])


if __name__ == "__main__":
    unittest.main()
