#!/usr/bin/env python3
import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "npu-policy-netlink.c"


class NetlinkCliTest(unittest.TestCase):
    def test_compiles_and_parser_self_test_passes(self):
        with tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        ) as output:
            binary = pathlib.Path(output) / "npu-policy-netlink"
            subprocess.run(
                [
                    "cc",
                    "-std=gnu11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-I" + str(ROOT),
                    str(SOURCE),
                    "-o",
                    str(binary),
                ],
                check=True,
            )
            subprocess.run([str(binary), "self-test"], check=True)

    def test_prefix_list_self_test_passes(self):
        with tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        ) as output:
            binary = pathlib.Path(output) / "npu-policy-netlink"
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                    "-I" + str(ROOT), str(SOURCE), "-o", str(binary),
                ],
                check=True,
            )
            result = subprocess.run(
                [str(binary), "prefix-self-test"],
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
