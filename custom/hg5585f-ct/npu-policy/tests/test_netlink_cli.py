#!/usr/bin/env python3
import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "npu-policy-netlink.c"
KERNEL_PATCH = (
    ROOT.parent
    / "patches"
    / "airoha"
    / "998-93-net-airoha-npu-policy-netlink.patch"
)


class NetlinkCliTest(unittest.TestCase):
    def test_kernel_capture_contract_accepts_full_ipv4_cidr(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn(".len = AIROHA_NPU_POLICY_CIDR_TEXT_MAX - 1", patch)
        self.assertIn("airoha_policy_parse_capture", patch)
        self.assertIn("airoha_npu_policy_prefix_contains", patch)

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
