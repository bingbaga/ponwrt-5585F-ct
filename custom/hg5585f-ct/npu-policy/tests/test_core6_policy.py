#!/usr/bin/env python3
import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[4]
ABI = ROOT / "custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_abi.h"
CORE = ROOT / "custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.c"
PATCH = (
    ROOT
    / "custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch"
)
POLICY = ROOT / "custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h"


class Core6PolicyTest(unittest.TestCase):
    def test_abi_v6_range_contract_is_published(self):
        abi = ABI.read_text()
        core = CORE.read_text()
        policy = POLICY.read_text()
        patch = PATCH.read_text()
        self.assertIn("TUN3_SHM_ABI_VER        6U", abi)
        self.assertIn("TUN3_MAX_POLICY_RANGES          6144U", abi)
        self.assertIn("TUN3_POLICY_CLASS_WORDS         4096U", abi)
        self.assertIn("policy_src_class_states", abi)
        self.assertIn("tun3_policy_range_set_contains", policy)
        self.assertIn("policy_seq", core)
        self.assertIn("airoha_policy_parse_ranges", patch)
        self.assertIn("airoha_policy_build_range_set", patch)
        self.assertIn("AIROHA_NPU_POLICY_A_SRC_RANGES", patch)

    def test_pure_policy_matcher(self):
        with tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        ) as output:
            binary = pathlib.Path(output) / "test-core6-policy"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    str(pathlib.Path(__file__).with_name("test_core6_policy.c")),
                    "-o",
                    str(binary),
                ],
                cwd=ROOT,
                check=True,
            )
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
