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

    def test_policy_ttl_drop_refills_descriptor(self):
        core = CORE.read_text()
        policy_start = core.index("Stateless policy runs before")
        policy_end = core.index("/* 1. Try DECAP", policy_start)
        policy_path = core[policy_start:policy_end]
        self.assertIn("!dec_ipv4_ttl(pkt + 14U)", policy_path)
        self.assertIn("goto cdm_fallback;", policy_path)

    def test_cfg_seq_reload_is_bounded(self):
        core = CORE.read_text()
        reload_start = core.index("static void reload_tables")
        reload_end = core.index("static inline const struct tun3_decap_host", reload_start)
        reload_path = core[reload_start:reload_end]
        self.assertIn("TUN3_CONFIG_WAIT_CYCLES", reload_path)
        self.assertIn("policy_rule_count = 0", reload_path)

    def test_policy_rule_uses_cfg_seq_guarded_local_snapshot(self):
        core = CORE.read_text()
        self.assertIn("uint32_t cfg_seq;", core)
        self.assertIn("struct tun3_policy_rule policy;", core)
        reload_start = core.index("static void reload_tables")
        reload_end = core.index("static inline const struct tun3_decap_host", reload_start)
        reload_path = core[reload_start:reload_end]
        self.assertIn("copy_policy_rule(&lt->policy, &shm->policies[0])", reload_path)
        self.assertIn("lt->cfg_seq = seq1", reload_path)
        policy_start = core.index("Stateless policy runs before")
        policy_end = core.index("/* 1. Try DECAP", policy_start)
        policy_path = core[policy_start:policy_end]
        self.assertIn("tun3_policy_snapshot_valid(policy_seq, lt.cfg_seq)", policy_path)
        self.assertNotIn("copy_policy_rule(&pr", policy_path)
        self.assertIn("const struct tun3_policy_rule *pr = &lt.policy", policy_path)


if __name__ == "__main__":
    unittest.main()
