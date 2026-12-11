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
TUNNEL_PATCH = (
    ROOT
    / "custom/hg5585f-ct/patches/airoha/998-92-net-airoha-npu-tunnel-ctrl.patch"
)
POLICY = ROOT / "custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h"
RV32_BUILD = ROOT / "custom/hg5585f-ct/npu-fw/tunnel/build_tunnel_core6.sh"


class Core6PolicyTest(unittest.TestCase):
    def test_abi_v8_direct_mode_contract_is_published(self):
        abi = ABI.read_text()
        core = CORE.read_text()
        policy = POLICY.read_text()
        patch = PATCH.read_text()
        self.assertIn("TUN3_SHM_ABI_VER        8U", abi)
        self.assertIn("TUN3_POLICY_DIRECT_AUTO_PPE  0U", abi)
        self.assertIn("TUN3_POLICY_DIRECT_LINUX     1U", abi)
        self.assertIn("TUN3_F_PPE_RUNTIME_READY", abi)
        self.assertIn("TUN3_F_PPE_INJECT_VERIFIED", abi)
        self.assertIn("TUN3_F_PPE_FOE_FIRST_VERIFIED", abi)
        self.assertIn("TUN3_POLICY_ACTION_PPE_LOOKUP", abi)
        self.assertIn("tun_u32 direct_mode;", abi)
        self.assertIn("ppe_direct_ok", abi)
        self.assertIn("ppe_direct_unavailable", abi)
        self.assertIn("ppe_direct_tx_timeout", abi)
        self.assertIn("linux_direct_fallback", abi)
        self.assertIn("TUN3_MAX_POLICIES        8U", abi)
        self.assertIn("TUN3_MAX_POLICY_ACTIONS  8U", abi)
        self.assertIn("TUN3_MAX_POLICY_RANGES          6144U", abi)
        self.assertIn("TUN3_MAX_POLICY_LISTS          10U", abi)
        self.assertIn("TUN3_POLICY_FLOW_CACHE_ENTRIES  512U", abi)
        self.assertIn("TUN3_POLICY_FLOW_CACHE_WAYS      2U", abi)
        self.assertIn("TUN3_POLICY_CLASS_WORDS         4096U", abi)
        self.assertIn("struct tun3_policy_action", abi)
        self.assertIn("prefix_epoch", abi)
        self.assertIn("policy_list_class_states", abi)
        self.assertIn("tun3_policy_list_contains", policy)
        self.assertIn("tun3_policy_first_match", policy)
        self.assertIn("tun3_policy_flow_lookup", policy)
        self.assertIn("tun3_policy_effective_direct_flags", policy)
        self.assertIn("policy_rules", core)
        self.assertIn("policy_actions", core)
        self.assertIn("flow_cache", core)
        self.assertIn("AIROHA_NPU_POLICY_A_SNAPSHOT", patch)
        self.assertIn("airoha_policy_build_range_set", patch)
        self.assertIn("airoha_policy_rule_equal", patch)
        self.assertIn("next->rules[i].prefix_epoch", patch)

    def test_abi_v7_shm_fits(self):
        with tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        ) as output:
            source = pathlib.Path(output) / "size.c"
            binary = pathlib.Path(output) / "size"
            source.write_text(
                "#include <stdio.h>\n"
                f"#include \"{ABI}\"\n"
                "int main(void) { printf(\"%zu\\n\", sizeof(struct tun3_shm)); return 0; }\n"
            )
            subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 str(source), "-o", str(binary)],
                check=True,
            )
            size = int(subprocess.check_output([str(binary)], text=True))
            self.assertGreater(size, 0)
            self.assertLess(size, 0x40000)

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
        policy_start = core.index("ABI v7: exact-flow memoization")
        policy_end = core.index("/* 1. Try DECAP", policy_start)
        policy_path = core[policy_start:policy_end]
        self.assertIn("!dec_ipv4_ttl(pkt + 14U)", policy_path)
        self.assertIn("goto cdm_fallback;", policy_path)

    def test_flow_cache_insert_waits_for_stable_snapshot(self):
        core = CORE.read_text()
        policy_start = core.index("ABI v7: exact-flow memoization")
        policy_end = core.index("/* 1. Try DECAP", policy_start)
        policy_path = core[policy_start:policy_end]
        stable = policy_path.index("if (policy_seq == shm->cfg_seq)")
        store = policy_path.index("tun3_policy_flow_store")
        self.assertLess(stable, store)

    def test_direct_cache_hits_reload_ppe_capability_before_enqueue(self):
        core = CORE.read_text()
        policy_start = core.index("ABI v8: PPe direct handoff")
        direct_start = core.index("if (action_id == TUN3_POLICY_ACTION_DIRECT)", policy_start)
        policy_end = core.index("else if (action_id >= lt.policy_action_count", direct_start)
        policy_path = core[direct_start:policy_end]
        self.assertIn("tun3_policy_effective_direct_flags(", policy_path)
        self.assertIn("direct_mode, lt.ctrl_flags", policy_path)
        self.assertIn("lt.policy_actions[0]", policy_path)
        self.assertIn("TUN3_POLICY_ACTION_PPE_LOOKUP", policy_path)
        self.assertIn("b_ppe_unavailable++", policy_path)
        self.assertNotIn("dec_ipv4_ttl", policy_path)

    def test_ppe_direct_timeout_never_retransmits_through_cdm(self):
        core = CORE.read_text()
        timeout = core.index("ppe_direct_tx_timeout++")
        refill = core.index("goto do_refill", timeout)
        segment = core[timeout:refill]
        self.assertNotIn("cdm_fallback", segment)

    def test_cfg_seq_reload_is_bounded(self):
        core = CORE.read_text()
        reload_start = core.index("static void reload_tables")
        reload_end = core.index("static inline const struct tun3_decap_host", reload_start)
        reload_path = core[reload_start:reload_end]
        self.assertIn("TUN3_CONFIG_WAIT_CYCLES", reload_path)
        self.assertIn("policy_rule_count = 0", reload_path)

    def test_rv32_build_enforces_stack_frame_budget(self):
        build = RV32_BUILD.read_text()
        self.assertIn("-fstack-usage", build)
        self.assertIn("-Wframe-larger-than=${MAX_STACK_FRAME}", build)
        self.assertIn('MAX_STACK_FRAME=${MAX_STACK_FRAME:-32768}', build)

    def test_policy_rules_use_cfg_seq_guarded_local_snapshots(self):
        core = CORE.read_text()
        self.assertIn("uint32_t cfg_seq;", core)
        self.assertIn("struct tun3_policy_rule policy_rules[TUN3_MAX_POLICIES];", core)
        self.assertIn(
            "struct tun3_policy_action policy_actions[TUN3_MAX_POLICY_ACTIONS];",
            core,
        )
        reload_start = core.index("static void reload_tables")
        reload_end = core.index("static inline const struct tun3_decap_host", reload_start)
        reload_path = core[reload_start:reload_end]
        self.assertIn("copy_policy_rule(&lt->policy_rules[i], &shm->policies[i])", reload_path)
        self.assertIn("lt->policy_rule_count = pc", reload_path)
        self.assertIn("lt->cfg_seq = seq1", reload_path)
        policy_start = core.index("ABI v7: exact-flow memoization")
        policy_end = core.index("/* 1. Try DECAP", policy_start)
        policy_path = core[policy_start:policy_end]
        self.assertIn("tun3_policy_snapshot_valid(policy_seq, lt.cfg_seq)", policy_path)
        self.assertNotIn("copy_policy_rule", policy_path)
        self.assertIn("tun3_policy_flow_lookup", policy_path)
        self.assertIn("tun3_policy_first_match", policy_path)

    def test_kernel_large_tunnel_state_uses_vmalloc_allocator(self):
        patch = TUNNEL_PATCH.read_text()
        self.assertIn("t = kvzalloc(sizeof(*t), GFP_KERNEL);", patch)
        self.assertIn("kvfree(t);", patch)
        self.assertNotIn("++\tkvfree(t);", patch)
        self.assertNotIn("t = kzalloc(sizeof(*t), GFP_KERNEL);", patch)

    def test_kernel_action_names_are_nul_terminated_before_parsing(self):
        patch = PATCH.read_text()
        self.assertIn("char gateway[INET_ADDRSTRLEN];", patch)
        self.assertIn("char egress[IFNAMSIZ];", patch)
        self.assertIn("strscpy(gateway, source->gateway, sizeof(gateway))", patch)
        self.assertIn("strscpy(egress, source->egress, sizeof(egress))", patch)
        self.assertIn("err = -EINVAL;", patch)
        self.assertIn("strscpy(ingress, source->ingress, sizeof(ingress))", patch)
        self.assertIn("in4_pton(gateway, -1", patch)
        self.assertIn("airoha_policy_resolve(t, action, egress, next_hop)", patch)

    def test_kernel_capture_string_is_bounded_before_strlen(self):
        patch = PATCH.read_text()
        self.assertIn("if (!text || strnlen(text, sizeof(local)) >= sizeof(local))", patch)
        parser = patch[patch.index("static int airoha_policy_parse_capture_text") :]
        parser = parser[: parser.index("\n+", parser.index("return 0;"))]
        self.assertNotIn("strlen(text)", parser)

    def test_kernel_bucket_indexes_support_ranges_across_8_prefix_boundaries(self):
        patch = PATCH.read_text()
        self.assertIn(
            "for (bucket = first_bucket; bucket <= last_bucket; bucket++)",
            patch,
        )
        self.assertNotIn("(range->start >> 24) != (range->end >> 24)", patch)


if __name__ == "__main__":
    unittest.main()
