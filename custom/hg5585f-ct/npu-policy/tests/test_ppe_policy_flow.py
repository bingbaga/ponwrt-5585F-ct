#!/usr/bin/env python3
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import textwrap
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
CUSTOM = ROOT.parent
PATCH = CUSTOM / "patches/airoha/999-02-net-airoha-ppe-policy-flow.patch"
APPLY = CUSTOM / "apply-customizations.sh"
INIT = ROOT / "files/etc/init.d/npu-policy"
POLICYCTL = ROOT / "files/usr/sbin/npu-policyctl"


class PpePolicyFlowKernelContractTest(unittest.TestCase):
    def setUp(self):
        self.text = PATCH.read_text()

    def test_patch_exists_and_hunk_counts_are_exact(self):
        self.assertTrue(PATCH.exists())
        hunk_re = re.compile(r"^@@ -(\d+),(\d+) \+(\d+),(\d+) @@")
        lines = self.text.splitlines()
        idx = 0
        hunks = 0
        while idx < len(lines):
            m = hunk_re.match(lines[idx])
            if not m:
                idx += 1
                continue
            hunks += 1
            old_expected = int(m.group(2))
            new_expected = int(m.group(4))
            idx += 1
            old_seen = 0
            new_seen = 0
            while idx < len(lines):
                line = lines[idx]
                if line.startswith(("@@ ", "--- ", "+++ ", "diff ")):
                    break
                if line.startswith("+"):
                    new_seen += 1
                elif line.startswith("-"):
                    old_seen += 1
                elif line.startswith(" ") or line == "":
                    old_seen += 1
                    new_seen += 1
                idx += 1
            self.assertEqual(old_seen, old_expected, f"hunk {hunks} old count mismatch")
            self.assertEqual(new_seen, new_expected, f"hunk {hunks} new count mismatch")
        self.assertGreaterEqual(hunks, 10)

    def test_mark_registry_bounds_duplicates_and_zero_rejection(self):
        self.assertIn("#define AIROHA_PPE_POLICY_MAX_MARKS\t\t8", self.text)
        self.assertIn("#define AIROHA_PPE_POLICY_MAX_FLOWS\t\t2048", self.text)
        self.assertIn("bool airoha_ppe_policy_mark_allowed(", self.text)
        self.assertIn("int airoha_ppe_policy_flow_add_mark(", self.text)
        ppe_c = self.text.split("+++ b/drivers/net/ethernet/airoha/airoha_ppe.c")[1]
        add_fn = ppe_c.split("int airoha_ppe_policy_flow_add_mark(")[1].split("static void airoha_ppe_policy_flow_gc_work")[0]
        self.assertIn("if (!ppe || !mark)", add_fn)
        self.assertIn("return -EINVAL;", add_fn)
        self.assertIn("return -EEXIST;", add_fn)
        self.assertIn("return -ENOSPC;", add_fn)
        self.assertIn("airoha_ppe_offload_setup(ppe->eth)", add_fn)

    def test_xmit_supports_dsa_direct_and_first_packet_commit_is_watermarked(self):
        ppe_c = self.text.split("+++ b/drivers/net/ethernet/airoha/airoha_ppe.c")[1]
        reg_fn = ppe_c.split("static bool airoha_ppe_policy_register_slot(")[1].split("static void airoha_ppe_policy_register_bridge_return(")[0]
        br_ret_fn = ppe_c.split("static void airoha_ppe_policy_register_bridge_return(")[1].split("int airoha_ppe_policy_candidate_xmit(")[0]
        xmit_fn = ppe_c.split("int airoha_ppe_policy_candidate_xmit(")[1].split("void airoha_ppe_policy_flow_get_status")[0]
        self.assertIn("if (!READ_ONCE(ppe->policy_flow.mark_count) || !skb->mark)", xmit_fn)
        self.assertIn("netdev_uses_dsa(conduit)", xmit_fn)
        self.assertIn("airoha_policy_dsa_tag_parse(dsa_tag, &dsa_port)", xmit_fn)
        self.assertIn("egress = conduit;", xmit_fn)
        self.assertIn("PPE_PKT_TYPE_IPV4_HNAPT", xmit_fn)
        self.assertIn("memcmp(orig_tuple, new_tuple, sizeof(*orig_tuple))", xmit_fn)
        self.assertIn("FLOW_TYPE_L4_POLICY", reg_fn)
        # Candidates only register; binding happens at the hardware reported
        # index in the miss path, never from xmit or the bridge return path.
        self.assertNotIn("airoha_ppe_foe_commit_entry", reg_fn)
        self.assertNotIn("airoha_ppe_foe_commit_entry", br_ret_fn)
        self.assertNotIn("airoha_ppe_foe_commit_entry", xmit_fn)
        # The sweep invalidates ownerless bound entries in bounded chunks and
        # the release path verifies its INVALID write by reading the entry back.
        sweep_fn = ppe_c.split("static void airoha_ppe_policy_sweep_work(")[1].split("static void airoha_ppe_policy_flow_init(")[0]
        self.assertIn("AIROHA_PPE_POLICY_SWEEP_CHUNK", sweep_fn)
        self.assertIn("test_bit(hash, owned)", sweep_fn)
        self.assertIn("AIROHA_FOE_STATE_INVALID", sweep_fn)
        self.assertIn("sweep_verify_fail++", sweep_fn)
        release_fn = ppe_c.split("airoha_ppe_policy_slot_release_locked(struct airoha_ppe *ppe,")[1].split("void airoha_ppe_policy_flow_flush(")[0]
        self.assertIn("release_verify_fail++", release_fn)
        self.assertIn('"policy_sweep_orphans=%u', self.text)
        # Lock order must always be ppe_lock -> policy_flow.lock.
        self.assertLess(
            reg_fn.index("spin_lock_bh(&ppe_lock);"),
            reg_fn.index("spin_lock(&ppe->policy_flow.lock);"),
        )
        # Stale generation check prevents binding candidates across reloads.
        self.assertIn("(u32)atomic_read(&ppe->policy_flow.generation) != gen", reg_fn)
        # Companion bridge return candidate supports both Wi-Fi WDMA and cross-GDM (e.g. lan1 GDM4 <-> lan2..4 DSA).
        self.assertIn("__ipv4_neigh_lookup_noref(br_dev,", br_ret_fn)
        self.assertIn("airoha_ppe_resolve_bridge_port(br_dev, &rev_data)", br_ret_fn)
        self.assertIn("airoha_ppe_get_wdma_info(client_dev, client_mac, &wdma_info)", br_ret_fn)
        self.assertIn("airoha_get_dsa_port(&client_gdm_dev);", br_ret_fn)
        self.assertIn("if (client_gdm_dev == conduit)", br_ret_fn)
        self.assertIn("airoha_is_valid_gdm_dev(eth, client_gdm)", br_ret_fn)
        self.assertIn("airoha_is_lan_gdm_dev(client_gdm)", br_ret_fn)
        self.assertIn("rev_foe.ib1 &= ~AIROHA_FOE_IB1_BIND_TTL;", br_ret_fn)
        self.assertIn("airoha_ppe_policy_register_bridge_return(", xmit_fn)

    def test_arbitration_and_invalidation_paths_exist(self):
        self.assertIn("if (e->type == FLOW_TYPE_L4_POLICY)", self.text)
        self.assertIn("ppe->policy_flow.collisions++;", self.text)
        self.assertIn("ppe->policy_flow.stale++;", self.text)
        self.assertIn("NETEVENT_NEIGH_UPDATE", self.text)
        self.assertIn("neigh_ha_snapshot(", self.text)
        self.assertIn("ether_addr_equal(slot->gw_mac, ha)", self.text)
        self.assertIn("ether_addr_equal(slot->gw_mac, fdb_info->addr)", self.text)
        self.assertIn("dev->ifindex != slot->egress_ifindex", self.text)
        self.assertIn("rt_nexthop(rt, iph->daddr)", self.text)
        self.assertIn("NETDEV_DOWN", self.text)
        self.assertIn("NETDEV_UNREGISTER", self.text)
        self.assertIn("SWITCHDEV_FDB_ADD_TO_DEVICE", self.text)
        self.assertIn("SWITCHDEV_FDB_DEL_TO_BRIDGE", self.text)
        self.assertIn("airoha_ppe_policy_flow_flush(eth->ppe);", self.text)
        self.assertIn("airoha_ppe_policy_flow_deinit(ppe);", self.text)
        # Hardware invalidation must verify slot still belongs to this policy tuple before removing.
        release_fn = self.text.split("airoha_ppe_policy_slot_release_locked(")[1].split("void airoha_ppe_policy_flow_flush(")[0]
        self.assertIn("AIROHA_FOE_STATE_BIND", release_fn)
        self.assertIn("airoha_ppe_foe_compare_entry(&slot->entry, hwe)", release_fn)
        self.assertIn("airoha_ppe_foe_remove_flow(ppe, &slot->entry);", release_fn)

    def test_debugfs_interfaces_and_staging_are_wired(self):
        for token in (
            '"policy_marks"',
            '"policy_status"',
            "policy_engine=ppe",
            "ifc_enabled=%u",
            "ife_enabled=%u",
            "policy_generation=%u",
            "policy_marks=%u",
            "policy_candidates=%u",
            "policy_bound=%u",
            "policy_pending=%u",
            "policy_commit_errors=%u",
            "policy_removed=%u",
            "policy_collisions=%u",
            "policy_stale=%u",
            "policy_fallback=%u",
            "policy_flushes=%u",
        ):
            self.assertIn(token, self.text)
        apply_text = APPLY.read_text()
        self.assertIn("999-02-net-airoha-ppe-policy-flow.patch", apply_text)
        init_text = INIT.read_text()
        self.assertIn("npu-policyctl ppe-flush", init_text)


class PpePolicyCtlFlowIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        )
        self.root = pathlib.Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.uci_show = self.root / "uci-show.txt"
        self.log = self.root / "calls.log"
        self.tunnel_status = self.root / "tunnel_status"
        self.tunnel_status.write_text("enabled=1 ifc_active=0 ifc_rules=0\n")
        self.ppe_marks = self.root / "ppe_marks"
        self.ppe_marks.write_text("")
        self.ppe_status = self.root / "ppe_status"
        self.ppe_status.write_text("policy_engine=ppe\nif_enabled=0\nif_cfg=0\nifc_enabled=0\n")
        for name, body in (
            ("uci", """
                #!/bin/sh
                cat "$NPU_TEST_UCI_SHOW"
            """),
            ("nft", """
                #!/bin/sh
                printf 'nft %s\\n' "$*" >> "$NPU_TEST_LOG"
            """),
            ("ip", """
                #!/bin/sh
                printf 'ip %s\\n' "$*" >> "$NPU_TEST_LOG"
            """),
        ):
            p = self.bin / name
            p.write_text(textwrap.dedent(body).lstrip())
            p.chmod(p.stat().st_mode | stat.S_IXUSR)

    def tearDown(self):
        self.temp.cleanup()

    def _run(self, action):
        env = os.environ.copy()
        env.update({
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "NPU_POLICY_CONFIG": str(self.root / "npu_policy"),
            "NPU_TEST_LOG": str(self.log),
            "NPU_TEST_UCI_SHOW": str(self.uci_show),
            "NPU_POLICY_STATE": str(self.root / "state"),
            "NPU_POLICY_LIST_DIR": str(self.root / "lists"),
            "NPU_TUNNEL_STATUS_FILE": str(self.tunnel_status),
            "NPU_PPE_MARKS_FILE": str(self.ppe_marks),
            "NPU_PPE_STATUS_FILE": str(self.ppe_status),
        })
        return subprocess.run(
            ["/bin/sh", str(POLICYCTL), action],
            env=env,
            text=True,
            capture_output=True,
        )

    def test_more_than_eight_policy_routes_rejected_in_ppe_mode(self):
        lines = [
            "npu_policy.settings=settings",
            "npu_policy.settings.enabled='1'",
            "npu_policy.settings.engine='ppe'",
        ]
        for idx in range(9):
            lines.extend([
                f"npu_policy.r{idx}=policy_route",
                f"npu_policy.r{idx}.name='Route {idx}'",
                f"npu_policy.r{idx}.mark='0x{100 + idx:x}'",
                f"npu_policy.r{idx}.table='{100 + idx}'",
                f"npu_policy.r{idx}.gateway='192.168.99.{10 + idx}'",
            ])
        self.uci_show.write_text("\n".join(lines) + "\n")
        res = self._run("apply")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("at most 8 policy routes", res.stderr)

    def test_clear_flushes_policy_marks_and_is_idempotent(self):
        self.ppe_marks.write_text("add 100\n")
        for _ in range(2):
            res = self._run("clear")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(self.ppe_marks.read_text().strip(), "clear")


if __name__ == "__main__":
    unittest.main()
