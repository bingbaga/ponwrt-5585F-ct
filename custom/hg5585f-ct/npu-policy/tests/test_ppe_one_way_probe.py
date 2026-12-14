#!/usr/bin/env python3
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = ROOT / "probes" / "ppe-one-way-probe.sh"
POLICYCTL = ROOT / "files" / "usr" / "sbin" / "npu-policyctl"
KERNEL_PATCH = (
    ROOT.parent
    / "patches"
    / "airoha"
    / "999-01-net-airoha-ppe-policy-probe.patch"
)
DSA_HELPER = (
    ROOT
    / "airoha_policy_dsa.h"
)
MARK = "0x100"
DST = "192.168.199.20"
SPORT = "41000"
DPORT = "42000"
SETTLE = "16"
COUNT = "10000"


class PpeOneWayProbeTest(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tempdir.name)
        self.counter_file = self.root / "policy_probe"
        self.control_file = self.root / "policy_probe.control"
        self.control_backend = self.root / "policy_probe.backend"
        self.helper = self.root / "traffic-helper"
        self.helper_log = self.root / "helper.log"
        self.restore_marker = self.root / "restored"
        self.evidence_file = self.root / "evidence.json"
        self.counter_file.write_text(self._counter())
        self.control_file.touch()

    def tearDown(self):
        self.tempdir.cleanup()

    @staticmethod
    def _counter(**values):
        state = {
            "armed": 1,
            "mark": 256,
            "candidates": 0,
            "bound": 0,
            "tuple_matches": 0,
            "collisions": 0,
            "tuple_mismatch": 0,
            "sink_packets": 100,
            "sink_duplicates": 2,
            "foe_packets": 200,
            "ifc_enabled": 0,
            "rx17_dma": 10,
        }
        state.update(values)
        return "".join(f"{key}={value}\n" for key, value in state.items())

    def _write_executable(self, path, text):
        path.write_text(text)
        path.chmod(0o755)

    def _write_helper(
        self,
        *,
        bind_fails=False,
        measure_fails=False,
        bind_missing=False,
        collision=False,
        tuple_mismatch=False,
        duplicate=False,
        ifc_enabled=False,
        rx17_move=False,
    ):
        if bind_fails:
            bind_action = "exit 7"
        elif collision:
            bind_action = f"cat > '{self.counter_file}' <<'EOF'\n" + self._counter(
                candidates=1, collisions=1
            ) + "EOF"
        elif tuple_mismatch:
            bind_action = f"cat > '{self.counter_file}' <<'EOF'\n" + self._counter(
                candidates=1, tuple_mismatch=1
            ) + "EOF"
        elif bind_missing:
            bind_action = f"cat > '{self.counter_file}' <<'EOF'\n" + self._counter(
                candidates=1
            ) + "EOF"
        else:
            bind_action = f"cat > '{self.counter_file}' <<'EOF'\n" + self._counter(
                candidates=1, bound=1, tuple_matches=1
            ) + "EOF"

        measure_state = self._counter(
            candidates=1,
            bound=1,
            tuple_matches=1,
            sink_packets=100 + int(COUNT) - (1 if duplicate else 0),
            sink_duplicates=3 if duplicate else 2,
            foe_packets=200 + (int(COUNT) - 1 if duplicate else int(COUNT)),
            ifc_enabled=1 if ifc_enabled else 0,
            rx17_dma=11 if rx17_move else 10,
        )
        measure_action = "exit 8" if measure_fails else (
            f"cat > '{self.counter_file}' <<'EOF'\n{measure_state}EOF"
        )
        self._write_executable(
            self.helper,
            f"""#!/bin/sh
printf '%s\\n' "$*" >> '{self.helper_log}'
case "$1" in
bind)
    {bind_action}
    ;;
measure)
    {measure_action}
    ;;
*) exit 9 ;;
esac
""",
        )

    def _restore_helper(self):
        restore = self.root / "restore-helper"
        self._write_executable(
            restore,
            f"""#!/bin/sh
printf '%s\\n' "$*" > '{self.restore_marker}'
""",
        )
        return restore

    def _run(self, *, extra_args=(), environment=None, probe=PROBE):
        env = os.environ.copy()
        env.update({
            "NPU_PPE_COUNTER_FILE": str(self.counter_file),
            "NPU_PPE_SINK_COUNTER_FILE": str(self.counter_file),
            "NPU_PPE_CONTROL_FILE": str(self.control_backend),
            "NPU_PPE_CONTROL_LOG": str(self.control_file),
            "NPU_PPE_TRAFFIC_HELPER": str(self.helper),
            "NPU_PPE_RESTORE_HELPER": str(self._restore_helper()),
            "NPU_PPE_EVIDENCE_FILE": str(self.evidence_file),
            "NPU_PPE_BIND_TIMEOUT": "1",
            "NPU_PPE_POLL_INTERVAL": "0.01",
        })
        if environment:
            env.update(environment)
        return subprocess.run(
            [
                "/bin/sh",
                str(probe),
                "--mark",
                MARK,
                "--dst",
                DST,
                "--proto",
                "tcp",
                "--sport",
                SPORT,
                "--dport",
                DPORT,
                "--settle-count",
                SETTLE,
                "--count",
                COUNT,
                *extra_args,
            ],
            env=env,
            text=True,
            capture_output=True,
        )

    def test_probe_arms_one_mark_then_binds_before_measurement(self):
        self._write_helper()
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)

        commands = self.control_file.read_text().splitlines()
        self.assertEqual(commands.count(f"arm {MARK}"), 1)
        self.assertEqual(commands.count("clear"), 1)
        self.assertEqual(
            self.helper_log.read_text().splitlines(),
            [
                f"bind {MARK} {DST} tcp {SPORT} {DPORT} {SETTLE}",
                f"measure {MARK} {DST} tcp {SPORT} {DPORT} {COUNT}",
            ],
        )
        self.assertEqual(self.restore_marker.read_text().strip(), "ppe-one-way 0x100")

        evidence = json.loads(self.evidence_file.read_text())
        self.assertEqual(evidence["probe"], "ppe-one-way")
        self.assertEqual(evidence["flow"], {
            "mark": MARK,
            "dst": DST,
            "proto": "tcp",
            "sport": int(SPORT),
            "dport": int(DPORT),
        })
        self.assertEqual(evidence["requested_packets"], int(COUNT))
        self.assertEqual(evidence["settle_count"], int(SETTLE))
        self.assertEqual(evidence["delta"]["candidates"], 1)
        self.assertEqual(evidence["delta"]["bound"], 1)
        self.assertEqual(evidence["delta"]["tuple_matches"], 1)
        self.assertEqual(evidence["delta"]["sink_packets"], int(COUNT))
        self.assertEqual(evidence["delta"]["foe_packets"], int(COUNT))
        self.assertEqual(evidence["delta"]["sink_duplicates"], 0)
        self.assertEqual(evidence["delta"]["rx17_dma"], 0)
        self.assertEqual(evidence["ifc_enabled"], 0)
        self.assertEqual(evidence["failures"], [])
        self.assertTrue(evidence["pass"])

    def test_missing_bind_fails_without_measurement_and_restores(self):
        self._write_helper(bind_missing=True)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        evidence = json.loads(self.evidence_file.read_text())
        self.assertIn("bind_missing", evidence["failures"])
        self.assertFalse(evidence["pass"])
        self.assertNotIn("measure ", self.helper_log.read_text())
        self.assertTrue(self.restore_marker.exists())
        self.assertIn("clear", self.control_file.read_text().splitlines())

    def test_poll_interval_is_configurable_for_busybox_sleep(self):
        self._write_helper(bind_missing=True)
        sleep = self.root / "sleep"
        sleep_log = self.root / "sleep.log"
        self._write_executable(sleep, f"""#!/bin/sh
printf '%s\\n' "$1" >> '{sleep_log}'
case "$1" in
    *.*) exit 1 ;;
esac
""")

        env = os.environ.copy()
        env["PATH"] = f"{self.root}:{env['PATH']}"
        result = self._run(
            environment={
                "PATH": env["PATH"],
                "NPU_PPE_BIND_TIMEOUT": "2",
                "NPU_PPE_POLL_INTERVAL": "1",
            }
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(sleep_log.read_text().splitlines(), ["1"])

    def test_single_line_space_separated_counters_are_supported(self):
        self.counter_file.write_text(" ".join(self._counter().splitlines()) + "\n")
        self._write_helper(bind_fails=True)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        evidence = json.loads(self.evidence_file.read_text())
        self.assertNotIn("counter_snapshot_before_failed", evidence["failures"])
        self.assertIn("bind_helper_failed", evidence["failures"])

    def test_control_commands_truncate_the_debugfs_file(self):
        self._write_helper()
        backend = self.root / "control-backend"
        command_log = self.root / "control-commands"
        backend.write_text("stale\n")
        result = self._run(environment={
            "NPU_PPE_CONTROL_FILE": str(backend),
            "NPU_PPE_CONTROL_LOG": str(command_log),
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(backend.read_text(), "clear\n")
        self.assertEqual(
            command_log.read_text().splitlines(),
            ["arm 0x100", "clear"],
        )

    def test_collision_or_tuple_mismatch_fails(self):
        for flag, reason in ((True, "collision"), (False, "tuple_mismatch")):
            with self.subTest(reason=reason):
                self.counter_file.write_text(self._counter())
                self.control_file.write_text("")
                self.helper_log.unlink(missing_ok=True)
                self.restore_marker.unlink(missing_ok=True)
                self._write_helper(**{flag and "collision" or "tuple_mismatch": True})
                result = self._run()
                self.assertNotEqual(result.returncode, 0)
                evidence = json.loads(self.evidence_file.read_text())
                self.assertIn(reason, evidence["failures"])
                self.assertTrue(self.restore_marker.exists())

    def test_traffic_helper_failure_still_clears_and_restores(self):
        for stage in ("bind", "measure"):
            with self.subTest(stage=stage):
                self.counter_file.write_text(self._counter())
                self.control_file.write_text("")
                self.helper_log.unlink(missing_ok=True)
                self.restore_marker.unlink(missing_ok=True)
                self._write_helper(
                    bind_fails=stage == "bind",
                    measure_fails=stage == "measure",
                )
                result = self._run()
                self.assertNotEqual(result.returncode, 0)
                evidence = json.loads(self.evidence_file.read_text())
                self.assertTrue(any("helper_failed" in x for x in evidence["failures"]))
                self.assertTrue(self.restore_marker.exists())
                self.assertIn("clear", self.control_file.read_text().splitlines())

    def test_measurement_rejects_duplicate_ifc_or_rx17_movement(self):
        cases = (
            ({"duplicate": True}, "duplicate"),
            ({"ifc_enabled": True}, "ifc_enabled"),
            ({"rx17_move": True}, "rx17_movement"),
        )
        for flags, reason in cases:
            with self.subTest(reason=reason):
                self.counter_file.write_text(self._counter())
                self.control_file.write_text("")
                self.helper_log.unlink(missing_ok=True)
                self.restore_marker.unlink(missing_ok=True)
                self._write_helper(**flags)
                result = self._run()
                self.assertNotEqual(result.returncode, 0)
                evidence = json.loads(self.evidence_file.read_text())
                self.assertIn(reason, evidence["failures"])
                self.assertIn("clear", self.control_file.read_text().splitlines())

    def test_clear_failure_is_reported_but_restore_helper_still_runs(self):
        self._write_helper()
        result = self._run(environment={"NPU_PPE_CONTROL_FILE": str(self.root)})
        self.assertNotEqual(result.returncode, 0)
        evidence = json.loads(self.evidence_file.read_text())
        self.assertIn("restore_failed", evidence["failures"])
        self.assertTrue(self.restore_marker.exists())

    def test_missing_external_sink_counter_never_passes(self):
        self._write_helper()
        result = self._run(environment={
            "NPU_PPE_SINK_COUNTER_FILE": str(self.root / "missing-sink"),
        })
        self.assertNotEqual(result.returncode, 0)
        evidence = json.loads(self.evidence_file.read_text())
        self.assertIn("counter_snapshot_before_failed", evidence["failures"])
        self.assertFalse(evidence["pass"])

    def test_policyctl_selects_the_one_way_probe(self):
        fake_probe = self.root / "fake-one-way-probe"
        args_log = self.root / "probe.args"
        self._write_executable(
            fake_probe,
            f"""#!/bin/sh
printf '%s\\n' "$*" > '{args_log}'
""",
        )
        env = os.environ.copy()
        env["NPU_PPE_ONE_WAY_PROBE"] = str(fake_probe)
        result = subprocess.run(
            [
                "/bin/sh", str(POLICYCTL), "probe", "ppe-one-way",
                "--mark", "0x100", "--dst", "192.168.199.20",
                "--proto", "udp", "--sport", "1", "--dport", "2",
                "--settle-count", "8", "--count", "10000",
            ],
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            args_log.read_text().strip(),
            "--mark 0x100 --dst 192.168.199.20 --proto udp "
            "--sport 1 --dport 2 --settle-count 8 --count 10000",
        )


class PpeOneWayKernelContractTest(unittest.TestCase):
    def test_mtk_dsa_tag_resolves_port_three_to_lan4(self):
        self.assertTrue(DSA_HELPER.is_file(), f"missing {DSA_HELPER}")
        with tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        ) as output:
            output = pathlib.Path(output)
            harness = output / "dsa-tag-test.c"
            binary = output / "dsa-tag-test"
            harness.write_text(
                """#include <stdio.h>
#include "airoha_policy_dsa.h"

int main(void)
{
        static const char *const user_ports[] = {
                "lan1", "lan2", "lan3", "lan4",
        };
        unsigned int port;

        if (!airoha_policy_dsa_tag_parse(0x0008U, &port) || port != 3U)
                return 1;
        if (!airoha_policy_dsa_tag_parse(0x0108U, &port) || port != 3U)
                return 2;
        if (airoha_policy_dsa_tag_parse(0x0000U, &port))
                return 3;
        if (airoha_policy_dsa_tag_parse(0x000cU, &port))
                return 4;
        if (airoha_policy_dsa_tag_parse(0x0040U, &port))
                return 5;

        printf("ok %s\\n", user_ports[port]);
        return 0;
}
"""
            )
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                    "-I" + str(DSA_HELPER.parent), str(harness), "-o", str(binary),
                ],
                check=True,
            )
            result = subprocess.run(
                [str(binary)], text=True, capture_output=True, check=True
            )
            self.assertEqual(result.stdout.strip(), "ok lan4")

    def test_probe_gate_is_disarmed_and_allocates_before_arming(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn('debugfs_create_file("policy_probe", 0600', patch)
        self.assertIn("bool armed;", patch)
        self.assertIn("candidate = kzalloc(sizeof(*candidate), GFP_KERNEL);", patch)
        self.assertLess(
            patch.index("candidate = kzalloc(sizeof(*candidate), GFP_KERNEL);"),
            patch.index("policy_probe.armed = true;"),
        )
        self.assertIn('strcmp(text, "clear")', patch)
        self.assertIn("policy_probe.armed = false;", patch)

    def test_arm_initializes_ppe_hardware_before_registering_candidate(self):
        patch = KERNEL_PATCH.read_text()
        arm = patch[
            patch.rindex("+int airoha_ppe_policy_probe_arm("):
            patch.rindex("+void airoha_ppe_policy_probe_clear(")
        ]
        self.assertIn("airoha_ppe_offload_setup(ppe->eth)", arm)
        self.assertIn("mutex_lock(&flow_offload_mutex);", arm)

    def test_xmit_hook_is_exact_mark_gated_and_preserves_slow_path(self):
        patch = KERNEL_PATCH.read_text()
        added = "\n".join(
            line[1:] for line in patch.splitlines() if line.startswith("+")
        )
        normalized = re.sub(r"\s+", " ", added)
        self.assertIn(
            "airoha_ppe_policy_probe_xmit(struct airoha_eth *eth, "
            "struct sk_buff *skb, struct net_device *conduit, "
            "unsigned int dsa_tag)",
            normalized,
        )
        self.assertIn("airoha_policy_dsa_tag_parse(dsa_tag, &dsa_port)", added)
        self.assertIn(
            "airoha_ppe_policy_probe_dsa_user(conduit, dsa_port)", added
        )
        self.assertIn(
            "airoha_ppe_foe_entry_prepare(eth, &candidate->data, egress", added
        )
        self.assertNotIn(
            "airoha_ppe_foe_entry_prepare(eth, &candidate->data, conduit", added
        )
        self.assertIn("if (!READ_ONCE(ppe->policy_probe.armed) ||", patch)
        self.assertIn("skb->mark != READ_ONCE(ppe->policy_probe.mark)", patch)
        self.assertNotIn("skb_mac_header_was_set", added)
        self.assertIn(
            "skb_header_pointer(skb, 0, sizeof(*eth_hdr), &eth_buf)",
            added,
        )
        tag_index = patch.index("if (airoha_get_dsa_tag(skb, owner_netdev, &tag))")
        self.assertIn("goto error_unlock;", patch[tag_index:tag_index + 100])
        self.assertGreater(
            patch.index("airoha_ppe_policy_probe_xmit(dev->eth", tag_index),
            tag_index,
        )
        self.assertIn(
            "airoha_ppe_policy_probe_xmit(dev->eth, skb, owner_netdev, tag);",
            normalized,
        )
        self.assertIn("ip_is_fragment(iph)", patch)
        self.assertIn("iph->protocol != IPPROTO_TCP", patch)
        self.assertIn("iph->protocol != IPPROTO_UDP", patch)
        self.assertIn("if (!ctrl && !pon)", patch)
        self.assertNotIn("kfree_skb", patch)

    def test_candidate_uses_identical_ipv4_hnapt_tuple_and_arbitration(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn("PPE_PKT_TYPE_IPV4_HNAPT", patch)
        self.assertIn(
            "airoha_ppe_foe_entry_set_ipv4_tuple(&candidate->data, &data, false)",
            patch,
        )
        self.assertIn(
            "airoha_ppe_foe_entry_set_ipv4_tuple(&candidate->data, &data, true)",
            patch,
        )
        self.assertIn("candidate->data.ipv4.new_tuple", patch)
        self.assertIn("candidate->data.ipv4.orig_tuple", patch)
        self.assertIn("airoha_ppe_foe_flow_commit_entry(ppe, candidate)", patch)
        self.assertNotIn("airoha_ppe_foe_commit_entry(ppe, &candidate->data", patch)
        normalized = re.sub(r"\s+", " ", patch)
        self.assertIn("&probe_candidate->data", normalized)
        self.assertIn("candidate_hash = hash", normalized)
        self.assertIn(
            "airoha_ppe_foe_commit_entry(ppe, &probe_candidate->data",
            normalized,
        )
        self.assertIn("memcmp(&hwe->ipv4.orig_tuple", normalized)

    def test_xmit_never_nests_probe_lock_under_ppe_lock(self):
        patch = KERNEL_PATCH.read_text()
        body = patch[
            patch.rindex("+int airoha_ppe_policy_probe_xmit("):
            patch.rindex("+void airoha_ppe_policy_probe_status(")
        ]
        commit_pos = body.index("airoha_ppe_foe_flow_commit_entry(ppe, candidate)")
        unlock_pos = body.rfind("spin_unlock_bh(&ppe->policy_probe.lock);",
                                0, commit_pos)
        self.assertGreaterEqual(unlock_pos, 0)
        self.assertNotIn("spin_lock_bh(&ppe->policy_probe.lock);",
                         body[unlock_pos:commit_pos])
        self.assertIn("policy_probe.busy = true;", body[:commit_pos])
        self.assertIn("policy_probe.busy = false;", body[commit_pos:])
        clear_body = patch[
            patch.rindex("+void airoha_ppe_policy_probe_clear("):
            patch.rindex("+int airoha_ppe_policy_probe_xmit(")
        ]
        self.assertIn("for (;;) {", clear_body)
        self.assertIn("if (!READ_ONCE(ppe->policy_probe.busy))", clear_body)
        self.assertIn("cond_resched();", clear_body)

    def test_registered_candidate_is_checked_on_next_ppe_miss(self):
        patch = KERNEL_PATCH.read_text()
        added = "\n".join(
            line[1:] for line in patch.splitlines() if line.startswith("+")
        )
        self.assertIn("READ_ONCE(eth->ppe->policy_probe.registered)", added)
        self.assertIn("!READ_ONCE(ppe->policy_probe.bound)", added)

    def test_status_exposes_required_hardware_counters(self):
        patch = KERNEL_PATCH.read_text()
        for key in (
            "armed=%u",
            "candidates=%u",
            "bound=%u",
            "tuple_matches=%u",
            "collisions=%u",
            "tuple_mismatch=%u",
            "ifc_enabled=%u",
            "rx17_dma=%u",
            "foe_packets=%llu",
            "failure_stage=%u",
            "check_calls=%u",
            "hash_invalid=%u",
            "insert_calls=%u",
            "commit_error=%d",
        ):
            self.assertIn(key, patch)
        self.assertIn("REG_FE_CSR_IFC_CFG", patch)
        self.assertIn("REG_RX_DMA_IDX(AIROHA_NPU_TUNNEL_RX_RING)", patch)
        self.assertIn("(u32)FIELD_GET(FE_IFC_EN_MASK, ifc_cfg)", patch)
        self.assertIn(
            "(u32)FIELD_GET(RX_RING_DMA_IDX_MASK, rx17_dma)", patch
        )

    def test_apply_and_package_stage_the_patch_and_probe(self):
        apply_script = (ROOT.parent / "apply-customizations.sh").read_text()
        package = (ROOT / "Makefile").read_text()
        self.assertIn("999-01-net-airoha-ppe-policy-probe.patch", apply_script)
        self.assertIn("NPU_PPE_POLICY_PROBE_PATCH_SRC", apply_script)
        self.assertIn("NPU_PPE_POLICY_DSA_SRC", apply_script)
        self.assertIn("NPU_PPE_POLICY_DSA_DST", apply_script)
        self.assertIn(
            'cp -f "$NPU_PPE_POLICY_DSA_SRC" "$NPU_PPE_POLICY_DSA_DST"',
            apply_script,
        )
        self.assertIn('[ -f "$NPU_PPE_POLICY_DSA_DST" ]', apply_script)
        self.assertIn("./probes/ppe-one-way-probe.sh", package)
        self.assertIn("/usr/libexec/npu-policy/ppe-one-way-probe.sh", package)


if __name__ == "__main__":
    unittest.main()
