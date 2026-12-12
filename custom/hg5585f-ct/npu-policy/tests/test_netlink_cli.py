#!/usr/bin/env python3
import os
import pathlib
import re
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "npu-policy-netlink.c"
CN_FIXTURE = ROOT / "tests" / "fixtures" / "cn-2026-12-11.txt"
KERNEL_PATCH = (
    ROOT.parent
    / "patches"
    / "airoha"
    / "998-93-net-airoha-npu-policy-netlink.patch"
)
TUNNEL_PATCH = (
    ROOT.parent
    / "patches"
    / "airoha"
    / "998-92-net-airoha-npu-tunnel-ctrl.patch"
)
PPE_PROBE_PATCH = (
    ROOT.parent
    / "patches"
    / "airoha"
    / "998-96-net-airoha-npu-ppe-probe.patch"
)
PPE_CAPS_PATCH = (
    ROOT.parent
    / "patches"
    / "airoha"
    / "998-95-net-airoha-npu-ppe-direct-caps.patch"
)
PPE_PROBE_ARM_PATCH = (
    ROOT.parent
    / "patches"
    / "airoha"
    / "998-97-net-airoha-npu-ppe-probe-arm.patch"
)
PPE_STATUS_PATCH = (
    ROOT.parent
    / "patches"
    / "airoha"
    / "998-98-net-airoha-npu-ppe-status.patch"
)
PPE_POLICY_PROBE_PATCH = (
    ROOT.parent
    / "patches"
    / "airoha"
    / "999-01-net-airoha-ppe-policy-probe.patch"
)


class NetlinkCliTest(unittest.TestCase):
    def test_customization_stages_all_v8_kernel_patches_and_probe_tools(self):
        script = (ROOT.parent / "apply-customizations.sh").read_text()
        for patch in (
            "998-95-net-airoha-npu-ppe-direct-caps.patch",
            "998-96-net-airoha-npu-ppe-probe.patch",
            "998-97-net-airoha-npu-ppe-probe-arm.patch",
            "998-98-net-airoha-npu-ppe-status.patch",
        ):
            self.assertIn(patch, script)
        self.assertIn('cp -a "$NPU_POLICY_PACKAGE_SRC/probes"', script)

    def test_kernel_status_exposes_ppe_capabilities_and_counters(self):
        patch = PPE_STATUS_PATCH.read_text()
        self.assertIn(
            "ppe_ready=%u ppe_inject_verified=%u ppe_foe_first_verified=%u",
            patch,
        )
        self.assertIn("ppe_direct_ok", patch)
        self.assertIn("linux_direct_fallback", patch)
    def test_armed_ppe_probe_publishes_action_zero_handoff_metadata(self):
        patch = PPE_PROBE_ARM_PATCH.read_text()
        self.assertIn("if (t->ppe_probe.armed", patch)
        self.assertIn("next->actions[0].flags", patch)
        self.assertIn("TUN3_POLICY_ACTION_PPE_LOOKUP", patch)
        self.assertIn("next->actions[0].tx_msg1", patch)
        self.assertIn("airoha_npu_tunnel_schedule_sync(t)", patch)
        self.assertIn("t->policy.actions[0]", patch)

    def test_kernel_publishes_verified_caps_and_validates_direct_mode(self):
        patch = PPE_CAPS_PATCH.read_text()
        self.assertIn("TUN3_SHM_ABI_VER        8U", patch)
        self.assertIn("AIROHA_NPU_POLICY_FAMILY_VERSION 5", patch)
        self.assertIn('0x4e503850U /* "NP8P" */', patch)
        self.assertIn("tun_u32 direct_mode;", patch)
        self.assertIn("AIROHA_NPU_PPE_INJECT_VERIFIED\t0U", patch)
        self.assertIn("AIROHA_NPU_PPE_FOE_FIRST_VERIFIED\t0U", patch)
        self.assertIn("airoha_ppe_npu_policy_caps(struct airoha_eth *eth)", patch)
        self.assertIn("TUN3_F_PPE_RUNTIME_READY", patch)
        self.assertIn("&shm->ctrl_flags", patch)
        self.assertIn("AIROHA_NPU_PPE_DEFAULT_CPU_PORT", patch)
        self.assertIn("rule->direct_mode = source->direct_mode", patch)
        self.assertIn("source->action_id && source->direct_mode", patch)
        self.assertIn("tun_u32 ppe_direct_ok;", patch)
        self.assertIn("tun_u32 linux_direct_fallback;", patch)

    def test_ppe_probe_is_debugfs_gated_and_disabled_by_default(self):
        patch = PPE_PROBE_PATCH.read_text()
        self.assertIn('debugfs_create_file("ppe_probe", 0600', patch)
        self.assertIn(r'"enabled=%u armed=%u ppe=%u\n"', patch)
        self.assertIn("FE_PSE_PORT_PPE1", patch)
        self.assertIn("FE_PSE_PORT_PPE2", patch)
        self.assertIn("REG_PPE_DFT_CPORT", patch)
        self.assertIn('strcmp(text, "clear")', patch)
        self.assertIn("t->ppe_probe.armed = false", patch)

    def test_kernel_capture_contract_accepts_full_ipv4_cidr(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn("AIROHA_NPU_POLICY_CIDR_TEXT_MAX", patch)
        self.assertIn("airoha_policy_parse_capture_text", patch)
        self.assertIn("next->capture_net", patch)

    def test_kernel_accepts_shared_list_references(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn("TUN3_MAX_POLICY_LISTS", patch)
        self.assertIn("src_list_id", patch)
        self.assertIn("dst_list_id", patch)

    def test_kernel_invalidates_only_dependent_rule_suffix(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn("!memcmp(&t->policy.ranges", patch)
        self.assertIn("next->lists[i].generation = next->epoch", patch)
        self.assertIn("!airoha_policy_rule_equal(&next->rules[i], next", patch)
        self.assertIn("changed ? next->epoch :", patch)
        self.assertIn("t->policy.rules[i].prefix_epoch", patch)
        self.assertIn("next->rules[i].prefix_epoch = prefix_epoch", patch)

    def test_kernel_policy_epoch_survives_clear_and_reapply(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn(
            "next->epoch = t->policy.epoch ? t->policy.epoch + 1U : 1U;",
            patch,
        )
        self.assertIn("u32 next_epoch;", patch)
        self.assertIn("next_epoch = t->policy.epoch + 1U;", patch)
        self.assertIn("t->policy.epoch = next_epoch;", patch)

    def test_kernel_rule_prefix_epoch_never_regresses(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn(
            "prefix_epoch = max(prefix_epoch, changed ? next->epoch :",
            patch,
        )
        self.assertNotIn("else if (!prefix_epoch)", patch)

    def test_kernel_accepts_rules_without_shared_lists(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn(
            "wire->list_count > TUN3_MAX_POLICY_LISTS",
            patch,
        )
        self.assertNotIn("!wire->list_count ||", patch)

    def test_kernel_patch_hunks_match_declared_line_counts(self):
        current = None
        for line_number, line in enumerate(KERNEL_PATCH.read_text().splitlines(), 1):
            match = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if match:
                if current:
                    self.assertEqual(
                        (current[0], current[1]),
                        (current[2], current[3]),
                        f"hunk ending before line {line_number} has mismatched counts",
                    )
                current = [
                    int(match.group(2) or 1),
                    int(match.group(4) or 1),
                    0,
                    0,
                ]
                continue
            if not current:
                continue
            if line.startswith("--- ") or line.startswith("+++ "):
                continue
            if line.startswith("-"):
                current[2] += 1
            elif line.startswith("+"):
                current[3] += 1
            elif line.startswith(" ") or line == "":
                current[2] += 1
                current[3] += 1
            elif line.startswith("\\"):
                continue
            elif current[2] == current[0] and current[3] == current[1]:
                current = None
        if current:
            self.assertEqual(
                (current[0], current[1]),
                (current[2], current[3]),
                "final patch hunk has mismatched counts",
            )

    def test_ppe_policy_probe_patch_hunks_match_declared_line_counts(self):
        current = None
        for line_number, line in enumerate(PPE_POLICY_PROBE_PATCH.read_text().splitlines(), 1):
            match = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if match:
                if current:
                    self.assertEqual(
                        (current[0], current[1]),
                        (current[2], current[3]),
                        f"hunk ending before line {line_number} has mismatched counts",
                    )
                current = [
                    int(match.group(2) or 1),
                    int(match.group(4) or 1),
                    0,
                    0,
                ]
                continue
            if not current:
                continue
            if line.startswith("--- ") or line.startswith("+++ "):
                continue
            if line.startswith("-"):
                current[2] += 1
            elif line.startswith("+"):
                current[3] += 1
            elif line.startswith(" ") or line == "":
                current[2] += 1
                current[3] += 1
            elif line.startswith("\\"):
                continue
            elif current[2] == current[0] and current[3] == current[1]:
                current = None
        if current:
            self.assertEqual(
                (current[0], current[1]),
                (current[2], current[3]),
                "final patch hunk has mismatched counts",
            )

    def test_kernel_patch_hunks_have_valid_prefixes_and_new_positions(self):
        hunk_header = re.compile(
            r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@"
        )
        for patch in (
            TUNNEL_PATCH,
            KERNEL_PATCH,
            PPE_PROBE_PATCH,
            PPE_CAPS_PATCH,
            PPE_PROBE_ARM_PATCH,
            PPE_STATUS_PATCH,
            PPE_POLICY_PROBE_PATCH,
        ):
            lines = patch.read_text().splitlines()
            index = 0
            delta = 0
            while index < len(lines):
                line = lines[index]
                if line.startswith("--- "):
                    delta = 0
                match = hunk_header.match(line)
                if not match:
                    index += 1
                    continue
                old_start = int(match.group(1))
                old_count = int(match.group(2) or 1)
                declared_new_start = int(match.group(3))
                declared_new_count = int(match.group(4) or 1)
                cursor = index + 1
                actual_old = 0
                actual_new = 0
                while cursor < len(lines) and not lines[cursor].startswith("@@ "):
                    hunk_line = lines[cursor]
                    if hunk_line.startswith("--- "):
                        break
                    self.assertTrue(
                        hunk_line == "" or hunk_line.startswith((" ", "+", "-", "\\")),
                        f"{patch.name}:{cursor + 1} has no unified-diff prefix",
                    )
                    if hunk_line.startswith("\\"):
                        pass
                    elif hunk_line.startswith("-"):
                        actual_old += 1
                    elif hunk_line.startswith("+"):
                        actual_new += 1
                    else:
                        actual_old += 1
                        actual_new += 1
                    cursor += 1
                expected_new_start = old_start + delta
                if old_start == 0 and actual_new:
                    expected_new_start = 1
                self.assertEqual(
                    (old_count, declared_new_start, declared_new_count),
                    (actual_old, expected_new_start, actual_new),
                    f"{patch.name}:{index + 1} has an inconsistent hunk header",
                )
                delta += actual_new - actual_old
                index = cursor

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

    def test_range_compiler_self_test_passes(self):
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
                [str(binary), "range-self-test"],
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_range_file_compiler_reports_normalized_count(self):
        with tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        ) as output:
            output = pathlib.Path(output)
            binary = output / "npu-policy-netlink"
            fixture = output / "ranges.txt"
            fixture.write_text(
                "# comment\n"
                "192.168.0.0/17\n"
                "192.168.128.0/17\n"
                "203.0.113.0/24\n"
                "200.0.0.0/7\n"
                "2001:db8::/32\n"
            )
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                    "-I" + str(ROOT), str(SOURCE), "-o", str(binary),
                ],
                check=True,
            )
            result = subprocess.run(
                [str(binary), "range-stats", str(fixture)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "ranges=4 max=4096")

    def test_current_cn_fixture_compiles_to_2807_ranges(self):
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
                [str(binary), "range-stats", str(CN_FIXTURE)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "ranges=2807 max=4096")

    def test_multi_rule_snapshot_compiler(self):
        with tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        ) as output:
            output = pathlib.Path(output)
            binary = output / "npu-policy-netlink"
            list0 = output / "list0.txt"
            list1 = output / "list1.txt"
            snapshot = output / "snapshot.txt"
            list0.write_text("192.168.0.0/17\n192.168.128.0/17\n")
            list1.write_text("192.168.199.0/24\n192.168.200.0/24\n")
            snapshot.write_text(
                "capture 0.0.0.0/0\n"
                "action 1 256 192.168.99.254 br-lan\n"
                f"list lan {list0}\n"
                f"list targets {list1}\n"
                "rule 0 1 br-lan lan 0 targets 1 17 20000 30000 1 0\n"
                "rule 1 0 br-lan lan 0 targets 0 0 0 65535 1 0\n"
            )
            subprocess.run(
                ["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                 "-I" + str(ROOT), str(SOURCE), "-o", str(binary)],
                check=True,
            )
            result = subprocess.run(
                [str(binary), "snapshot-stats", str(snapshot)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "rules=2 actions=2 lists=2 ranges=2")

    def test_snapshot_rejects_route_rule_with_direct_mode(self):
        with tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        ) as output:
            output = pathlib.Path(output)
            binary = output / "npu-policy-netlink"
            snapshot = output / "snapshot.txt"
            snapshot.write_text(
                "capture 0.0.0.0/0\n"
                "action 1 256 192.168.99.254 br-lan\n"
                "rule 0 1 br-lan - 0 - 0 0 0 65535 1 1\n"
            )
            subprocess.run(
                ["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                 "-I" + str(ROOT), str(SOURCE), "-o", str(binary)],
                check=True,
            )
            result = subprocess.run(
                [str(binary), "snapshot-stats", str(snapshot)],
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("direct mode", result.stderr)


if __name__ == "__main__":
    unittest.main()
