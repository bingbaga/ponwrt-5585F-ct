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


class NetlinkCliTest(unittest.TestCase):
    def test_kernel_capture_contract_accepts_full_ipv4_cidr(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn(".len = AIROHA_NPU_POLICY_CIDR_TEXT_MAX - 1", patch)
        self.assertIn("airoha_policy_parse_capture", patch)
        self.assertIn("range->start < capture_start", patch)

    def test_kernel_copies_destination_ranges_without_a_source_list(self):
        patch = KERNEL_PATCH.read_text()
        self.assertIn("else if (list_mode && !src_count && dst_count)", patch)
        self.assertIn("memcpy(next->ranges, dst_input", patch)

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


if __name__ == "__main__":
    unittest.main()
