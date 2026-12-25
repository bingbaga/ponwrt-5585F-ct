#!/usr/bin/env python3
"""Contract tests for the two-core NPU audit port."""

from __future__ import annotations

import json
import re
import subprocess
import shutil
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[4]
AUDIT_ROOT = Path(__file__).resolve().parents[2]
PATCH_ROOT = AUDIT_ROOT / "patches/airoha"
FIRMWARE_ROOT = AUDIT_ROOT / "npu-fw/audit"
PACKAGE_ROOT = AUDIT_ROOT / "airoha-npu-audit"
LUCI_ROOT = AUDIT_ROOT / "luci-app-airoha-npu"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def validate_hunks(path: Path) -> None:
    """Require explicit hunk ranges and verify both sides of every hunk."""
    lines = read(path).splitlines()
    hunks = 0
    index = 0
    while index < len(lines):
        match = re.match(r"^@@ -(\d+),(\d+) \+(\d+),(\d+) @@", lines[index])
        if not match:
            index += 1
            continue
        hunks += 1
        old_expected, new_expected = map(int, match.groups()[1::2])
        old_count = new_count = 0
        index += 1
        while index < len(lines) and not lines[index].startswith("@@ "):
            line = lines[index]
            if line.startswith("+") and not line.startswith("+++"):
                new_count += 1
            elif line.startswith("-") and not line.startswith("---"):
                old_count += 1
            elif line.startswith(" "):
                old_count += 1
                new_count += 1
            elif line.startswith("\\"):
                pass
            elif line.startswith("diff --git ") or line.startswith("From:") or line.startswith("---"):
                break
            index += 1
            continue
        assert old_count == old_expected, (
            f"{path.name}: hunk {hunks} old count {old_count} != {old_expected}"
        )
        assert new_count == new_expected, (
            f"{path.name}: hunk {hunks} new count {new_count} != {new_expected}"
        )
    assert hunks, f"{path.name}: no unified diff hunks"


class KernelPatchContractTest(unittest.TestCase):
    def test_shared_ring_word_is_published_in_one_io_write(self) -> None:
        patch = PATCH_ROOT / "999-09-net-airoha-npu-shm-word-write.patch"
        self.assertIn(patch.name, read(AUDIT_ROOT / "apply-customizations.sh"))
        validate_hunks(patch)
        text = read(patch)
        self.assertIn("offset == NPU_AUX_SHM_OFFSET", text)
        self.assertIn("IS_ALIGNED(*position, sizeof(u32))", text)
        self.assertIn("count == sizeof(u32)", text)
        self.assertLess(text.index("__iowrite32_copy("), text.index("dma_wmb();"))

    def test_rx16_slice_is_bounded_below_core6_tunnel_payload(self) -> None:
        patch = PATCH_ROOT / "999-03-net-airoha-npu-exclusive-rx16.patch"
        text = read(patch)
        self.assertIn("AIROHA_NPU_AUDIT_RX16_SIZE\t0xd0000", text)
        self.assertIn("0x84700000", text)
        self.assertIn("Core 6", text)
        self.assertIn("64 KiB", text)
        self.assertLess(0xD0000, 0x700000 - 0x620000)
        self.assertEqual(0x620000 + 0xD0000, 0x6F0000)
        self.assertEqual(0x700000 - (0x620000 + 0xD0000), 0x10000)
        self.assertNotIn("AIROHA_NPU_AUDIT_RX16_SIZE\tSZ_1M", text)
        validate_hunks(patch)

    def test_rx16_ownership_is_only_released_when_queues_are_freed(self) -> None:
        patch = PATCH_ROOT / "999-03-net-airoha-npu-exclusive-rx16.patch"
        eth_c = read(patch).split("diff --git a/drivers/net/ethernet/airoha/airoha_eth.c")[1]
        eth_c = eth_c.split("diff --git ")[0]
        hunks = re.split(r"(?m)^(?=@@ )", eth_c)[1:]
        releasing = [h for h in hunks if "qdma->npu_rx16_owned = false;" in h]
        self.assertEqual(len(releasing), 1)
        # Anchored next to the tunnel ring release inside the queue teardown.
        self.assertIn("qdma->npu_tunnel_rx17_owned = false;", releasing[0])
        hw_init = [h for h in hunks if "airoha_qdma_hw_init" in h.splitlines()[0]]
        self.assertEqual(len(hw_init), 1)
        self.assertIn("RX16_DONE_INT_MASK", hw_init[0])
        self.assertNotIn("npu_rx16_owned = false;", hw_init[0])
        validate_hunks(patch)

    def test_dpi_patch_reconciles_lock_flow_type_and_hunk_counts(self) -> None:
        patch = PATCH_ROOT / "999-04-net-airoha-ppe-audit-dpi-mark.patch"
        text = read(patch)
        for marker in (
            "airoha_ppe_foe_get_entry_locked",
            "airoha_ppe_foe_commit_sram_entry",
            "AIROHA_FOE_DPI",
            "FLOW_TYPE_L4_POLICY",
            "struct airoha_npu_sram_lock",
            "airoha_ppe_should_mark_dpi",
        ):
            self.assertIn(marker, text)
        validate_hunks(patch)

    def test_sram_lock_is_gated_by_audit_sync(self) -> None:
        patch = PATCH_ROOT / "999-05-net-airoha-ppe-audit-lock-gate.patch"
        text = read(patch)
        lock = text[
            text.index("airoha_ppe_sram_npu_lock"):
            text.index("airoha_ppe_set_audit_dpi_mode")
        ]
        self.assertIn("!READ_ONCE(ppe->audit_sram_sync)", lock)
        self.assertIn("!READ_ONCE(ppe->eth->qdma[0].npu_rx16_owned)", lock)
        validate_hunks(patch)

    def test_disable_clears_sync_after_dpi_cleanup(self) -> None:
        patch = PATCH_ROOT / "999-05-net-airoha-ppe-audit-lock-gate.patch"
        text = read(patch)
        disable = text[
            text.index("int airoha_ppe_set_audit_dpi_mode"):
            text.index("diff --git a/drivers/net/ethernet/airoha/airoha_ppe_debugfs.c")
        ]
        self.assertIn("WRITE_ONCE(ppe->audit_sram_sync, false)", disable)
        self.assertLess(
            disable.index("ppe->audit_qsel_saved = false;"),
            disable.index("WRITE_ONCE(ppe->audit_sram_sync, false)"),
        )
        dpi_patch = read(PATCH_ROOT / "999-04-net-airoha-ppe-audit-dpi-mark.patch")
        self.assertLess(
            dpi_patch.index("airoha_ppe_clear_all_dpi(ppe)"),
            dpi_patch.index("if (ppe->audit_qsel_saved)"),
        )
        validate_hunks(patch)

    def test_policy_status_reports_audit_lock_state(self) -> None:
        patch = PATCH_ROOT / "999-05-net-airoha-ppe-audit-lock-gate.patch"
        text = read(patch)
        self.assertIn('audit_dpi_mode=%u\\n', text)
        self.assertIn('audit_sram_sync=%u\\n', text)
        self.assertIn("READ_ONCE(ppe->audit_dpi_mode)", text)
        self.assertIn("READ_ONCE(ppe->audit_sram_sync)", text)
        validate_hunks(patch)

    def test_cpu_punts_of_dpi_entries_are_bounded(self) -> None:
        patch = PATCH_ROOT / "999-06-net-airoha-ppe-audit-dpi-punt-bound.patch"
        text = read(patch)
        punt = text[
            text.index("void airoha_ppe_audit_dpi_punt"):
            text.index("static void airoha_ppe_foe_remove_flow(")
        ]
        # Only flows the kernel marked are handled, the hash is bounded, and
        # the per-flow budget is checked before the mark is cleared.
        self.assertIn("hash >= airoha_ppe_get_total_num_entries(ppe)", punt)
        self.assertIn("airoha_ppe_should_mark_dpi(ppe, &e->data)", punt)
        self.assertLess(
            punt.index("if (++e->audit_dpi_punts < limit)"),
            punt.index("false, false, 0);"),
        )
        self.assertIn("atomic_inc(&ppe->audit_dpi_sw_clears);", punt)
        # A cleared mark must not come back on a later commit of the flow.
        self.assertIn("dpi_punts < punt_limit", text)
        self.assertIn("true, e->audit_dpi_punts);", text)
        # The RX hook runs only while the audit mark path is enabled.
        rx = text[
            text.index("hash = FIELD_GET(AIROHA_RXD4_FOE_ENTRY, msg1);"):
            text.index("reason = FIELD_GET(AIROHA_RXD4_PPE_CPU_REASON, msg1);")
        ]
        self.assertIn("READ_ONCE(eth->ppe->audit_dpi_punt_limit)", rx)
        self.assertIn("READ_ONCE(eth->ppe->audit_sram_sync)", rx)
        self.assertIn("airoha_ppe_audit_dpi_punt(&eth->ppe->dev, hash)", rx)
        self.assertIn('"audit_dpi_sw_clears=%u\\n"', text)
        self.assertIn('debugfs_create_file("audit_dpi_punt_limit"', text)
        validate_hunks(patch)

    def test_wifi_learned_flows_are_not_dpi_marked(self) -> None:
        patch = PATCH_ROOT / "999-07-net-airoha-ppe-wifi-dpi-skip-mark.patch"
        text = read(patch)
        commit = text[
            text.index("if (mark_dpi && airoha_ppe_should_mark_dpi(ppe, e)) {"):
            text.index("wmb();")
        ]
        # A flow learned from Wi-Fi must never get the mark, and the skip is
        # counted so it can be verified on the device.
        self.assertIn("if (rx_wlan)", commit)
        self.assertIn("atomic_inc(&ppe->audit_dpi_wlan_skips);", commit)
        self.assertLess(commit.index("if (rx_wlan)"),
                        commit.index("hwe->ipv4.data |= AIROHA_FOE_DPI;"))
        self.assertIn("else if (!punt_limit || dpi_punts < punt_limit)", commit)
        self.assertIn('"audit_dpi_wlan_skips=%u\\n"', text)
        # A CPU punt is counted only for a flow the kernel did mark.
        self.assertIn("-" + chr(9) + "atomic_inc(&ppe->audit_dpi_punts);" + chr(10) + "-" + chr(10), text)
        self.assertLess(text.index("if (!airoha_ppe_should_mark_dpi(ppe, &e->data))"),
                        text.index("+" + '\t\t' + "atomic_inc(&ppe->audit_dpi_punts);"))
        validate_hunks(patch)


class FirmwareAndCliContractTest(unittest.TestCase):
    def test_core4_owns_merged_core6_engine_and_core6_is_refused(self) -> None:
        source = read(FIRMWARE_ROOT / "npu_audit.c")
        self.assertRegex(source, r"struct c6_ctx\s*\{")
        self.assertIn("c6_init(", source)
        self.assertIn("c6_step(", source)
        self.assertIn("c6_stop(", source)
        run_core4 = source[
            source.index("static uint32_t run_core4"):
            source.index("/* ---------- Core 4 merged engine")
        ]
        self.assertIn("c6_init(&c6)", run_core4)
        self.assertIn("c6_step(&c6", run_core4)
        self.assertIn("c6_stop(&c6)", run_core4)
        self.assertIn("batch < 16U", source)
        self.assertIn("NPU_AUDIT_MAX_RULES", source)
        self.assertIn("(uint32_t)(now_ms - c6->last_decay_ms) >= 1000U", source)
        self.assertRegex(source, r"hart_id\s*==\s*6U[\s\S]{0,100}0xdead0006U")
        self.assertRegex(source, r"hart_id\s*==\s*7U[\s\S]{0,100}0xdead0007U")
        self.assertNotRegex(source, r"hart_id\s*==\s*6U[\s\S]{0,100}run_core6")
        self.assertNotIn("static uint32_t run_core6(", source)
        self.assertIn("ASSERT(SIZEOF(.rodata) == 0", read(FIRMWARE_ROOT / "npu_audit.ld"))
        self.assertIn("ASSERT(SIZEOF(.data) == 0", read(FIRMWARE_ROOT / "npu_audit.ld"))
        self.assertIn("ASSERT(SIZEOF(.bss) == 0", read(FIRMWARE_ROOT / "npu_audit.ld"))

    def test_build_script_uses_clang_first_and_checks_sections(self) -> None:
        build = read(FIRMWARE_ROOT / "npu_audit_build.sh")
        self.assertIn("--target=riscv32", build)
        self.assertIn("-march=rv32imc_zicsr_zifencei", build)
        self.assertIn("-mabi=ilp32", build)
        self.assertIn("ld.lld", build)
        self.assertIn("llvm-objcopy", build)
        self.assertIn("riscv64", build)
        self.assertIn("8192", build)
        tunnel_build = read(ROOT / "custom/hg5585f-ct/npu-fw/tunnel/build_tunnel_core6.sh")
        self.assertIn("-fstack-usage", tunnel_build)
        self.assertIn("8192", tunnel_build)
        self.assertIn(".rodata", build)
        self.assertIn(".data", build)
        self.assertIn(".bss", build)

    def test_prebind_replaces_userspace_tap(self) -> None:
        self.assertFalse((PACKAGE_ROOT / "src/tap.c").exists())
        patch = read(PATCH_ROOT / "999-13-net-airoha-npu-prebind-sample.patch")
        self.assertIn("READ_ONCE(prebind_seen_tag[hidx]) == tag", patch)
        self.assertIn("READ_ONCE(prebind_seen_cnt[hidx]) >= 2", patch)
        self.assertIn("AIROHA_NPU_AUDIT_PREBIND_OFFSET", patch)

    def test_sqm_ifc_auto_uses_rows_80_81_and_arbitrates_tunnel(self) -> None:
        patch_path = PATCH_ROOT / "999-16-net-airoha-sqm-ifc-auto.patch"
        validate_hunks(patch_path)
        patch = read(patch_path)
        for marker in (
            "AIROHA_IFC_USER_TUNNEL",
            "AIROHA_IFC_USER_SQM_MIB",
            "AIROHA_SQM_IFC_ROW_UL\t\t\t80U",
            "AIROHA_SQM_IFC_ROW_DL\t\t\t81U",
            "AIROHA_SQM_IFC_MIB_BASE\t\t\t30U",
            "airoha_ifc_lock();",
            "airoha_ifc_enable_user_locked",
            "airoha_ifc_disable_user_locked",
            "fail_row = rows[g];",
            'debugfs_create_file("ifc_auto"',
            'debugfs_create_file("ifc_status"',
        ):
            self.assertIn(marker, patch)
        self.assertNotIn("rows[g + 1]", patch)
        self.assertIn("999-16-net-airoha-sqm-ifc-auto.patch", read(AUDIT_ROOT / "apply-customizations.sh"))
        self.assertIn("999-36-net-airoha-sqm-ifc-auto.patch", read(AUDIT_ROOT / "apply-customizations.sh"))
        self.assertIn("option ifc_auto '0'", read(PACKAGE_ROOT / "files/airoha_npu_audit.config"))
        self.assertIn("option policy_qos_mode '0'", read(PACKAGE_ROOT / "files/airoha_npu_audit.config"))
        self.assertIn("config_get_bool sqm_ifc_auto sqm_global ifc_auto 0", read(PACKAGE_ROOT / "files/airoha-npu-audit.init"))
        self.assertIn('pmode=0', read(LUCI_ROOT / "root/usr/libexec/rpcd/luci.airoha_npu"))
        self.assertIn('ifc_auto=0', read(LUCI_ROOT / "root/usr/libexec/rpcd/luci.airoha_npu"))

    def test_batch1_and_batch2_kernel_patches(self) -> None:
        apply_sh = read(AUDIT_ROOT / "apply-customizations.sh")
        checks = [
            ("999-17-net-airoha-wed-tid0-dscp.patch", "999-37-net-airoha-wed-tid0-dscp.patch", "FE_PSE_PORT_GDM3 ? 0 : dsfield"),
            ("999-18-net-airoha-debugfs-stream-yield.patch", "999-38-net-airoha-debugfs-stream-yield.patch", "AIROHA_FOE_DUMP_BATCH"),
            ("999-19-netfilter-drain-flow-rules-before-unbind.patch", "999-39-netfilter-drain-flow-rules-before-unbind.patch", "FLOW_BLOCK_UNBIND"),
            ("999-20-net-airoha-preserve-tcp-ecn.patch", "999-40-net-airoha-preserve-tcp-ecn.patch", "preserve_ecn"),
            ("999-21-net-airoha-sqm-wifi-window-ready.patch", "999-41-net-airoha-sqm-wifi-window-ready.patch", "airoha_ppe_wifi_download_ready"),
            ("999-22-net-airoha-client-ifc-mib.patch", "999-42-net-airoha-client-ifc-mib.patch", "AIROHA_IFC_USER_CLIENT_MIB"),
        ]
        for src, dst, marker in checks:
            p = PATCH_ROOT / src
            validate_hunks(p)
            self.assertIn(marker, read(p))
            self.assertIn(src, apply_sh)
            self.assertIn(dst, apply_sh)
        self.assertIn("wifi_download_gen", read(FIRMWARE_ROOT / "npu_audit.c"))

    def test_cli_never_controls_core6(self) -> None:
        source = read(PACKAGE_ROOT / "src/airoha-npu-audit.c")
        self.assertNotRegex(source, r"run\s+6(?:\\n|'|\"|\s)")
        self.assertNotRegex(source, r"stop\s+6(?:\\n|'|\"|\s)")
        self.assertRegex(source, r"run\s+5\s+[^;\n]+")
        self.assertRegex(source, r"run\s+4\s+[^;\n]+")
        self.assertIn('snprintf(command, sizeof(command), "stop %d\\n", core)', source)
        self.assertIn("for (int core = 5; core >= 4; core--)", source)
        self.assertIn("engine_mode", source)
        self.assertIn("dual-core-4-5", source)
        self.assertIn("/lib/firmware/airoha/npu_audit.bin", source)

    def test_makefile_installs_firmware_at_cli_path(self) -> None:
        makefile = read(PACKAGE_ROOT / "Makefile")
        self.assertIn("files/npu_audit.bin", makefile)
        self.assertIn("$(1)/lib/firmware/airoha", makefile)


class LuCIAndBuildContractTest(unittest.TestCase):
    def test_luci_menu_preserves_policy_and_adds_audit(self) -> None:
        menu_path = LUCI_ROOT / "root/usr/share/luci/menu.d/luci-app-airoha-npu.json"
        menu = json.loads(read(menu_path))
        self.assertIn("admin/status/npu", menu)
        self.assertIn("admin/status/npu_audit", menu)
        self.assertIn("admin/network/npu_policy", menu)
        self.assertEqual(menu["admin/network/npu_policy"]["title"], "PPE 策略")
        for page in ("address-lists", "mangle-rules", "policy-routes"):
            self.assertIn(f"admin/network/npu_policy/{page}", menu)

    def test_acl_preserves_policy_and_adds_audit_methods(self) -> None:
        acl_path = LUCI_ROOT / "root/usr/share/rpcd/acl.d/luci-app-airoha-npu.json"
        acl = json.loads(read(acl_path))["luci-app-airoha-npu"]
        self.assertIn("luci.npu_policy", acl["read"]["ubus"])
        self.assertIn("npu_policy", acl["read"]["uci"])
        methods = acl["read"]["ubus"]["luci.airoha_npu"]
        self.assertIn("getAuditSnapshot", methods)
        self.assertIn("readOafFile", methods)
        write_methods = acl["write"]["ubus"]["luci.airoha_npu"]
        for method in ("setAuditConfig", "setAuditRules", "uploadOafFile", "compileOafDb", "clearOafRules"):
            self.assertIn(method, write_methods)
        self.assertNotIn("setQdmaPool", write_methods)

    def test_acl_grants_every_method_published_by_rpcd(self) -> None:
        acl_path = LUCI_ROOT / "root/usr/share/rpcd/acl.d/luci-app-airoha-npu.json"
        rpcd = read(LUCI_ROOT / "root/usr/libexec/rpcd/luci.airoha_npu")
        listing = re.search(r"^\t\techo '(\{\"getStatus\".*\})'$", rpcd, re.M)
        self.assertIsNotNone(listing)
        published = json.loads(listing.group(1))
        acl = json.loads(read(acl_path))["luci-app-airoha-npu"]
        readable = set(acl["read"]["ubus"]["luci.airoha_npu"])
        writable = set(acl["write"]["ubus"]["luci.airoha_npu"])
        for method in published:
            if method.startswith(("get", "read", "lookup")):
                self.assertIn(method, readable, method)
            else:
                self.assertIn(method, writable, method)

    def test_no_cma_qdma_files_and_audit_view_is_dual_core(self) -> None:
        self.assertFalse(list(LUCI_ROOT.rglob("*airoha-qdma*")))
        self.assertFalse(list(LUCI_ROOT.rglob("*qdma*")))
        audit = read(LUCI_ROOT / "htdocs/luci-static/resources/view/airoha_npu/audit.js")
        self.assertIn("Core 4 + Core 5", audit)
        self.assertIn("Core 6", audit)
        self.assertIn("tunnel offload", audit.lower())
        self.assertNotIn("Core 4/5/6", audit)

    def test_audit_page_labels_first_packet_events_by_their_source(self):
        audit = read(LUCI_ROOT / "htdocs/luci-static/resources/view/airoha_npu/audit.js")
        # First-packet events have no hardware FOE entry, so "DPI pending"
        # would stay on screen forever.
        self.assertIn("function eventDpiLabel(event)", audit)
        self.assertIn("event.qdma === 2", audit)
        self.assertIn("首包通道", audit)
        self.assertEqual(audit.count("eventDpiLabel(event),"), 2)
        # ALPN, User-Agent and fingerprint appear in the table and the CSV.
        self.assertIn("function eventHints(event)", audit)
        self.assertIn("function eventDestination(event, destination)", audit)

    def test_domain_cell_is_a_flat_list(self) -> None:
        # el() expands its children one level only: a nested list or a
        # null in the list is rendered as "[object HTMLElement]".
        audit = read(LUCI_ROOT / "htdocs/luci-static/resources/view/airoha_npu/audit.js")
        source = []
        for name in ("eventHints", "eventDestination"):
            start = audit.index("function " + name + "(")
            end = audit.index(chr(10) + "}" + chr(10), start) + len(chr(10) + "}")
            source.append(audit[start:end])
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        script = (
            "function el(tag, attrs, children) { return { tag: tag, children: children }; }"
            "function badge(value) { return { badge: value }; }"
            "function _(value) { return value; }"
            + "\n".join(source)
            + "var plain = eventDestination({ host: 'a.example' }, '1.2.3.4:443');"
            "if (JSON.stringify(plain.map(function (c) { return typeof c; })) !== '[\"string\",\"object\"]\') throw 0;"
            "var hinted = eventDestination({ alpn: 'h2', tls_fp: '1a2b' }, '1.2.3.4:443');"
            "if (hinted.length !== 2 || typeof hinted[0] !== 'string' || !hinted[1].children) throw 1;"
            "var both = eventDestination({ host: 'a.example', user_agent: 'curl' }, '1.2.3.4:443');"
            "if (both.length !== 3 || both.some(function (c) { return Array.isArray(c) || c == null; })) throw 2;"
        )
        done = subprocess.run([node, "-e", script], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        for name in ('TLS without name', 'TLS certificate'):
            self.assertIn(name, audit)

    def test_build_integration_paths_and_assertions(self) -> None:
        config = read(AUDIT_ROOT / "config-patches/hg5585f-ct.config")
        build = read(AUDIT_ROOT / "apply-customizations.sh")
        self.assertIn("CONFIG_PACKAGE_airoha-npu-audit=y", config)
        for needle in (
            "999-03-net-airoha-npu-exclusive-rx16.patch",
            "999-04-net-airoha-ppe-audit-dpi-mark.patch",
            "airoha-npu-audit",
            "npu_audit_build.sh",
            "npu_audit.bin",
            "+airoha-npu-audit",
            'cp -a "$NPU_LUCI_SRC/." package/luci-app-airoha-npu/',
        ):
            self.assertIn(needle, build)
        self.assertIn('"path": "airoha_npu/audit"', build)
        self.assertIn("getAuditSnapshot", build)

    def test_build_installs_audit_lock_gate_patch(self) -> None:
        build = read(AUDIT_ROOT / "apply-customizations.sh")
        self.assertIn("999-05-net-airoha-ppe-audit-lock-gate.patch", build)
        self.assertIn("NPU_PPE_AUDIT_LOCK_PATCH_DST", build)

    def test_build_installs_audit_dpi_punt_bound_patch(self) -> None:
        build = read(AUDIT_ROOT / "apply-customizations.sh")
        self.assertIn("999-06-net-airoha-ppe-audit-dpi-punt-bound.patch", build)
        self.assertIn("NPU_PPE_AUDIT_PUNT_PATCH_DST", build)

    def test_build_installs_wifi_dpi_skip_mark_patch(self) -> None:
        build = read(AUDIT_ROOT / "apply-customizations.sh")
        self.assertIn("999-07-net-airoha-ppe-wifi-dpi-skip-mark.patch", build)
        self.assertIn("NPU_PPE_WIFI_DPI_FIX_PATCH_DST", build)

    def test_amp_stub_releases_core7_and_guards_tunnel_payload(self) -> None:
        patch = read(PATCH_ROOT / "998-90-net-airoha-npu-amp-idle-cores.patch")
        self.assertIn("static unsigned int aux_cores_mask = 0xf0;", patch)
        self.assertIn("BIT(4) | BIT(5) | BIT(6) | BIT(7)", patch)
        self.assertIn("static bool airoha_npu_aux_tunnel_entry_busy(", patch)
        self.assertEqual(patch.count("airoha_npu_aux_tunnel_entry_busy(npu, entry)"), 2)
        match = re.search(r"npu_aux_stub\[\] = \{(.*?)\};", patch, re.S)
        self.assertIsNotNone(match)
        words = [int(w, 16) for w in re.findall(r"0x[0-9a-fA-F]{8}", match.group(1))]
        self.assertEqual(len(words), 94)
        # word[10]: c.li t1, 3 (allow harts 4..7); word[22]/word[83]: 16 KiB stack stride (<< 14)
        self.assertEqual(words[10], 0x6463430D)
        self.assertEqual(words[22], 0x911A00E2)
        self.assertEqual(words[83], 0x02BAFFC4)
        # Verify hart 4..7 slots and stacks stay non-overlapping inside reserved bounds
        for hart in range(4, 8):
            idx = hart - 4
            slot = 0x44401000 + (idx << 6)
            sp_top = 0x8440C000 + (idx << 14)
            sp_bot = sp_top - 0x4000
            self.assertTrue(0x44401000 <= slot and slot + 0x40 <= 0x44401100)
            self.assertTrue(0x84408000 <= sp_bot and sp_top <= 0x84418000)


if __name__ == "__main__":
    unittest.main()
