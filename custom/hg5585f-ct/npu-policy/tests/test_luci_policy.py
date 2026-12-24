#!/usr/bin/env python3
import json
import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
OVERLAY = ROOT / "luci-app-airoha-npu"
MENU = OVERLAY / "root/usr/share/luci/menu.d/luci-app-airoha-npu.json"
ACL = OVERLAY / "root/usr/share/rpcd/acl.d/luci-app-airoha-npu.json"
VIEWS = (
    "address_lists.js",
    "mangle_rules.js",
    "policy_routes.js",
)


class LuCiPolicyContractTest(unittest.TestCase):
    def test_menu_exposes_policy_pages(self):
        menu = json.loads(MENU.read_text())
        self.assertIn("admin/network/npu_policy/address-lists", menu)
        self.assertIn("admin/network/npu_policy/mangle-rules", menu)
        self.assertIn("admin/network/npu_policy/policy-routes", menu)
        self.assertEqual(menu["admin/network/npu_policy"]["title"], "PPE 策略")
        self.assertEqual(
            menu["admin/network/npu_policy/address-lists"]["title"],
            "地址列表",
        )
        self.assertEqual(
            menu["admin/network/npu_policy/mangle-rules"]["title"],
            "路由标记规则",
        )
        self.assertEqual(
            menu["admin/network/npu_policy/policy-routes"]["title"],
            "策略路由",
        )

    def test_acl_grants_uci_rpc_reload_and_list_files(self):
        acl = json.loads(ACL.read_text())["luci-app-airoha-npu"]
        self.assertIn("npu_policy", acl["read"]["uci"])
        self.assertIn("npu_policy", acl["write"]["uci"])
        self.assertIn("getStatus", acl["read"]["ubus"]["luci.npu_policy"])
        self.assertIn("reload", acl["write"]["ubus"]["luci.npu_policy"])
        self.assertIn("flush", acl["write"]["ubus"]["luci.npu_policy"])
        files = acl["read"]["file"]
        self.assertIn("read", files["/etc/npu-policy/lists/*"])
        self.assertIn("write", acl["write"]["file"]["/etc/npu-policy/lists/*"])
        self.assertIn("exec", acl["write"]["file"]["/etc/init.d/npu-policy"])

    def test_no_broken_listvalue_assignment_or_invalid_datatypes(self):
        views = OVERLAY / "htdocs/luci-static/resources/view/airoha_npu"
        for name in VIEWS:
            text = (views / name).read_text()
            self.assertNotIn("Object.assign(o.value", text, name)
            self.assertNotIn("datatype = 'hexint'", text, name)
            self.assertNotIn("map.save = function", text, name)
            self.assertIn("handleSaveApply", text, name)
            self.assertIn("uci-applied", text, name)

    def test_views_expose_ppe_first_and_fix_rule_dropdowns_and_live_validation(self):
        views = OVERLAY / "htdocs/luci-static/resources/view/airoha_npu"
        for name in VIEWS:
            text = (views / name).read_text()
            self.assertIn("npu_policy", text, name)
            self.assertIn("form.GridSection", text, name)
            self.assertIn("策略重载失败", text, name)

        address = (views / "address_lists.js").read_text()
        self.assertIn("CBIAddressListEditor", address)
        self.assertIn("preParseText", address)
        self.assertIn("filterItems", address)
        self.assertIn("cgi-upload", address)
        self.assertIn("source_file", address)
        self.assertIn("findReferencingRules", address)
        self.assertIn("s.sectiontitle = function", address)
        self.assertNotIn("form.Value, 'name', _('名称')", address)

        rules = (views / "mangle_rules.js").read_text()
        self.assertIn("'require poll'", rules)
        self.assertIn("poll.add(", rules)
        self.assertIn("buildSparklineSvg", rules)
        self.assertIn("sortable = true", rules)
        self.assertIn("PPe-first", rules)
        self.assertIn("FE IFC 必须关闭", rules)
        self.assertIn("ifc_redirect_enabled", rules)
        self.assertIn("ifc_sqm_mib_active", rules)
        self.assertIn("FE IFC 只计数（SQM MIB）", rules)
        self.assertIn("不可用", rules)
        self.assertIn("已绑定", rules)
        self.assertIn("冲突", rules)
        self.assertIn("回退", rules)
        self.assertNotIn("候选=%s", rules)
        self.assertNotIn("过期=%s", rules)
        self.assertNotIn("form.ListValue, 'engine'", rules)
        self.assertNotIn("npu_capture", rules)
        self.assertNotIn("dec_ttl", rules)
        self.assertNotIn("Core 6", rules)
        self.assertNotIn("旧版 NPU", rules)
        self.assertNotIn("Direct (Linux only)", rules)
        self.assertNotIn("o.value('linux'", rules)
        self.assertIn("form.ListValue, 'ingress'", rules)
        self.assertNotIn("form.Value, 'ingress'", rules)
        self.assertIn("populateListValue(o, sectionChoiceEntries('address_list'", rules)
        self.assertIn("populateListValue(o, sectionChoiceEntries('policy_route'", rules)
        self.assertIn("this.section.formvalue(section_id, 'src_list')", rules)
        self.assertIn("this.section.formvalue(section_id, 'dst_invert')", rules)
        self.assertIn("bypass_private", rules)
        self.assertIn("callFlush", rules)

        routes = (views / "policy_routes.js").read_text()
        self.assertIn("'require network'", routes)
        self.assertIn("L.resolveDefault(network.getDevices(), [])", routes)
        self.assertIn("form.ListValue, 'device'", routes)
        self.assertIn("ip4addr(true)", routes)
        self.assertIn("parseMarkValue", routes)
        self.assertIn("253 / 254 / 255", routes)
        self.assertIn("findReferencingRules", routes)
        self.assertIn("PPe-first 同样支持卸载", routes)

    def test_status_rpc_is_installed_executable_and_reports_ppe_first_fields(self):
        rpc = ROOT / "npu-policy/files/usr/libexec/rpcd/luci.npu_policy"
        self.assertTrue(rpc.exists())
        self.assertTrue(rpc.stat().st_mode & 0o111)
        text = rpc.read_text()
        for key in (
            "getStatus",
            "reload",
            "flush",
            "nft_active",
            "last_error",
            "enabled_rule_count",
            "ppe_status_available",
            "ppe_policy_active",
            "ifc_enabled",
            "ifc_redirect_enabled",
            "ifc_sqm_mib_active",
            "policy_marks",
            "policy_active_marks",
            "policy_candidates",
            "policy_bound",
            "policy_pending",
            "policy_collisions",
            "policy_stale",
            "policy_fallback",
            "policy_max_flows",
        ):
            self.assertIn(key, text)
        self.assertNotIn("npu-policy-netlink", text)
        self.assertNotIn("airoha_npu_tunnel", text)
        self.assertNotIn("ppe_direct_ok", text)

    def test_status_rpc_never_claims_active_when_ppe_status_missing(self):
        rpc = ROOT / "npu-policy/files/usr/libexec/rpcd/luci.npu_policy"
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR", "/data/tmp")) as tmp:
            env = os.environ.copy()
            env.update({
                "NPU_PPE_STATUS_FILE": os.path.join(tmp, "missing_status"),
                "NPU_PPE_MARKS_FILE": os.path.join(tmp, "missing_marks"),
                "NPU_TUNNEL_STATUS_FILE": os.path.join(tmp, "missing_tunnel"),
                "NPU_POLICY_STATE": tmp,
            })
            res = subprocess.run(
                ["/bin/sh", str(rpc), "call", "getStatus"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["ppe_status_available"], 0)
            self.assertEqual(payload["ppe_policy_active"], 0)
            self.assertEqual(payload["engine"], "ppe")
            self.assertEqual(payload["policy_max_flows"], 2048)
            self.assertEqual(payload["last_error"], "")
            self.assertNotIn("npu_enabled", payload)
            self.assertNotIn("ppe_direct_ok", payload)
            self.assertEqual(payload["ifc_redirect_enabled"], 0)
            self.assertEqual(payload["ifc_sqm_mib_active"], 0)

    def test_status_rpc_allows_count_only_sqm_mib_without_false_conflict(self):
        rpc = ROOT / "npu-policy/files/usr/libexec/rpcd/luci.npu_policy"
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR", "/data/tmp")) as tmp:
            bin_dir = pathlib.Path(tmp) / "bin"
            bin_dir.mkdir()
            fake_uci = bin_dir / "uci"
            fake_uci.write_text("#!/bin/sh\nif [ \"$3\" = \"npu_policy.settings.enabled\" ]; then echo 1; fi\n")
            fake_uci.chmod(0o755)
            status_file = pathlib.Path(tmp) / "policy_status"
            status_file.write_text(
                "policy_engine=ppe\nifc_enabled=1\nifc_redirect_enabled=0\n"
                "ifc_sqm_mib_active=1\npolicy_marks=1\npolicy_max_flows=2048\n"
            )
            env = os.environ.copy()
            env.update({
                "PATH": f"{bin_dir}:{env.get('PATH', '')}",
                "NPU_PPE_STATUS_FILE": str(status_file),
                "NPU_PPE_MARKS_FILE": os.path.join(tmp, "missing_marks"),
                "NPU_POLICY_STATE": tmp,
            })
            res = subprocess.run(
                ["/bin/sh", str(rpc), "call", "getStatus"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["ifc_enabled"], 1)
            self.assertEqual(payload["ifc_redirect_enabled"], 0)
            self.assertEqual(payload["ifc_sqm_mib_active"], 1)
            self.assertEqual(payload["ppe_policy_active"], 1)

            status_file.write_text(
                "policy_engine=ppe\nifc_enabled=1\nifc_redirect_enabled=1\n"
                "ifc_sqm_mib_active=0\npolicy_marks=1\npolicy_max_flows=2048\n"
            )
            res2 = subprocess.run(
                ["/bin/sh", str(rpc), "call", "getStatus"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            payload2 = json.loads(res2.stdout)
            self.assertEqual(payload2["ifc_redirect_enabled"], 1)
            self.assertEqual(payload2["ppe_policy_active"], 0)

    def test_package_preserves_lists_and_uses_procd_trigger(self):
        makefile = (ROOT / "npu-policy/Makefile").read_text()
        self.assertIn("/etc/npu-policy/lists", makefile)
        self.assertIn("Package/npu-policy/conffiles", makefile)
        self.assertIn("/lib/upgrade/keep.d", makefile)
        init_text = (ROOT / "npu-policy/files/etc/init.d/npu-policy").read_text()
        self.assertIn("USE_PROCD=1", init_text)
        self.assertIn('procd_add_reload_trigger "npu_policy"', init_text)

    def test_custom_luci_changes_bump_package_release_and_assert_acl(self):
        script = (ROOT / "apply-customizations.sh").read_text()
        # The plugin is our own copy under custom/, no download or release arithmetic.
        makefile = (OVERLAY / "Makefile").read_text()
        self.assertIn("PKG_VERSION:=1.5.6", makefile)
        self.assertIn("PKG_RELEASE:=17", makefile)
        self.assertIn("grep -qx 'PKG_VERSION:=1.5.6'", script)
        self.assertIn("grep -qx 'PKG_RELEASE:=17'", script)
        self.assertNotIn("git clone --no-checkout", script)
        self.assertIn('"luci.npu_policy"', script)
        self.assertNotIn("NPU_POLICY_PATCH_SRC", script)
        self.assertNotIn("npu-policy-netlink.c", script)
        self.assertIn("rm -f target/linux/airoha/patches-6.18/998-net-airoha-npu-aux-core5-firmware.patch", script)
        self.assertIn("998-93-net-airoha-npu-policy-netlink.patch", script)

    def test_address_list_preparse_and_ip_segment_search_logic(self):
        js_path = OVERLAY / "htdocs/luci-static/resources/view/airoha_npu/address_lists.js"
        js_src = js_path.read_text()
        # Extract pure helper functions up to sanitizeListFilename and test them in Node.
        helpers = js_src.split("var CBIAddressListEditor")[0]
        helpers = "\n".join(
            line for line in helpers.splitlines()
            if not line.startswith("'require ") and "rpc.declare" not in line
        )
        probe = helpers + """
function _(s) { return s; }
String.prototype.format = function() {
    var args = Array.prototype.slice.call(arguments), idx = 0;
    return this.replace(/%[sd]/g, function() { return String(args[idx++]); });
};
var parsed = preParseText('# comment\\n192.168.0.0/16\\n185.200.65.151\\n2001:db8::/32\\n192.168.0.5/16\\nbad-line\\n223.0.0.0/12\\n');
if (parsed.items.length !== 3) throw new Error('expected 3 items, got ' + parsed.items.length);
if (parsed.ipv6Count !== 1) throw new Error('expected 1 ipv6');
if (parsed.dupCount !== 1) throw new Error('expected 1 dup');
if (parsed.invalidCount !== 1) throw new Error('expected 1 invalid');
var m1 = filterItems(parsed.items, '192.168.1.1');
if (m1.length !== 1 || m1[0].item.cidr !== '192.168.0.0/16') throw new Error('192.168.1.1 failed: ' + JSON.stringify(m1));
var m2 = filterItems(parsed.items, '192.168.1');
if (m2.length !== 1 || m2[0].item.cidr !== '192.168.0.0/16') throw new Error('192.168.1 prefix failed: ' + JSON.stringify(m2));
var m3 = filterItems(parsed.items, '223.5.5.5');
if (m3.length !== 1 || m3[0].item.cidr !== '223.0.0.0/12') throw new Error('223.5.5.5 failed: ' + JSON.stringify(m3));
var m4 = filterItems(parsed.items, '185.200.65.151');
if (m4.length !== 1 || m4[0].item.cidr !== '185.200.65.151/32') throw new Error('exact /32 failed: ' + JSON.stringify(m4));
var m5 = filterItems(parsed.items, '192.168.10.0/24');
if (m5.length !== 1 || m5[0].item.cidr !== '192.168.0.0/16') throw new Error('cidr overlap failed: ' + JSON.stringify(m5));
console.log('JS_LOGIC_OK');
"""
        res = subprocess.run(["node", "-e", probe], text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("JS_LOGIC_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
