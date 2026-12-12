#!/usr/bin/env python3
import json
import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
OVERLAY = ROOT / "luci-app-airoha-npu-overlay"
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
        self.assertEqual(menu["admin/network/npu_policy"]["title"], "NPU 策略")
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
        self.assertIn("form.DynamicList", address)
        self.assertIn("form.FileUpload", address)
        self.assertIn("source_file", address)
        self.assertIn("root_directory", address)
        self.assertIn("o.browser = false", address)
        self.assertIn("if (!value || !String(value).trim())", address)
        self.assertIn("findReferencingRules", address)

        rules = (views / "mangle_rules.js").read_text()
        self.assertIn("sortable = true", rules)
        self.assertIn("PPe-first", rules)
        self.assertIn("FE IFC 必须关闭", rules)
        self.assertIn("不可用", rules)
        self.assertIn("候选", rules)
        self.assertIn("已绑定", rules)
        self.assertIn("冲突", rules)
        self.assertIn("回退", rules)
        self.assertIn("o.depends('engine', 'npu')", rules)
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
            "policy_marks",
            "policy_active_marks",
            "policy_candidates",
            "policy_bound",
            "policy_pending",
            "policy_collisions",
            "policy_stale",
            "policy_fallback",
        ):
            self.assertIn(key, text)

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
            self.assertEqual(payload["last_error"], "")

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
        self.assertIn("sed -i 's/^PKG_VERSION:=.*/PKG_VERSION:=1.5.4/'", script)
        self.assertIn("grep -qx 'PKG_VERSION:=1.5.4'", script)
        self.assertIn('"luci.npu_policy"', script)


if __name__ == "__main__":
    unittest.main()
