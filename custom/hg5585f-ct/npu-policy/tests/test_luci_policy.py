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

    def test_acl_grants_uci_and_status_rpc(self):
        acl = json.loads(ACL.read_text())["luci-app-airoha-npu"]
        self.assertIn("npu_policy", acl["read"]["uci"])
        self.assertIn("npu_policy", acl["write"]["uci"])
        self.assertIn("getStatus", acl["read"]["ubus"]["luci.npu_policy"])
        files = acl["read"]["file"]
        self.assertIn("read", files["/etc/npu-policy/lists/*"])
        self.assertIn("write", acl["write"]["file"]["/etc/npu-policy/lists/*"])

    def test_views_expose_ppe_first_and_hide_deprecated_options(self):
        views = OVERLAY / "htdocs/luci-static/resources/view/airoha_npu"
        for name in VIEWS:
            text = (views / name).read_text()
            self.assertIn("npu_policy", text, name)
            self.assertIn("form.GridSection", text, name)
        address = (views / "address_lists.js").read_text()
        self.assertIn("form.DynamicList", address)
        self.assertIn("form.FileUpload", address)
        self.assertIn("source_file", address)
        self.assertIn("root_directory", address)
        rules = (views / "mangle_rules.js").read_text()
        self.assertIn("form.GridSection", rules)
        self.assertIn("sortable = true", rules)
        self.assertIn("not in", rules)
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
        self.assertIn("目标 `not in` 规则必须限定来源", rules)
        routes = (views / "policy_routes.js").read_text()
        self.assertIn("gateway", routes)
        self.assertIn("device", routes)
        self.assertIn("PPe-first", routes)
        self.assertIn("policy_active_marks", routes)

    def test_summary_pages_use_grid_modal_for_details(self):
        views = OVERLAY / "htdocs/luci-static/resources/view/airoha_npu"
        address = (views / "address_lists.js").read_text()
        rules = (views / "mangle_rules.js").read_text()
        routes = (views / "policy_routes.js").read_text()

        for text in (address, rules, routes):
            self.assertIn("form.GridSection", text)
            self.assertIn(".modalonly = true", text)
            self.assertIn("详情", text)
            self.assertIn("s.renderRowActions = function(section_id)", text)
            self.assertIn(
                "this.super('renderRowActions', [ section_id, _('详情') ])",
                text,
            )

        self.assertIn("s.tab('prefixes', _('CIDR 前缀')", address)
        self.assertIn(
            "s.taboption('prefixes', form.DynamicList, 'entry'", address
        )
        self.assertIn("s.tab('import', _('文件导入')", address)
        self.assertIn(
            "s.taboption('import', form.FileUpload, 'source_file'", address
        )
        self.assertIn("o.browser = false", address)
        self.assertNotIn("o.browser = true", address)
        self.assertIn("s.tab('match', _('匹配条件')", rules)
        self.assertIn("s.tab('action', _('路由动作')", rules)
        self.assertIn("s.taboption('match', form.Value, 'ingress'", rules)
        self.assertIn("s.taboption('action', form.ListValue, 'action'", rules)

        for option_name in ("entry",):
            self.assertRegex(
                address,
                rf"form\.DynamicList, '{option_name}'[\s\S]{{0,700}}modalonly = true",
            )

        for option_name in (
            "enabled", "ingress", "src_list", "src_invert", "dst_list",
            "dst_invert", "protocol", "dport_min", "dport_max", "action",
            "route", "dec_ttl", "_offload",
        ):
            self.assertRegex(
                rules,
                rf"form\.\w+, '{option_name}'[\s\S]{{0,700}}modalonly = true",
            )

        for option_name in ("gateway", "mark", "table"):
            self.assertRegex(
                routes,
                rf"form\.Value, '{option_name}'[\s\S]{{0,500}}modalonly = true",
            )

    def test_policy_device_is_selected_from_detected_network_devices(self):
        routes = (
            OVERLAY
            / "htdocs/luci-static/resources/view/airoha_npu/policy_routes.js"
        ).read_text()
        self.assertIn("'require network'", routes)
        self.assertIn(
            "L.resolveDefault(network.getDevices(), [])", routes
        )
        self.assertIn("function deviceChoices(devices, configured_devices)", routes)
        self.assertIn("form.ListValue, 'device'", routes)
        self.assertNotIn("form.Value, 'device'", routes)
        self.assertIn("device.getName()", routes)
        self.assertIn("device.isUp()", routes)
        self.assertIn("_('已启用')", routes)
        self.assertIn("_('未启用')", routes)
        self.assertIn("_('已配置，当前未检测到')", routes)
        self.assertIn("var choices = deviceChoices(data[2], configured_devices)", routes)
        self.assertNotIn("Object.assign(o.value", routes)
        self.assertRegex(
            routes,
            r"Object\.keys\(choices\)\.forEach[\s\S]{0,180}o\.value\(name, choices\[name\]\)",
        )

    def test_chinese_engine_and_ttl_guidance(self):
        views = OVERLAY / "htdocs/luci-static/resources/view/airoha_npu"
        rules = (views / "mangle_rules.js").read_text()
        self.assertIn("PPe 优先", rules)
        self.assertIn("推荐", rules)
        self.assertIn("旧版 NPU Core 6", rules)
        self.assertIn("o.default = 'ppe'", rules)
        self.assertIn("为策略路由递减 TTL", rules)
        self.assertIn("通常应为策略路由开启", rules)
        self.assertIn("o.depends('action', 'route')", rules)

        for name in VIEWS:
            text = (views / name).read_text()
            self.assertIn("策略", text, name)
            self.assertIn("策略重载失败", text, name)

    def test_status_rpc_is_installed_executable_and_reports_ppe_first_fields(self):
        rpc = ROOT / "npu-policy/files/usr/libexec/rpcd/luci.npu_policy"
        self.assertTrue(rpc.exists())
        self.assertTrue(rpc.stat().st_mode & 0o111)
        text = rpc.read_text()
        for key in (
            "getStatus",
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

    def test_package_creates_list_import_directory(self):
        makefile = (ROOT / "npu-policy/Makefile").read_text()
        self.assertIn("/etc/npu-policy/lists", makefile)

    def test_custom_luci_changes_bump_package_release(self):
        script = (ROOT / "apply-customizations.sh").read_text()
        self.assertIn(
            "sed -i 's/^PKG_VERSION:=.*/PKG_VERSION:=1.5.3/'",
            script,
        )
        self.assertIn("grep -qx 'PKG_VERSION:=1.5.3'", script)
        self.assertIn(
            "npu_luci_base_release=$(sed -n 's/^PKG_RELEASE:=//p'",
            script,
        )
        self.assertIn(
            "npu_luci_release=$((npu_luci_base_release + 1))",
            script,
        )
        self.assertIn(
            "sed -i \"s/^PKG_RELEASE:=.*/PKG_RELEASE:=$npu_luci_release/\"",
            script,
        )
        self.assertIn(
            'grep -qx "PKG_RELEASE:=$npu_luci_release"',
            script,
        )


if __name__ == "__main__":
    unittest.main()
