#!/usr/bin/env python3
import json
import pathlib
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

    def test_acl_grants_uci_and_status_rpc(self):
        acl = json.loads(ACL.read_text())["luci-app-airoha-npu"]
        self.assertIn("npu_policy", acl["read"]["uci"])
        self.assertIn("npu_policy", acl["write"]["uci"])
        self.assertIn("getStatus", acl["read"]["ubus"]["luci.npu_policy"])
        files = acl["read"]["file"]
        self.assertIn("read", files["/etc/npu-policy/lists/*"])
        self.assertIn("write", acl["write"]["file"]["/etc/npu-policy/lists/*"])

    def test_views_use_expected_widgets(self):
        views = OVERLAY / "htdocs/luci-static/resources/view/airoha_npu"
        for name in VIEWS:
            text = (views / name).read_text()
            self.assertIn("npu_policy", text, name)
            self.assertIn("form.TypedSection", text, name)
        address = (views / "address_lists.js").read_text()
        self.assertIn("form.DynamicList", address)
        self.assertIn("form.FileUpload", address)
        self.assertIn("source_file", address)
        self.assertIn("root_directory", address)
        rules = (views / "mangle_rules.js").read_text()
        self.assertIn("sortable = true", rules)
        self.assertIn("not in", rules)
        self.assertIn("first 8 supported enabled rules", rules)
        self.assertIn("Direct (PPe preferred)", rules)
        self.assertIn("Direct (Linux only)", rules)
        self.assertIn("ppe_foe_first_verified", rules)
        self.assertIn("destination not-in requires source scope", rules)
        routes = (views / "policy_routes.js").read_text()
        self.assertIn("gateway", routes)
        self.assertIn("device", routes)

    def test_status_rpc_is_installed_and_executable(self):
        rpc = ROOT / "npu-policy/files/usr/libexec/rpcd/luci.npu_policy"
        self.assertTrue(rpc.exists())
        self.assertTrue(rpc.stat().st_mode & 0o111)
        text = rpc.read_text()
        self.assertIn("getStatus", text)
        self.assertIn("npu_rule_count", text)
        self.assertIn("flow_hits", text)
        self.assertIn("flow_misses", text)
        self.assertIn("ppe_ready", text)
        self.assertIn("ppe_inject_verified", text)
        self.assertIn("ppe_foe_first_verified", text)
        self.assertIn("ppe_direct_ok", text)
        self.assertIn("direct_ppe_rule_count", text)
        self.assertIn("direct_linux_rule_count", text)

    def test_package_creates_list_import_directory(self):
        makefile = (ROOT / "npu-policy/Makefile").read_text()
        self.assertIn("/etc/npu-policy/lists", makefile)


if __name__ == "__main__":
    unittest.main()
