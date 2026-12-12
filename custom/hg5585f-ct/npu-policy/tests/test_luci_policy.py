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
            self.assertIn("form.TypedSection", text, name)
        address = (views / "address_lists.js").read_text()
        self.assertIn("form.DynamicList", address)
        self.assertIn("form.FileUpload", address)
        self.assertIn("source_file", address)
        self.assertIn("root_directory", address)
        rules = (views / "mangle_rules.js").read_text()
        self.assertIn("sortable = true", rules)
        self.assertIn("not in", rules)
        self.assertIn("PPe-first", rules)
        self.assertIn("FE IFC must be off", rules)
        self.assertIn("unavailable", rules)
        self.assertIn("candidate", rules)
        self.assertIn("bound", rules)
        self.assertIn("collision", rules)
        self.assertIn("fallback", rules)
        self.assertIn("o.depends('engine', 'npu')", rules)
        self.assertNotIn("Direct (Linux only)", rules)
        self.assertNotIn("o.value('linux'", rules)
        self.assertIn("destination not-in requires source scope", rules)
        routes = (views / "policy_routes.js").read_text()
        self.assertIn("gateway", routes)
        self.assertIn("device", routes)
        self.assertIn("PPe-first", routes)
        self.assertIn("policy_active_marks", routes)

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


if __name__ == "__main__":
    unittest.main()
