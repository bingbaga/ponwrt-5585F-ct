#!/usr/bin/env python3
"""setPpeBindRate writes the threshold, reads it back and saves it in UCI."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
LUCI = ROOT / "luci-app-airoha-npu"
RPCD = LUCI / "root/usr/libexec/rpcd/luci.airoha_npu"
INIT = LUCI / "root/etc/init.d/airoha-npu"
ACL = LUCI / "root/usr/share/rpcd/acl.d/luci-app-airoha-npu.json"

UCI_SHIM = """#!/bin/sh
# Minimal uci stand-in: one key per line in $UCI_STORE.
shift
case "$1" in
	get)
		case "$2" in
			airoha_npu.@ppe[0]) grep -q '^ppe ' "$UCI_STORE" ;;
			airoha_npu.@ppe[0].bind_rate) grep '^bind_rate ' "$UCI_STORE" | cut -d' ' -f2 ;;
			*) return 1 ;;
		esac ;;
	set)
		case "$2" in
			airoha_npu.ppe=ppe) echo 'ppe 1' >> "$UCI_STORE" ;;
			*bind_rate=*) echo "bind_rate ${2#*=}" >> "$UCI_STORE" ;;
			*) return 1 ;;
		esac ;;
	commit) touch "$UCI_STORE.committed" ;;
	*) return 1 ;;
esac
"""

JSONFILTER_SHIM = """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
for index, arg in enumerate(args):
    if arg == "-e" and index + 1 < len(args):
        value = json.load(sys.stdin)
        for part in args[index + 1].lstrip("@.").split("."):
            value = value[part]
        print(value)
"""


class PpeBindRateRpcTest(unittest.TestCase):
    def test_set_writes_reads_back_and_persists(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bindir = root / "bin"
            bindir.mkdir()
            uci = bindir / "uci"
            uci.write_text(UCI_SHIM)
            uci.chmod(0o755)
            jsonfilter = bindir / "jsonfilter"
            jsonfilter.write_text(JSONFILTER_SHIM)
            jsonfilter.chmod(0o755)
            store = root / "uci.store"
            store.write_text("")
            rate_file = root / "bind_rate"
            rate_file.write_text("ppe0: l2b=5 l3=5\nppe1: l2b=5 l3=5\n")
            env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", UCI_STORE=str(store),
                       PPE_BIND_RATE=str(rate_file))

            def call(method, payload):
                done = subprocess.run(["sh", str(RPCD), "call", method], input=payload, text=True,
                                      capture_output=True, env=env)
                return json.loads(done.stdout), done.returncode

            listing = json.loads(subprocess.run(["sh", str(RPCD), "list"], capture_output=True, text=True, env=env).stdout)
            self.assertIn("setPpeBindRate", listing)

            result, rc = call("setPpeBindRate", '{"rate":8}')
            self.assertEqual((rc, result["result"], result["rate"], result["current"]), (0, "ok", 8, 8))
            # The driver writes both L2B and L3 from the "l2b l3" request.
            self.assertEqual(rate_file.read_text(), "8 8\n")
            self.assertIn("bind_rate 8\n", store.read_text())
            self.assertTrue((root / "uci.store.committed").exists())

            for bad in ('{"rate":0}', '{"rate":31}', '{"rate":"x"}', '{}'):
                result, _ = call("setPpeBindRate", bad)
                self.assertIn("error", result, bad)
            self.assertEqual(rate_file.read_text(), "8 8\n")

    def test_boot_script_reapplies_saved_rate(self):
        text = INIT.read_text()
        self.assertIn("apply_ppe_bind_rate", text)
        self.assertIn("boot() { apply_settings; apply_ppe_bind_rate; }", text)
        self.assertIn("uci -q get airoha_npu.@ppe[0].bind_rate", text)
        acl = json.loads(ACL.read_text())
        self.assertIn("setPpeBindRate", acl["luci-app-airoha-npu"]["write"]["ubus"]["luci.airoha_npu"])


if __name__ == "__main__":
    unittest.main()
