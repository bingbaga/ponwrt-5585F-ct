#!/usr/bin/env python3
"""lookupPolicyRoute reports the cached path or the rule that would match."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
RPCD = ROOT / "luci-app-airoha-npu/root/usr/libexec/rpcd/luci.airoha_npu"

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

IP_SHIM = """#!/bin/sh
case "$*" in
	"-4 route show table 100") echo "default via 192.168.99.99 dev br-lan" ;;
	"-4 route show default") echo "default via 192.168.199.1 dev lan1 proto static" ;;
	"neigh show 192.168.99.99") echo "192.168.99.99 dev br-lan lladdr bc:24:11:66:db:78 REACHABLE" ;;
	"neigh show 192.168.199.1") echo "192.168.199.1 dev lan1 lladdr 48:a9:8a:61:f5:1d REACHABLE" ;;
	"route get 1.1.1.1 mark 256") echo "1.1.1.1 via 192.168.99.99 dev br-lan table 100 src 192.168.99.1 mark 0x100 uid 0" ;;
	"route get "*) echo "x via 192.168.199.1 dev lan1 src 192.168.199.100 uid 0" ;;
	*) exit 1 ;;
esac
"""

NFT_SHIM = """#!/bin/sh
# list_cnip contains 223.0.0.0/12, npu_reserved_v4 contains 192.168.0.0/16.
case "$*" in
	*list_cnip*"223.5.5.5"*) exit 0 ;;
	*npu_reserved_v4*"192.168.5.1"*) exit 0 ;;
	*) exit 1 ;;
esac
"""

UCI_SHIM = """#!/bin/sh
case "$*" in
	"-q show npu_policy")
		cat <<'EOF'
npu_policy.bypass=address_list
npu_policy.bypass.entry='192.168.0.0/16' '61.18.255.27/32' '198.51.100.0/24'
npu_policy.bypass1=rule
npu_policy.bypass1.dst_list='bypass'
npu_policy.bypass1.action='direct'
npu_policy.bypass1.enabled='1'
npu_policy.disabled_list=address_list
npu_policy.disabled_list.entry='203.0.113.10/32'
npu_policy.disabled_rule=rule
npu_policy.disabled_rule.dst_list='disabled_list'
npu_policy.disabled_rule.action='direct'
npu_policy.disabled_rule.enabled='0'
EOF
		;;
	*) exit 1 ;;
esac
"""

ENTRIES = """00040 UNB IPv4 5T orig=223.5.5.5:53->192.168.199.100:25359 new=0.76.0.0:1->98.103.129.128:1 eth=00:00:00:00:00:00->00:00:00:00:00:00
00040 BND IPv4 5T orig=31.13.92.37:443->192.168.99.241:44386 new=31.13.92.37:443->192.168.99.241:44386 eth=bc:24:11:66:db:78->a2:30:c0:23:f5:41 ib1=2000012f
00058 BND IPv4 5T orig=192.168.99.241:44386->31.13.92.37:443 new=192.168.99.241:44386->31.13.92.37:443 eth=a2:30:c0:23:f5:41->bc:24:11:66:db:78 ib1=2000012f
00060 BND IPv4 5T orig=192.168.99.99:43704->185.200.65.151:443 new=192.168.199.100:43704->185.200.65.151:443 eth=48:a9:8a:61:f5:1d->00:11:22:33:44:55 ib1=2000012f
00061 BND IPv4 5T orig=185.200.65.151:443->192.168.199.100:43704 new=185.200.65.151:443->192.168.99.99:43704 eth=48:a9:8a:61:f5:1d->bc:24:11:66:db:78 ib1=2000012f
"""


class PolicyLookupRpcTest(unittest.TestCase):
    def test_cached_policy_flow_and_rule_fallbacks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bindir = root / "bin"
            bindir.mkdir()
            for name, text in (("jsonfilter", JSONFILTER_SHIM), ("ip", IP_SHIM), ("nft", NFT_SHIM), ("uci", UCI_SHIM)):
                shim = bindir / name
                shim.write_text(text)
                shim.chmod(0o755)
            entries = root / "entries"
            entries.write_text(ENTRIES)
            marks = root / "policy_marks"
            marks.write_text("generation=7 marks=1 0x100\n")
            env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}",
                       PPE_ENTRIES_FILE=str(entries), PPE_MARKS_FILE=str(marks))

            def lookup(ip):
                done = subprocess.run(["sh", str(RPCD), "call", "lookupPolicyRoute"], input=json.dumps({"ip": ip}),
                                      text=True, capture_output=True, env=env)
                return json.loads(done.stdout)

            cached = lookup("31.13.92.37")
            self.assertTrue(cached["cached"])
            self.assertEqual(cached["via"], "policy")
            self.assertEqual([e["direction"] for e in cached["entries"]], ["return", "forward"])
            self.assertEqual(cached["entries"][1]["src_mac"], "a2:30:c0:23:f5:41")
            self.assertEqual(cached["gateway"], "192.168.99.99")

            side_router_direct = lookup("185.200.65.151")
            self.assertTrue(side_router_direct["cached"])
            self.assertEqual(side_router_direct["via"], "direct")

            policy = lookup("1.1.1.1")
            self.assertEqual((policy["cached"], policy["via"], policy["rule"]), (False, "policy", "policy"))
            self.assertIn("via 192.168.99.99 dev br-lan table 100", policy["route"])

            bypass = lookup("61.18.255.27")
            self.assertEqual((bypass["cached"], bypass["via"], bypass["rule"]), (False, "direct", "direct"))
            bypass_cidr = lookup("198.51.100.42")
            self.assertEqual((bypass_cidr["via"], bypass_cidr["rule"]), ("direct", "direct"))
            disabled_bypass = lookup("203.0.113.10")
            self.assertEqual((disabled_bypass["via"], disabled_bypass["rule"]), ("policy", "policy"))

            cn = lookup("223.5.5.5")
            self.assertEqual((cn["cached"], cn["via"], cn["rule"]), (False, "direct", "cn"))
            reserved = lookup("192.168.5.1")
            self.assertEqual((reserved["via"], reserved["rule"]), ("direct", "reserved"))
            self.assertIn("error", lookup("999.1.1.1"))


if __name__ == "__main__":
    unittest.main()
