#!/usr/bin/env python3
"""Import OpenAppFilter feature.cfg files that use the full v3 syntax."""

import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

PACKAGE = Path(__file__).resolve().parents[1]

FEATURE = """#version v26.4.10
#format v3.0
#id name:[proto;sport;dport;host url;request;dict;search str;ignore]
#class 游戏对战 @game
2017 炉石传说:[tcp;;3724;;;00:73:01:00:02:00]
1002 微信:[tcp;;;;;01:f1|02:03,tcp;;443;weixin.qq;;]
3001 抖音:[udp;;443;;;09:51|10:30|11:34;amemv.com;0][tcp;;8082;;;;00:16|01:03|02:01][udp;;1000-1200;;;;;00:82|01:cc]
2080 乐逗游戏:[tcp;;;uu.cc;;]
2068 4399游戏:[tcp;;;4399.com;;]
2080 hao123手游:[tcp;;;hao123.com;;]
3006 斗鱼:[tcp;;;douyu;;-2:2f|-1:00][tcp;;;douyu;;]
"""


def compile_db(binary, cfg, out):
    return subprocess.run([str(binary), "compile-db", str(cfg), str(out)],
                          capture_output=True, text=True)


def library_of(db):
    """Return (apps, rules) decoded from the OAFD image layout."""
    data = db.read_bytes()
    header = struct.unpack_from("<16I", data)
    apps = []
    for index in range(header[7]):
        app_id, _, _, name = struct.unpack_from("<IHH40s", data, header[10] + index * 48)
        apps.append((app_id, name.split(b"\0")[0].decode()))
    rules = []
    for index in range(header[8]):
        fields = struct.unpack_from("<HBBHHHHIHBB4s4s", data, header[11] + index * 28)
        rules.append({
            "app": apps[fields[0]][1], "proto": fields[1], "dport": (fields[5], fields[6]),
            "sig": list(zip(fields[11], fields[12]))[:fields[9]],
        })
    return apps, rules


class OafFeatureImportTest(unittest.TestCase):
    def test_full_v3_syntax_imports(self):
        abi = PACKAGE.parent / "npu-fw/audit"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg, binary, db = root / "feature.cfg", root / "cli", root / "oaf.db"
            cfg.write_text(FEATURE, encoding="utf-8")
            subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Os", "-Wall", "-Wextra",
                            "-Werror", "-D_GNU_SOURCE", f'-DDEBUGFS_ROOT="{root}"',
                            f'-DAUDIT_LOCK="{root}/lock"', f"-I{abi}",
                            str(PACKAGE / "src/airoha-npu-audit.c"), str(PACKAGE / "src/oaf.c"),
                            str(PACKAGE / "src/tap.c"), str(PACKAGE / "src/tap_l7.c"),
                            "-o", str(binary)], check=True)
            done = compile_db(binary, cfg, db)
            self.assertEqual(done.returncode, 0, done.stderr)
            summary = json.loads(done.stdout)
            # 2080 is redefined with another name: the second line is skipped.
            self.assertEqual((summary["cats"], summary["apps"], summary["rules"]), (1, 6, 8))
            apps, rules = library_of(db)
            self.assertEqual([name for _, name in apps], ["炉石传说", "微信", "抖音", "乐逗游戏", "4399游戏", "斗鱼"])
            # 00:73:01:00:02:00 is five consecutive bytes from offset 0;
            # the rule format keeps the first four.
            self.assertEqual(rules[0]["sig"], [(0, 0x73), (1, 0x01), (2, 0), (3, 2)])
            # Commas split one bracket group into separate rules.
            wechat = [rule for rule in rules if rule["app"] == "微信"]
            self.assertEqual(len(wechat), 2)
            self.assertEqual(wechat[0]["sig"], [(1, 0xf1), (2, 0x03)])
            # Signatures in the 7th and 8th fields are matched at their offsets.
            # The QUIC signature starts at offset 16, beyond the payload head,
            # so that rule is dropped; the plain text search term is ignored.
            douyin = [rule for rule in rules if rule["app"] == "抖音"]
            self.assertEqual(len(douyin), 2)
            self.assertEqual(douyin[0]["sig"], [(0, 0x16), (1, 0x03), (2, 0x01)])
            self.assertEqual((douyin[1]["proto"], douyin[1]["dport"]), (17, (1000, 1200)))
            # Negative offsets search from the payload tail, which the NPU
            # rule format cannot express; that rule is skipped, the next kept.
            douyu = [rule for rule in rules if rule["app"] == "斗鱼"]
            self.assertEqual(len(douyu), 1)


if __name__ == "__main__":
    unittest.main()
