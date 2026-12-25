#!/usr/bin/env python3
"""Host tests of tools/ndpi_to_oaf.py and of the library it produces."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PACKAGE = Path(__file__).resolve().parents[1]
TOOL = PACKAGE / "tools/ndpi_to_oaf.py"

BASE = """# ZTE base library
#class 游戏对战 @game
2001 测试游戏:[tcp;;;game.example;;]
#class 网页资讯 @q3
8079 谷歌:[tcp;;;google.com;;]
#class 云盘同步 @bulk
"""

MATCH = """
static ndpi_network host_protocol_list[] = {
  { "2606:4700:100::", 48, NDPI_PROTOCOL_CLOUDFLARE_WARP },
};

static ndpi_protocol_match host_match[] = {
  { "xiaomi.com",            "Xiaomi",       NDPI_PROTOCOL_XIAOMI, NDPI_PROTOCOL_CATEGORY_WEB, NDPI_PROTOCOL_ACCEPTABLE, NDPI_PROTOCOL_DEFAULT_LEVEL },
  { ".googleapis.com",                       NDPI_PROTOCOL_GOOGLE, NDPI_PROTOCOL_CATEGORY_WEB, NDPI_PROTOCOL_ACCEPTABLE, NDPI_PROTOCOL_DEFAULT_LEVEL },
  { "store.steampowered.com", "Steam",       NDPI_PROTOCOL_GAME, NDPI_PROTOCOL_CATEGORY_GAME, NDPI_PROTOCOL_ACCEPTABLE, NDPI_PROTOCOL_DEFAULT_LEVEL },
  { "tls.example.",          "TLS",          NDPI_PROTOCOL_TLS, NDPI_PROTOCOL_CATEGORY_NETWORK, NDPI_PROTOCOL_ACCEPTABLE, NDPI_PROTOCOL_DEFAULT_LEVEL },
  { "bad_host.example",      "Bad",          NDPI_PROTOCOL_TLS, NDPI_PROTOCOL_CATEGORY_NETWORK, NDPI_PROTOCOL_ACCEPTABLE, NDPI_PROTOCOL_DEFAULT_LEVEL },
  { "xvideos.",              NDPI_PROTOCOL_CATEGORY_ADULT_CONTENT, NDPI_PROTOCOL_ACCEPTABLE },
};
"""


class NdpiOafTest(unittest.TestCase):
    def test_conversion_and_compilation(self):
        abi = PACKAGE.parent / "npu-fw/audit"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base, match = root / "base.cfg", root / "match.inc"
            merged, binary = root / "merged.cfg", root / "cli"
            base.write_text(BASE, encoding="utf-8")
            match.write_text(MATCH, encoding="utf-8")
            result = subprocess.run([sys.executable, str(TOOL), "--match", str(match),
                                     "--base", str(base), "--out", str(merged)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

            text = merged.read_text(encoding="utf-8")
            lines = text.splitlines()
            # The base library is kept first and unchanged.
            self.assertTrue(text.startswith(BASE.rstrip()))
            # Existing applications keep their id, name and class; the other
            # protocols become new applications inside their mapped class.
            self.assertIn("#class 游戏对战 @game", lines)
            self.assertIn("#class 网页资讯 @q3", lines)
            self.assertIn("8079 谷歌:[;;;googleapis.com;;]", lines)
            self.assertIn("20001 小米服务:[;;;xiaomi.com;;]", lines)
            self.assertIn("20003 TLS:[;;;tls.example;;]", lines)
            # NDPI_PROTOCOL_GAME is a category name, not an application.
            self.assertIn("20002 Steam:[;;;store.steampowered.com;;]", lines)
            iot = lines.index("#class 智能设备与物联网 @q1")
            cdn = lines.index("#class CDN 与网络服务 @q3")
            self.assertLess(lines.index("8079 谷歌:[;;;googleapis.com;;]"), iot)
            self.assertGreater(lines.index("20001 小米服务:[;;;xiaomi.com;;]"), iot)
            self.assertGreater(lines.index("20003 TLS:[;;;tls.example;;]"), cdn)
            # Classes that no protocol uses are not added.
            self.assertNotIn("#class 系统与更新 @bulk", lines)
            # Invalid hosts, address lists and category-only lists are left out.
            self.assertNotIn("bad_host", text)
            self.assertNotIn("xvideos", text)
            self.assertNotIn("2606:4700", text)
            self.assertIn("6 new applications", result.stdout)
            self.assertIn("2 + 9 rules", result.stdout)
            self.assertIn("21001 TLS 加密连接（按端口）:[tcp;;443;;;][tcp;;8443;;;]", lines[-3])

            subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Os", "-Wall", "-Wextra",
                            "-Werror", "-D_GNU_SOURCE", f'-DDEBUGFS_ROOT="{root}"',
                            f'-DAUDIT_LOCK="{root}/lock"', f"-I{abi}",
                            str(PACKAGE / "src/airoha-npu-audit.c"),
                            str(PACKAGE / "src/oaf.c"),
                            str(PACKAGE / "src/tap.c"),
                            str(PACKAGE / "src/tap_l7.c"),
                            "-o", str(binary)], check=True)
            for path, expected in ((base, (3, 2, 2)), (merged, (5, 8, 11))):
                done = subprocess.run([str(binary), "compile-db", str(path), str(root / "oaf.db")],
                                      capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr)
                summary = json.loads(done.stdout)
                self.assertEqual((summary["cats"], summary["apps"], summary["rules"]), expected)


if __name__ == "__main__":
    unittest.main()
