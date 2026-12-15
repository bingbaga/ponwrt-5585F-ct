#!/usr/bin/env python3
"""tools/merge_oaf.py keeps the base library and folds feature files into it."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools/merge_oaf.py"

BASE = """#class 游戏对战 @game
2001 王者荣耀:[tcp;;6000-9000;;;00:33|01:66]
2080 乐逗游戏:[tcp;;;uu.cc;;] @game
"""

EXTRA = """#class game 2 游戏
2001 王者荣耀:[tcp;;6000-9000;;;00:33|01:66][tcp;;;qq.com;;]
2080 hao123手游:[tcp;;;hao123.com;;]
2068 4399游戏:[tcp;;;4399.com;;,tcp;;8082;;;;00:16|01:03]
3001 抖音:[udp;;443;;;09:51|10:30|11:34;amemv.com;0]
"""


class MergeOafTest(unittest.TestCase):
    def test_merge(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base, extra, out = root / "base.cfg", root / "extra.cfg", root / "merged.cfg"
            base.write_text(BASE, encoding="utf-8")
            extra.write_text(EXTRA, encoding="utf-8")
            done = subprocess.run([sys.executable, str(TOOL), "--base", str(base),
                                   "--extra", str(extra), "--out", str(out)],
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            lines = out.read_text(encoding="utf-8").splitlines()
            # The base wins: the first application keeps its name and gains
            # one rule, the renamed duplicate is skipped, the new one is kept.
            self.assertIn("2001 王者荣耀:[tcp;;6000-9000;;;00:33|01:66][tcp;;;qq.com;;]", lines)
            self.assertIn("2080 乐逗游戏:[tcp;;;uu.cc;;]", lines)
            self.assertNotIn("hao123手游", "\n".join(lines))
            # Comma separated rules are split and the 7th field signature used.
            self.assertIn("2068 4399游戏:[tcp;;;4399.com;;][tcp;;8082;;;00:16|01:03]", lines)
            # Offset 16 lies beyond the payload head, so the QUIC rule is dropped
            # and the plain text search term never reaches the output.
            self.assertNotIn("抖音", "\n".join(lines))
            self.assertEqual(lines[0], "# airoha-npu-audit merged OpenAppFilter library")


if __name__ == "__main__":
    unittest.main()
