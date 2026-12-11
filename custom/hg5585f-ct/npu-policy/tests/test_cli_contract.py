#!/usr/bin/env python3
import os
import pathlib
import stat
import subprocess
import tempfile
import textwrap
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
POLICYCTL = ROOT / "files" / "usr" / "sbin" / "npu-policyctl"


class CliContractTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        )
        self.root = pathlib.Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.config = self.root / "npu_policy"
        self.log = self.root / "calls.log"
        self.config.write_text(textwrap.dedent("""
            config policy 'main'
                option enabled '1'
                option ingress 'br-lan'
                option source '192.168.99.0/24'
                option destination '192.168.199.0/24'
                option protocol 'udp'
                option dst_port_min '20000'
                option dst_port_max '30000'
                option mark '0x100'
                option egress 'lan4'
                option next_hop '192.168.99.254'
                option dec_ttl '1'
        """))
        self._write_stub("uci", """
            #!/bin/sh
            for key do :; done
            case "$key" in
                *.enabled) echo 1 ;;
                *.ingress) echo br-lan ;;
                *.source)
                    if grep -q '192.168.99.0/99' "$NPU_POLICY_CONFIG"; then
                        echo 192.168.99.0/99
                    else
                        echo 192.168.99.0/24
                    fi
                    ;;
                *.destination) echo 192.168.199.0/24 ;;
                *.protocol) echo udp ;;
                *.dst_port_min) echo 20000 ;;
                *.dst_port_max) echo 30000 ;;
                *.mark) echo 0x100 ;;
                *.egress) echo lan4 ;;
                *.next_hop) echo 192.168.99.254 ;;
                *.dec_ttl) echo 1 ;;
                *) exit 1 ;;
            esac
        """)
        self._write_stub("nft", """
            #!/bin/sh
            printf 'nft %s\n' "$*" >> "$NPU_TEST_LOG"
        """)
        self._write_stub("ip", """
            #!/bin/sh
            printf 'ip %s\n' "$*" >> "$NPU_TEST_LOG"
        """)
        self._write_stub("npu-policy-netlink", """
            #!/bin/sh
            printf 'netlink %s\n' "$*" >> "$NPU_TEST_LOG"
            exit "${NPU_NETLINK_EXIT:-0}"
        """)

    def tearDown(self):
        self.temp.cleanup()

    def _write_stub(self, name, body):
        path = self.bin / name
        path.write_text(textwrap.dedent(body).lstrip())
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def _run(self, action, extra_env=None):
        env = os.environ.copy()
        env.update({
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "NPU_POLICY_CONFIG": str(self.config),
            "NPU_NETLINK": str(self.bin / "npu-policy-netlink"),
            "NPU_TEST_LOG": str(self.log),
            "NPU_POLICY_STATE": str(self.root / "state"),
        })
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["/bin/sh", str(POLICYCTL), action],
            env=env,
            text=True,
            capture_output=True,
        )

    def test_apply_sends_validation_ready_netlink_message(self):
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("netlink set", calls)
        self.assertIn("--src-ip 192.168.99.0 --src-plen 24", calls)
        self.assertIn("--dst-ip 192.168.199.0 --dst-plen 24", calls)
        self.assertIn("--protocol 17", calls)
        self.assertIn("--dport-min 20000 --dport-max 30000", calls)
        self.assertIn("nft -f", calls)
        self.assertIn("nft delete table inet npu_policy", calls)

    def test_netlink_failure_keeps_nftables_and_policy_route(self):
        result = self._run("apply", {"NPU_NETLINK_EXIT": "1"})
        self.assertNotEqual(result.returncode, 0)
        calls = self.log.read_text()
        self.assertIn("nft -f", calls)
        self.assertIn("ip rule add priority 100 fwmark 0x100/0x100 table 100", calls)
        self.assertIn("ip route replace default via 192.168.99.254 dev lan4 table 100", calls)
        self.assertEqual(calls.count("nft delete table inet npu_policy"), 1)

    def test_invalid_cidr_never_calls_backend(self):
        self.config.write_text(self.config.read_text().replace(
            "192.168.99.0/24", "192.168.99.0/99"
        ))
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        calls = self.log.read_text() if self.log.exists() else ""
        self.assertNotIn("netlink set", calls)


if __name__ == "__main__":
    unittest.main()
