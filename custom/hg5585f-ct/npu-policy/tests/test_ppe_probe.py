#!/usr/bin/env python3
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import textwrap
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = ROOT / "probes" / "ppe-probe.sh"
POLICYCTL = ROOT / "files" / "usr" / "sbin" / "npu-policyctl"


class PpeProbeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        )
        self.root = pathlib.Path(self.temp.name)
        self.counter_file = self.root / "counters"
        self.evidence_file = self.root / "evidence.json"
        self.restore_marker = self.root / "restored"
        self.helper = self.root / "traffic-helper"
        self.restore_helper = self.root / "restore-helper"
        self._write_counters(100, 100, 0, 20, 0)
        self._write_executable(self.restore_helper, f"""
            #!/bin/sh
            printf '%s\n' "$*" > "{self.restore_marker}"
        """)

    def tearDown(self):
        self.temp.cleanup()

    def _write_executable(self, path, body):
        path.write_text(textwrap.dedent(body).lstrip())
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def _write_counters(self, hits, cpu, duplicates, rx17, timeouts):
        self.counter_file.write_text(textwrap.dedent(f"""
            ppe_hits={hits}
            ppe_bytes={hits * 128}
            wan_packets={hits}
            linux_cpu_packets={cpu}
            linux_cpu_duplicates={duplicates}
            rx17_dma={rx17}
            tx_timeout={timeouts}
        """))

    def _write_helper(self, failure=False, hits=10, duplicates=0, rx17=20):
        if failure:
            action = "exit 7"
        else:
            action = textwrap.dedent(f"""
                cat > "{self.counter_file}" <<'EOF'
                ppe_hits={100 + hits}
                ppe_bytes={(100 + hits) * 128}
                wan_packets={100 + hits}
                linux_cpu_packets=110
                linux_cpu_duplicates={duplicates}
                rx17_dma={rx17}
                tx_timeout=0
                EOF
            """).strip()
        self._write_executable(self.helper, f"""
            #!/bin/sh
            {action}
        """)

    def _run(self, probe):
        env = os.environ.copy()
        env.update({
            "NPU_PPE_COUNTER_FILE": str(self.counter_file),
            "NPU_PPE_TRAFFIC_HELPER": str(self.helper),
            "NPU_PPE_RESTORE_HELPER": str(self.restore_helper),
            "NPU_PPE_EVIDENCE_FILE": str(self.evidence_file),
        })
        return subprocess.run(
            [
                "/bin/sh", str(PROBE), probe,
                "--dst", "141.95.207.211",
                "--proto", "tcp",
                "--dport", "443",
                "--count", "10",
            ],
            env=env,
            text=True,
            capture_output=True,
        )

    def test_ppe_inject_requires_one_hit_per_packet_without_duplicate(self):
        self._write_helper()
        result = self._run("ppe-inject")
        self.assertEqual(result.returncode, 0, result.stderr)
        evidence = json.loads(self.evidence_file.read_text())
        self.assertEqual(evidence["probe"], "ppe-inject")
        self.assertEqual(evidence["flow"], {
            "dst": "141.95.207.211", "proto": "tcp", "dport": 443,
        })
        self.assertEqual(evidence["requested_packets"], 10)
        self.assertEqual(evidence["delta"]["ppe_hits"], 10)
        self.assertTrue(evidence["pass"])
        self.assertTrue(evidence["restore_ok"])
        self.assertEqual(self.restore_marker.read_text().strip(), "ppe-inject")

    def test_ppe_inject_fails_when_ppe_hit_is_missing(self):
        self._write_helper(hits=0)
        result = self._run("ppe-inject")
        self.assertNotEqual(result.returncode, 0)
        evidence = json.loads(self.evidence_file.read_text())
        self.assertFalse(evidence["pass"])
        self.assertIn("ppe_hit_mismatch", evidence["failures"])

    def test_ppe_inject_fails_on_cpu_duplicate_or_rx17_reentry(self):
        self._write_helper(duplicates=1, rx17=21)
        result = self._run("ppe-inject")
        self.assertNotEqual(result.returncode, 0)
        evidence = json.loads(self.evidence_file.read_text())
        self.assertIn("cpu_duplicate", evidence["failures"])
        self.assertIn("rx17_reentry", evidence["failures"])

    def test_foe_first_requires_ppe_hits_and_no_rx17_movement(self):
        self._write_helper()
        result = self._run("foe-first")
        self.assertEqual(result.returncode, 0, result.stderr)
        evidence = json.loads(self.evidence_file.read_text())
        self.assertTrue(evidence["pass"])
        self.assertEqual(evidence["delta"]["ppe_hits"], 10)
        self.assertEqual(evidence["delta"]["rx17_dma"], 0)

    def test_restore_runs_when_traffic_generation_fails(self):
        self._write_helper(failure=True)
        result = self._run("foe-first")
        self.assertNotEqual(result.returncode, 0)
        evidence = json.loads(self.evidence_file.read_text())
        self.assertFalse(evidence["pass"])
        self.assertTrue(evidence["restore_ok"])
        self.assertEqual(self.restore_marker.read_text().strip(), "foe-first")

    def test_policyctl_delegates_probe_arguments_to_installed_probe(self):
        log = self.root / "probe.args"
        fake_probe = self.root / "fake-probe"
        self._write_executable(fake_probe, f"""
            #!/bin/sh
            printf '%s\n' "$*" > "{log}"
        """)
        env = os.environ.copy()
        env["NPU_PPE_PROBE"] = str(fake_probe)
        result = subprocess.run(
            [
                "/bin/sh", str(POLICYCTL), "probe", "foe-first",
                "--dst", "141.95.207.211", "--proto", "tcp",
                "--dport", "443", "--count", "10",
            ],
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            log.read_text().strip(),
            "foe-first --dst 141.95.207.211 --proto tcp --dport 443 --count 10",
        )


if __name__ == "__main__":
    unittest.main()
