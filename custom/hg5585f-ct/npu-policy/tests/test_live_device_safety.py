#!/usr/bin/env python3
import os
import pathlib
import re
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
IFC_PROBE = ROOT / "npu-policy" / "ifc-prefix-probe.sh"
NPU_VERIFY = ROOT / "npu-fw" / "verify-npu-amp.sh"


class LiveDeviceSafetyTest(unittest.TestCase):
    def test_direct_ifc_register_probe_is_retired(self):
        result = subprocess.run(
            ["/bin/sh", str(IFC_PROBE)],
            text=True,
            capture_output=True,
        )

        self.assertEqual(result.returncode, 78, result.stderr)
        self.assertIn("REFUSED", result.stderr)
        self.assertIn("LIVE_DEVICE_SAFETY.md", result.stderr)

    def test_npu_amp_verification_does_not_write_physical_memory(self):
        script = NPU_VERIFY.read_text()

        self.assertIsNone(
            re.search(r"(?m)^\s*devmem(?:\s|$)", script),
            "verify-npu-amp.sh must use tunnel_shm debugfs, not devmem",
        )
        self.assertIn('$DBG/tunnel_shm', script)
        self.assertIn("trap cleanup EXIT", script)
        self.assertIn("shm_write32", script)
        self.assertIn("shm_read32", script)

    def test_npu_amp_verifier_uses_an_installed_hex_decoder(self):
        script = NPU_VERIFY.read_text()

        self.assertIn("hexdump", script)
        self.assertIsNone(re.search(r"\bod\b", script))

    def test_npu_amp_shm_io_round_trips_in_a_scoped_directory(self):
        with tempfile.TemporaryDirectory() as tempdir:
            shm = pathlib.Path(tempdir) / "tunnel_shm"
            shm.write_bytes(b"\0" * 64)
            bindir = pathlib.Path(tempdir) / "bin"
            bindir.mkdir()
            hexdump = bindir / "hexdump"
            hexdump.write_text(
                "#!/usr/bin/python3\n"
                "import sys\n"
                "sys.stdout.write(sys.stdin.buffer.read().hex())\n"
            )
            hexdump.chmod(0o755)
            result = subprocess.run(
                ["/bin/sh", str(NPU_VERIFY), "--self-test-shm"],
                env={
                    "PATH": f"{bindir}:/usr/bin:/bin",
                    "NPU_AMP_DEBUGFS": tempdir,
                },
                text=True,
                capture_output=True,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            fd = os.open(shm, os.O_RDONLY)
            try:
                contents = os.pread(fd, 64, 0)
                self.assertEqual(
                    contents[0x10:0x14], b"\xef\xcd\xab\x89",
                    (result.stdout, result.stderr, contents.hex(), tempdir),
                )
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()
