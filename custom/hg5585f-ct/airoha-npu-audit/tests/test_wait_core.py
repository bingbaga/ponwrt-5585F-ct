#!/usr/bin/env python3
"""wait_core() must not accept the header a warm reboot left behind."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

PACKAGE = Path(__file__).resolve().parents[1]

FIXTURE = r"""
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint32_t u32;
#define NPU_AUDIT_MAGIC 0x4e505541
#define NPU_AUDIT_ABI_VERSION 3
#define NPU_AUDIT_STATE_RUNNING 2
#define NPU_AUDIT_OFF_CORE6_HDR 0x4f000
struct npu_audit_hdr { u32 magic, version, ctrl, max_sample, port_scan, fanout, flood, window;
	u32 core4_state, core5_state, core4_heartbeat, core5_heartbeat, core4_error, core5_error; };
struct npu_audit_core6_hdr { u32 core6_state, core6_heartbeat, loops, core6_error; };
static uint8_t image[0x50000];
static unsigned int polls;
/* 0: the core boots three polls in, 1: it never runs, 2: it is already alive. */
static int mode;
static int transfer(int fd, void *buf, size_t len, size_t offset, bool write) {
	(void)fd;
	if (write) return -1;
	memcpy(buf, image + offset, len);
	return 0;
}
static void pause_poll(void) {
	polls++;
	struct npu_audit_hdr *h = (void *)image;
	if (mode == 0) {
		/* The core boots three polls in: it zeroes the header, then runs. */
		if (polls == 3) memset(image, 0, sizeof(struct npu_audit_hdr));
		if (polls > 3) {
			h->magic = NPU_AUDIT_MAGIC; h->version = NPU_AUDIT_ABI_VERSION;
			h->core5_state = h->core4_state = NPU_AUDIT_STATE_RUNNING;
			h->core5_heartbeat = h->core4_heartbeat = polls;
		}
	} else if (mode == 2) {
		h->core5_heartbeat = h->core4_heartbeat = polls;
	}
}
static void stale_header(void) {
	struct npu_audit_hdr *h = (void *)image;
	memset(image, 0, sizeof(image));
	h->magic = NPU_AUDIT_MAGIC; h->version = NPU_AUDIT_ABI_VERSION;
	h->core5_state = h->core4_state = NPU_AUDIT_STATE_RUNNING;
	h->core5_heartbeat = h->core4_heartbeat = 7;
}
static void live_header(void) {
	struct npu_audit_hdr *h = (void *)image;
	memset(image, 0, sizeof(image));
	h->magic = NPU_AUDIT_MAGIC; h->version = NPU_AUDIT_ABI_VERSION;
	h->core5_state = NPU_AUDIT_STATE_RUNNING;
}
"""

CASES = r"""
int main(void) {
	/* Warm reboot: the old header still says RUNNING with a frozen heartbeat. */
	stale_header();
	polls = 0; mode = 0;
	if (wait_core(0, 5) || polls < 5) return 1;
	/* A core that never advances its heartbeat times out. */
	stale_header();
	polls = 0; mode = 1;
	if (!wait_core(0, 5) || errno != ETIMEDOUT || polls != 50) return 2;
	/* A live core is accepted on the second poll. */
	live_header();
	polls = 100; mode = 2;
	if (wait_core(0, 5) || polls != 101) return 3;
	return 0;
}
"""


class WaitCoreTest(unittest.TestCase):
    def test_stale_header_from_warm_reboot_is_not_accepted(self):
        source = (PACKAGE / "src/airoha-npu-audit.c").read_text()
        start = source.index("static int wait_core(int fd, unsigned int core)")
        wait_core = source[start:source.index("\n}\n", start) + 3]
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "wait.c"
            program.write_text(FIXTURE + wait_core + CASES)
            binary = program.with_suffix("")
            subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-Wno-unused-parameter", str(program), "-o", str(binary)], check=True)
            done = subprocess.run([str(binary)])
            self.assertEqual(done.returncode, 0, f"wait_core scenario {done.returncode} failed")


if __name__ == "__main__":
    unittest.main()
