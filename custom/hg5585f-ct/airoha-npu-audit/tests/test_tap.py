#!/usr/bin/env python3
"""Host tests for the first-packet tap's frame classifier."""

import pathlib
import subprocess
import tempfile
import unittest

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
ABI = pathlib.Path(__file__).resolve().parents[2] / "npu-fw/audit"

MAIN = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "tap.h"

static uint32_t frame(uint8_t *buf, int v6, int tcp, uint16_t dport, int payload)
{
	uint32_t l2 = 14, ip, l4;
	memset(buf, 0, 2048);
	buf[12] = 0x86; buf[13] = 0xdd;
	if (!v6) { buf[12] = 0x08; buf[13] = 0x00; }
	ip = l2;
	if (v6) {
		buf[ip + 6] = tcp ? 6 : 17;
		l4 = ip + 40;
	} else {
		buf[ip] = 0x45;
		buf[ip + 9] = tcp ? 6 : 17;
		l4 = ip + 20;
	}
	buf[l4 + 2] = dport >> 8; buf[l4 + 3] = dport & 255;
	if (tcp) {
		buf[l4 + 12] = 0x50;
		if (v6) { buf[ip + 4] = (20 + payload) >> 8; buf[ip + 5] = (20 + payload) & 255; }
		else { buf[ip + 2] = (40 + payload) >> 8; buf[ip + 3] = (40 + payload) & 255; }
		if (!v6) { buf[ip + 2] = (28 + payload) >> 8; buf[ip + 3] = (28 + payload) & 255; }
	} else {
		buf[l4 + 4] = (8 + payload) >> 8; buf[l4 + 5] = (8 + payload) & 255;
		if (!v6) { buf[ip + 2] = (28 + payload) >> 8; buf[ip + 3] = (28 + payload) & 255; }
	}
	return l4 + (tcp ? 20 : 8) + payload;
}

int main(void)
{
	uint8_t buf[2048];
	uint8_t proto;
	uint16_t dport, sport;

	assert(tap_l4_offset(buf, frame(buf, 0, 1, 443, 517), &proto, &dport, &sport) > 0);
	assert(proto == 6 && dport == 443);
	assert(tap_l4_offset(buf, frame(buf, 1, 1, 443, 517), &proto, &dport, &sport) > 0);
	assert(tap_l4_offset(buf, frame(buf, 0, 0, 53, 40), &proto, &dport, &sport) > 0);
	assert(proto == 17 && dport == 53);
	/* SYN / pure ACK, non-audited port, and truncated frames are ignored. */
	assert(tap_l4_offset(buf, frame(buf, 0, 1, 443, 0), &proto, &dport, &sport) == 0);
	assert(tap_l4_offset(buf, frame(buf, 0, 1, 22, 100), &proto, &dport, &sport) == 0);
	assert(tap_l4_offset(buf, frame(buf, 0, 1, 443, 517) - 100, &proto, &dport, &sport) == 0);
	assert(tap_l4_offset(buf, frame(buf, 0, 0, 443, 0), &proto, &dport, &sport) == 0);
	/* One VLAN tag before IPv4. */
	uint32_t len = frame(buf, 0, 1, 8080, 30);
	memmove(buf + 18, buf + 14, len - 14);
	buf[12] = 0x81; buf[13] = 0x00; buf[16] = 0x08; buf[17] = 0x00;
	assert(tap_l4_offset(buf, len + 4, &proto, &dport, &sport) > 0 && dport == 8080);

	uint8_t count = 0;
	assert(tap_flow_allow(0x12345678, 1000, &count));
	assert(count == 1 && tap_flow_allow(0x12345678, 1001, &count) && count == 2);
	while (count < 6) tap_flow_allow(0x12345678, 1002, &count);
	assert(!tap_flow_allow(0x12345678, 1003, &count));
	assert(tap_flow_allow(0x12345678, 4200, &count) && count == 1);
	assert(tap_flow_allow(0x87654321, 1003, &count) && count == 1);
	assert(!tap_packet_duplicate(0x01020304, 1000));
	assert(tap_packet_duplicate(0x01020304, 1001));
	assert(!tap_packet_duplicate(0x01020305, 1002));
	assert(!tap_packet_duplicate(0x01020304, 3200));
	/* NAT rewrites addresses and the UDP checksum; both copies are one packet. */
	uint32_t tcp_len = frame(buf, 0, 1, 443, 517);
	uint32_t seq_key = tap_packet_key(buf, 34, 6);
	buf[26] ^= 0xff; buf[30] ^= 0xff;
	assert(tap_packet_key(buf, 34, 6) == seq_key);
	buf[38] ^= 0x01;	/* TCP sequence */
	assert(tap_packet_key(buf, 34, 6) != seq_key);
	(void)tcp_len;
	uint32_t udp_len = frame(buf, 0, 0, 53, 40);
	uint32_t udp_key = tap_packet_key(buf, 34, 17);
	buf[26] ^= 0xff; buf[30] ^= 0xff; buf[40] ^= 0xff; buf[41] ^= 0xff;
	assert(tap_packet_key(buf, 34, 17) == udp_key);
	buf[38] ^= 0x01;	/* UDP length */
	assert(tap_packet_key(buf, 34, 17) != udp_key);
	(void)udp_len;
	puts("tap tests passed");
	return 0;
}
"""


class TapTest(unittest.TestCase):
    def test_frame_classifier_and_flow_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = pathlib.Path(tmp) / "main.c"
            main.write_text(MAIN)
            binary = pathlib.Path(tmp) / "tap_test"
            build = subprocess.run(
                ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-D_GNU_SOURCE", "-I", str(SRC), "-I", str(ABI),
                 str(SRC / "tap.c"), str(main), "-o", str(binary)],
                capture_output=True, text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)


if __name__ == "__main__":
    unittest.main()

