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
#include "tap_l7.h"
#include "npu_audit_abi.h"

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

	/* GRO super-frames do not fit a ring slot and must not shadow the
	 * wire-sized copies of the same segments. */
	uint32_t l3, whole = frame(buf, 0, 1, 443, 517);
	assert(tap_audited_frame(buf, whole, &l3, &proto, &dport, &sport) > 0);
	assert(tap_audited_frame(buf, TAP_SW_FRAME_MAX + 1, &l3, &proto, &dport, &sport) == 0);

	uint8_t count = 0;
	assert(tap_flow_allow(0x12345678, 1000, &count));
	assert(count == 1 && tap_flow_allow(0x12345678, 1001, &count) && count == 2);
	while (count < 6) tap_flow_allow(0x12345678, 1002, &count);
	assert(!tap_flow_allow(0x12345678, 1003, &count));
	assert(tap_flow_allow(0x12345678, 4200, &count) && count == 1);
	assert(tap_flow_allow(0x87654321, 1003, &count) && count == 1);
	/* Two hot flows sharing a bucket must not reset each other's budgets. */
	for (unsigned int i = 0; i < 6; i++) {
		assert(tap_flow_allow(101, 5000 + i, NULL));
		assert(tap_flow_allow(101 + 512, 5000 + i, NULL));
	}
	assert(!tap_flow_allow(101, 5100, NULL));
	assert(!tap_flow_allow(101 + 512, 5100, NULL));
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
	buf[39]--;	/* shorter UDP length */
	assert(tap_packet_key(buf, 34, 17) != udp_key);
	(void)udp_len;
	/* Distinct padded QUIC Initial packets can have equal UDP lengths. */
	frame(buf, 0, 0, 443, 1200);
	udp_key = tap_packet_key(buf, 34, 17);
	buf[42 + 1199] ^= 1;
	assert(tap_packet_key(buf, 34, 17) != udp_key);
	puts("tap tests passed");
	return 0;
}
"""

FILTER_MAIN = r"""
#include "npu_audit_abi.h"
#include <sys/socket.h>
#include <unistd.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tap.h"
#include "tap_l7.h"

static int load(const uint8_t *p, int len, int off, int size, uint32_t *value)
{
	if (off < 0 || off + size > len)
		return -1;
	*value = 0;
	for (int i = 0; i < size; i++)
		*value = (*value << 8) | p[off + i];
	return 0;
}

/* Classic BPF with socket semantics: an out-of-range load makes the kernel
 * return 0, which drops the frame. Only opcodes that exist in classic BPF
 * are accepted here. */
static uint32_t run(const uint8_t *p, int len)
{
	uint32_t a = 0, x = 0, mem[16] = {0}, v;

	for (int pc = 0; pc < tap_filter_len; pc++) {
		const struct sock_filter *i = &tap_filter[pc];
		uint32_t k = i->k;

		switch (i->code) {
		case BPF_LD|BPF_W|BPF_LEN: a = (uint32_t)len; break;
		case BPF_LD|BPF_W|BPF_IMM: a = k; break;
		case BPF_LD|BPF_W|BPF_MEM: assert(k < 16); a = mem[k]; break;
		case BPF_LD|BPF_W|BPF_IND:
			if (load(p, len, (int)x + (int)k, 4, &v)) return 0;
			a = v; break;
		case BPF_LD|BPF_H|BPF_IND:
			if (load(p, len, (int)x + (int)k, 2, &v)) return 0;
			a = v; break;
		case BPF_LD|BPF_B|BPF_IND:
			if (load(p, len, (int)x + (int)k, 1, &v)) return 0;
			a = v; break;
		case BPF_LDX|BPF_W|BPF_IMM: x = k; break;
		case BPF_ST: assert(k < 16); mem[k] = a; break;
		case BPF_ALU|BPF_ADD|BPF_K: a += k; break;
		case BPF_ALU|BPF_ADD|BPF_X: a += x; break;
		case BPF_ALU|BPF_AND|BPF_K: a &= k; break;
		case BPF_ALU|BPF_XOR|BPF_K: a ^= k; break;
		case BPF_ALU|BPF_LSH|BPF_K: a <<= k; break;
	case BPF_ALU|BPF_RSH|BPF_K: a >>= k; break;
		case BPF_ALU|BPF_NEG: a = 0U - a; break;
		case BPF_MISC|BPF_TAX: x = a; break;
		case BPF_MISC|BPF_TXA: a = x; break;
		case BPF_JMP|BPF_JA: pc += (int32_t)k; break;
		case BPF_JMP|BPF_JEQ|BPF_K: pc += (a == k) ? i->jt : i->jf; break;
		case BPF_JMP|BPF_JGT|BPF_K: pc += (a > k) ? i->jt : i->jf; break;
		case BPF_RET|BPF_K: return k;
		default: assert(!"unsupported classic BPF opcode"); return 0;
		}
		assert(pc >= 0 && pc < tap_filter_len);
	}
	return 0;
}

static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

/* Ethernet frame with "tags" VLAN tags (0x88a8 outermost), IPv4 with ihl
 * words or IPv6, and a TCP or UDP header followed by "payload" bytes. All
 * length fields describe the frame exactly. */
static uint32_t build(uint8_t *buf, int v6, int tags, int tcp, int ihl_words,
		      uint16_t sport, uint16_t dport, uint32_t payload)
{
	uint32_t l2 = 12, ip, l4, header = tcp ? 20 : 8;

	memset(buf, 0, 2048);
	for (int tag = tags - 1; tag >= 0; tag--) {
		put16(buf + l2, tag ? 0x88a8 : 0x8100);
		put16(buf + l2 + 2, 100 + tag);
		l2 += 4;
	}
	put16(buf + l2, v6 ? 0x86dd : 0x0800);
	ip = l2 + 2;
	l4 = ip + (v6 ? 40 : (uint32_t)ihl_words * 4);
	if (v6) {
		buf[ip + 6] = tcp ? 6 : 17;
		put16(buf + ip + 4, header + payload);
	} else {
		buf[ip] = (uint8_t)(0x40 | ihl_words);
		buf[ip + 9] = tcp ? 6 : 17;
		put16(buf + ip + 2, l4 - ip + header + payload);
	}
	put16(buf + l4, sport);
	put16(buf + l4 + 2, dport);
	if (tcp) {
		buf[l4 + 12] = 0x50;
	} else {
		put16(buf + l4 + 4, header + payload);
	}
	memset(buf + l4 + header, 0x01, payload);
	if (!tcp && (dport == 443 || dport == 8443) && payload >= 7)
		buf[l4 + header] = 0xc0;
	return l4 + header + payload;
}

struct vector {
	int v6, tags, tcp, ihl_words;
	uint16_t sport, dport;
	uint32_t payload;
	int keep;
};

static const struct vector vectors[] = {
	{ 0, 0, 1, 5, 40000, 443, 517, 1 },	/* TLS ClientHello */
	{ 0, 0, 1, 5, 40000, 443, 0, 0 },	/* SYN, pure ACK */
	{ 0, 0, 1, 5, 443, 51000, 1400, 0 },	/* download data, server to client */
	{ 0, 0, 1, 5, 40000, 22, 100, 0 },	/* not an audited port */
	{ 0, 0, 1, 5, 40000, 853, 100, 0 },	/* DoQ on 853 is not audited */
	{ 0, 0, 1, 6, 40000, 443, 100, 1 },	/* IPv4 options */
	{ 0, 0, 0, 5, 40000, 443, 0, 0 },	/* UDP without payload */
	{ 0, 0, 0, 5, 53, 40000, 60, 0 },	/* DNS reply */
	{ 0, 0, 0, 5, 40000, 53, 40, 1 },	/* DNS query */
	{ 0, 1, 1, 5, 40000, 8080, 30, 1 },	/* 802.1Q */
	{ 0, 2, 0, 5, 40000, 53, 40, 1 },	/* 802.1ad + 802.1Q */
	{ 0, 3, 1, 5, 40000, 443, 30, 0 },	/* three tags */
	{ 1, 0, 0, 0, 53000, 443, 1230, 1 },	/* QUIC Initial */
	{ 1, 0, 0, 0, 53000, 443, 0, 0 },
	{ 1, 0, 1, 0, 40000, 443, 517, 1 },
	{ 1, 1, 0, 0, 53000, 443, 1230, 1 },
};

static void check(struct vector v, uint8_t *buf, uint32_t *len)
{
	uint8_t proto;
	uint16_t dport = 0, sport = 0;
	uint32_t verdict, l3;

	*len = build(buf, v.v6, v.tags, v.tcp, v.ihl_words, v.sport, v.dport, v.payload);
	verdict = run(buf, (int)*len);
	if (verdict != (v.keep ? 0xffffffffU : 0U)) {
		fprintf(stderr, "mismatch v6=%d tags=%d tcp=%d ihl=%d %u->%u payload=%u len=%u keep=%d verdict=%08x",
		       v.v6, v.tags, v.tcp, v.ihl_words, v.sport, v.dport, v.payload, *len, v.keep, verdict);
		assert(0);
	}
	/* Whatever the kernel keeps must also be accepted by the tap. */
	if (v.keep) {
		assert(tap_l4_offset(buf, *len, &proto, &dport, &sport) > 0);
	assert(tap_audited_frame(buf, *len, &l3, &proto, &dport, &sport) > 0);
		assert(dport == v.dport && sport == v.sport);
		assert(proto == (v.tcp ? 6 : 17));
	}
}

int main(void)
{
	uint8_t buf[TAP_SW_FRAME_MAX + 1], proto;
	uint16_t dport, sport;
	uint32_t len, seed = 0x9e3779b9U;

	assert(tap_filter_len > 0 && tap_filter_len < 512);
	/* Exercise Linux's classic filter verifier and the socket queue. */
	int pair[2];
	assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
	assert(!tap_attach_filter(pair[1]));
	len = build(buf, 0, 0, 0, 5, 40000, 443, 1200);
	buf[42] = 0x41;
	assert(send(pair[0], buf, len, 0) == len);
	buf[42] = 0xc1;
	assert(send(pair[0], buf, len, 0) == len);
	assert(recv(pair[1], buf, sizeof(buf), MSG_DONTWAIT) == len);
	assert(buf[42] == 0xc1);
	close(pair[0]);
	close(pair[1]);
	for (size_t index = 0; index < sizeof(vectors) / sizeof(vectors[0]); index++)
		check(vectors[index], buf, &len);
	/* GRO packets cannot fit the software ring. TCP continuation bytes
	 * are arbitrary, even when they look like encrypted TLS records. */
	len = build(buf, 0, 0, 1, 5, 40000, 443, sizeof(buf) - 54);
	buf[54] = 0x17;
	assert(run(buf, (int)len) == 0);
	assert(run(buf, (int)build(buf, 0, 0, 1, 5, 40000, 443, sizeof(buf) - 55)) == 0xffffffffU);
	for (int v6 = 0; v6 < 2; v6++) {
		len = build(buf, v6, 2, 0, 5, 40000, 443, 1200);
		uint8_t *quic = buf + len - 1200;
		quic[0] = 0x42;
		assert(run(buf, (int)len) == 0);
		quic[0] = 0xc1;
		memcpy(quic + 1, "\x00\x00\x00\x01", 4);
		assert(run(buf, (int)len) == 0xffffffffU);
		quic[0] = 0xd2;
		memcpy(quic + 1, "\x6b\x33\x43\xcf", 4);
		assert(run(buf, (int)len) == 0xffffffffU);
	}
	/* Every audited port, both directions of TCP and UDP. */
	const uint16_t ports[] = { 53, 80, 443, 8080, 8443 };
	for (size_t index = 0; index < sizeof(ports) / sizeof(ports[0]); index++) {
		for (int tcp = 0; tcp < 2; tcp++) {
			struct vector v = { 0, 0, tcp, 5, 40000, ports[index], 10, 1 };
			v.keep = tcp || v.dport == 53 || v.dport == 443 || v.dport == 8443;
			check(v, buf, &len);
			v.sport = ports[index]; v.dport = 40000; v.keep = 0;
			check(v, buf, &len);
		}
	}
	/* Replies from an audited port: a TLS handshake record or an HTTP
	 * response is kept, application data is not. */
	for (int v6 = 0; v6 < 2; v6++) {
		uint32_t l3;
		len = build(buf, v6, 0, 1, 5, 443, 51000, 100);
		buf[14 + (v6 ? 40 : 20) + 20] = 0x16;
		assert(run(buf, (int)len) == 0xffffffffU);
		assert(tap_audited_frame(buf, len, &l3, &proto, &dport, &sport) > 0 && dport == 51000);
		buf[14 + (v6 ? 40 : 20) + 20] = 0x17;
		assert(run(buf, (int)len) == 0);
		assert(tap_audited_frame(buf, len, &l3, &proto, &dport, &sport) == 0);
		memcpy(buf + 14 + (v6 ? 40 : 20) + 20, "HTTP/1.1 200 OK", 15);
		assert(run(buf, (int)len) == 0xffffffffU);
		memcpy(buf + 14 + (v6 ? 40 : 20) + 20, "XXXX", 4);
		assert(run(buf, (int)len) == 0);
		len = build(buf, v6, 0, 1, 5, 22, 51000, 100);
		buf[14 + (v6 ? 40 : 20) + 20] = 0x16;
		assert(run(buf, (int)len) == 0);
	}
	/* ARP, ICMP and IPv6 extension headers are not TCP or UDP to a port. */
	memset(buf, 0, sizeof(buf));
	put16(buf + 12, 0x0806);
	assert(run(buf, 60) == 0);
	build(buf, 0, 0, 1, 5, 40000, 443, 100);
	buf[23] = 1;
	assert(run(buf, 54 + 100) == 0);
	build(buf, 1, 0, 1, 0, 40000, 443, 100);
	buf[20] = 0;
	assert(run(buf, 74 + 100) == 0);
	/* Runts, truncated headers and truncated payloads never match. */
	/* A frame cut before the last header byte the filter reads (the TCP
	 * data offset) is dropped by the kernel. Beyond that the filter cannot
	 * see the missing payload and the tap rejects the truncated frame. */
	len = build(buf, 0, 1, 1, 5, 40000, 443, 100);
	for (uint32_t cut = 0; cut < 51; cut++)
		assert(run(buf, (int)cut) == 0);
	for (uint32_t cut = 51; cut < len; cut++)
		assert(tap_l4_offset(buf, cut, &proto, &dport, &sport) == 0);
	assert(run(buf, (int)len) == 0xffffffffU);
	assert(tap_l4_offset(buf, len, &proto, &dport, &sport) > 0);
	/* Consistent frames: random ports, tags, options, lengths and families. */
	for (int iteration = 0; iteration < 20000; iteration++) {
		struct vector v;
		seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
		v.v6 = seed & 1; v.tags = (seed >> 1) % 4; v.tcp = (seed >> 3) & 1;
		v.ihl_words = 5 + (seed >> 4) % 11;
		v.sport = (uint16_t)(seed >> 9); v.dport = (uint16_t)(seed >> 25);
		v.payload = (seed >> 20) % 300;
		v.keep = 0;
		for (size_t index = 0; index < sizeof(ports) / sizeof(ports[0]); index++)
			if (v.dport == ports[index] && v.payload && v.tags < 3 &&
			    (v.tcp || v.dport == 53 ||
			     ((v.dport == 443 || v.dport == 8443) && v.payload >= 7)))
				v.keep = 1;
		check(v, buf, &len);
	}
	/* Arbitrary bytes: the filter never crashes and only answers keep/drop. */
	for (int iteration = 0; iteration < 20000; iteration++) {
		seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
		uint32_t size = seed % sizeof(buf);
		for (uint32_t index = 0; index < size; index++) {
			seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
			buf[index] = (uint8_t)seed;
		}
		uint32_t verdict = run(buf, (int)size);
		assert(verdict == 0 || verdict == 0xffffffffU);
		if (verdict)
			assert(tap_l4_offset(buf, size, &proto, &dport, &sport) == 0 ||
			       tap_l4_offset(buf, size, &proto, &dport, &sport) > 0);
	}
	puts("tap filter tests passed");
	return 0;
}
"""


class TapFilterTest(unittest.TestCase):
    def test_generated_array_matches_tap_c(self):
        source = (SRC / "tap.c").read_text()
        generated = subprocess.run(
            ["python3", str(SRC.parent / "tools/gen_tap_filter.py")],
            capture_output=True, text=True, check=True).stdout.strip().replace(chr(9), "")
        start = source.index("const struct sock_filter tap_filter[] = {")
        array = source[start:source.index("};", start)]
        body = chr(10).join(line.strip() for line in array.splitlines()[1:])
        self.assertEqual(body, generated)

    def test_filter_keeps_only_client_requests_to_audited_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = pathlib.Path(tmp) / "filter_main.c"
            main.write_text(FILTER_MAIN)
            binary = pathlib.Path(tmp) / "tap_filter_test"
            build = subprocess.run(
                ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-D_GNU_SOURCE", "-I", str(SRC), "-I", str(ABI),
                 str(SRC / "tap.c"), str(SRC / "tap_l7.c"), str(main), "-o", str(binary)],
                capture_output=True, text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)

RING_MAIN = r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "tap.c"

int main(void)
{
	/* Verify cipher_off regression: sid_len=0, cs_len=44 (> off=41) must not underflow. */
	static const uint8_t sni_ext[] = {
		0x00, 0x00, 0x00, 0x0f, 0x00, 0x0d, 0x00, 0x00, 0x0a,
		'w', 'w', 'w', '.', 'a', 'b', '.', 'c', 'o', 'm'
	};
	uint8_t hello[256];
	uint32_t pos = 0;
	memset(hello, 0, sizeof(hello));
	hello[pos++] = 0x16; hello[pos++] = 0x03; hello[pos++] = 0x03;
	pos += 2; /* rec_len */
	hello[pos++] = 0x01;
	pos += 3; /* hs_len */
	hello[pos++] = 0x03; hello[pos++] = 0x03;
	pos += 32; /* random */
	hello[pos++] = 0; /* sid_len = 0 */
	hello[pos++] = 0; hello[pos++] = 44; /* cs_len = 44 > off=41! */
	for (uint32_t i = 0; i < 44; i++) hello[pos++] = (uint8_t)(i + 1);
	hello[pos++] = 1; hello[pos++] = 0; /* compression */
	hello[pos++] = 0; hello[pos++] = (uint8_t)sizeof(sni_ext);
	memcpy(hello + pos, sni_ext, sizeof(sni_ext));
	pos += (uint32_t)sizeof(sni_ext);
	uint32_t hs_len = pos - 9;
	hello[6] = (uint8_t)(hs_len >> 16);
	hello[7] = (uint8_t)(hs_len >> 8);
	hello[8] = (uint8_t)hs_len;
	uint32_t rec_len = pos - 5;
	hello[3] = (uint8_t)(rec_len >> 8);
	hello[4] = (uint8_t)rec_len;

	uint8_t pkt[512];
	memset(pkt, 0, sizeof(pkt));
	pkt[12] = 0x08; pkt[13] = 0x00;
	pkt[14] = 0x45;
	uint32_t tot = 40 + pos;
	pkt[16] = (uint8_t)(tot >> 8); pkt[17] = (uint8_t)tot;
	pkt[23] = 6;
	pkt[26] = 192; pkt[27] = 168; pkt[28] = 8; pkt[29] = 44;
	pkt[30] = 1; pkt[31] = 1; pkt[32] = 1; pkt[33] = 1;
	pkt[34] = 0xc0; pkt[35] = 0x00;
	pkt[36] = 0x01; pkt[37] = 0xbb;
	pkt[46] = 0x50;
	memcpy(pkt + 54, hello, pos);

	struct tap_parsed_pkt parsed;
	assert(tap_parse_packet(pkt, 54 + pos, &parsed) == 1);
	assert(parsed.l7_type == NPU_AUDIT_L7_TLS_SNI);
	assert(strcmp(parsed.host, "www.ab.com") == 0);
	assert(parsed.aux_u16 != 0);

	/* Verify ignored sources */
	uint32_t v4_lb[4] = {0x7f000001U, 0, 0, 0};
	uint32_t v4_ok[4] = {0xc0a8082cU, 0, 0, 0};
	uint32_t v6_lb[4] = {0, 0, 0, 1};
	uint32_t v6_ll[4] = {0xfe800000U, 0, 0, 1};
	uint32_t v6_ok[4] = {0x20010db8U, 0, 0, 2};
	assert(tap_src_is_ignored(4, v4_lb) == 1);
	assert(tap_src_is_ignored(4, v4_ok) == 0);
	assert(tap_src_is_ignored(6, v6_lb) == 1);
	assert(tap_src_is_ignored(6, v6_ll) == 1);
	assert(tap_src_is_ignored(6, v6_ok) == 0);

	/* Verify tmpfs ring publish & dedup (zero NPU SHM I/O). */
	FILE *file = tmpfile();
	assert(file);
	int fd = fileno(file);
	struct tap_ring_hdr hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.magic = TAP_RING_MAGIC;
	hdr.capacity = TAP_RING_CAP;
	assert(ftruncate(fd, (off_t)(sizeof(hdr) + TAP_RING_CAP * sizeof(struct tap_ring_slot))) == 0);
	assert(tap_publish_parsed(fd, &hdr, pkt, 54 + pos, 1000) == 1);
	assert(hdr.write_idx == 1 && hdr.forwarded == 1 && hdr.l7_tls == 1);
	/* Duplicate within 3s dedup window must not emit another event */
	assert(tap_publish_parsed(fd, &hdr, pkt, 54 + pos, 2000) == 0);
	assert(hdr.write_idx == 1);
	/* After dedup window expires it emits again */
	assert(tap_publish_parsed(fd, &hdr, pkt, 54 + pos, 5000) == 1);
	assert(hdr.write_idx == 2);
	struct tap_ring_slot slot;
	assert(tap_transfer(fd, &slot, sizeof(slot), (off_t)sizeof(hdr), 0) == 0);
	assert(slot.seq == 1 && slot.ev.seq == 1 && slot.ev.l7_type == NPU_AUDIT_L7_TLS_SNI);
	assert(slot.ev.qdma_id == NPU_AUDIT_PREBIND_QDMA_ID && slot.ev.foe_hash == NPU_AUDIT_FOE_PREBIND);
	assert(strncmp(slot.ev.host, "www.ab.com", 10) == 0);
	fclose(file);
	return 0;
}
"""


class TapTest(unittest.TestCase):
    def test_userspace_l7_ring_and_cipher_off_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = pathlib.Path(tmp) / "ring.c"
            main.write_text(RING_MAIN)
            binary = main.with_suffix("")
            subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                            "-D_GNU_SOURCE", "-I", str(SRC), "-I", str(ABI),
                            str(main), str(SRC / "tap_l7.c"), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

    def test_frame_classifier_and_flow_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = pathlib.Path(tmp) / "main.c"
            main.write_text(MAIN)
            binary = pathlib.Path(tmp) / "tap_test"
            build = subprocess.run(
                ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-D_GNU_SOURCE", "-I", str(SRC), "-I", str(ABI),
                 str(SRC / "tap.c"), str(SRC / "tap_l7.c"), str(main), "-o", str(binary)],
                capture_output=True, text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)


STREAM_MAIN = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "tap.h"
#include "tap_l7.h"
#include "npu_audit_abi.h"

#define SPORT 40000
#define DPORT 443

/* Ethernet + IPv4 or IPv6 + TCP segment carrying the payload bytes at
 * "offset" of "data", with TCP sequence "seq". */
static uint32_t segment(uint8_t *buf, int v6, uint32_t seq, uint16_t sport,
			const uint8_t *data, uint32_t offset, uint32_t count)
{
	uint32_t ip = 14, l4 = ip + (v6 ? 40 : 20), total = (v6 ? 0 : 20) + 20 + count;

	memset(buf, 0, 4096);
	buf[12] = v6 ? 0x86 : 0x08;
	buf[13] = v6 ? 0xdd : 0x00;
	if (!v6) {
		buf[ip] = 0x45;
		buf[ip + 2] = (uint8_t)(total >> 8);
		buf[ip + 3] = (uint8_t)total;
		buf[ip + 9] = 6;
	} else {
		buf[ip] = 0x60;
		buf[ip + 4] = (uint8_t)((20 + count) >> 8);
		buf[ip + 5] = (uint8_t)(20 + count);
		buf[ip + 6] = 6;
	}
	buf[l4] = (uint8_t)(sport >> 8);
	buf[l4 + 1] = (uint8_t)sport;
	buf[l4 + 2] = (uint8_t)(DPORT >> 8);
	buf[l4 + 3] = (uint8_t)DPORT;
	buf[l4 + 4] = (uint8_t)(seq >> 24);
	buf[l4 + 5] = (uint8_t)(seq >> 16);
	buf[l4 + 6] = (uint8_t)(seq >> 8);
	buf[l4 + 7] = (uint8_t)seq;
	buf[l4 + 12] = 0x50;
	memcpy(buf + l4 + 20, data + offset, count);
	return l4 + 20 + count;
}

static uint32_t be16(const uint8_t *p) { return ((uint32_t)p[0] << 8) | p[1]; }

int main(void)
{
	static uint8_t hello[TAP_SW_FRAME_MAX], seg[4096];
	uint8_t proto;
	uint16_t dport = 0, sport = 0;
	const uint8_t *out;
	uint32_t len, len1, len2, out_len, now = 100000;

	for (uint32_t index = 0; index < sizeof(hello); index++)
		hello[index] = (uint8_t)(index * 7 + 3);

	for (int v6 = 0; v6 < 2; v6++) {
		uint32_t key = 0x1111 + (uint32_t)v6, header = v6 ? 74 : 54;
		uint32_t ip = 14, first = 1448, rest = 257;

		/* A 1705-byte ClientHello split into two wire segments. */
		len1 = segment(seg, v6, 1000, SPORT, hello, 0, first);
		out = tap_stream_frame(seg, len1, ip, ip + (v6 ? 40 : 20), 6, key, now, &out_len);
		assert(out_len == header + first && memcmp(out + header, hello, first) == 0);
		assert(tap_l4_offset(out, out_len, &proto, &dport, &sport) > 0);
		now += 1;
		len2 = segment(seg, v6, 1000 + first, SPORT, hello, first, rest);
		out = tap_stream_frame(seg, len2, ip, ip + (v6 ? 40 : 20), 6, key, now, &out_len);
		assert(out_len == header + first + rest);
		assert(memcmp(out + header, hello, first + rest) == 0);
		assert(tap_l4_offset(out, out_len, &proto, &dport, &sport) > 0 && dport == DPORT);
		if (v6)
			assert(be16(out + ip + 4) == 20 + first + rest);
		else
			assert(be16(out + ip + 2) == 40 + first + rest);

		/* The next segment can carry different TCP options. Append its
		 * payload at the original frame's header boundary. */
		len = segment(seg, v6, 1000 + first + rest, SPORT, hello, first + rest, 16);
		memmove(seg + header + 4, seg + header, 16);
		memset(seg + header, 0, 4);
		seg[header - 8] = 0x60;
		seg[ip + (v6 ? 5 : 3)] += 4;
		out = tap_stream_frame(seg, len + 4, ip, header - 20, 6, key, now, &out_len);
		assert(out_len == header + first + rest + 16);
		assert(!memcmp(out + header, hello, first + rest + 16));
		len2 = segment(seg, v6, 1000 + first, SPORT, hello, first, rest);

		/* A retransmission or a gap is published as received. */
		out = tap_stream_frame(seg, len2, ip, ip + (v6 ? 40 : 20), 6, key, now, &out_len);
		assert(out == seg && out_len == len2);
		len = segment(seg, v6, 9000, SPORT, hello, 0, 10);
		out = tap_stream_frame(seg, len, ip, ip + (v6 ? 40 : 20), 6, key, now, &out_len);
		assert(out == seg && out_len == len);

		/* Another flow starts a new stream, so does the window expiring. */
		len1 = segment(seg, v6, 1000, SPORT, hello, 0, first);
		out = tap_stream_frame(seg, len1, ip, ip + (v6 ? 40 : 20), 6, key + 1, now, &out_len);
		assert(out_len == header + first);
		now += 3000;
		out = tap_stream_frame(seg, len1, ip, ip + (v6 ? 40 : 20), 6, key, now, &out_len);
		assert(out_len == header + first);

		/* Past a ring slot the segment is published as received. */
		now += 3000;
		now += 3000;
		out = tap_stream_frame(seg, len1, ip, ip + (v6 ? 40 : 20), 6, key, now + 1, &out_len);
		assert(out_len == header + first);
		len2 = segment(seg, v6, 1000 + first, SPORT, hello, 0, 1100);
		out = tap_stream_frame(seg, len2, ip, ip + (v6 ? 40 : 20), 6, key, now + 2, &out_len);
		assert(out == seg && out_len == len2);
		now += 3000;
	}

	/* UDP is never stitched. */
	memset(seg, 0, sizeof(seg));
	seg[12] = 0x08;
	seg[14] = 0x45;
	seg[22] = 17;
	seg[36] = (uint8_t)(DPORT >> 8);
	seg[37] = (uint8_t)DPORT;
	out = tap_stream_frame(seg, 80, 14, 34, 17, 0x2222, now, &out_len);
	assert(out == seg && out_len == 80);
	puts("tap stream tests passed");
	return 0;
}
"""


class TapStreamTest(unittest.TestCase):
    """TCP segments of a flow are stitched into one frame."""

    def test_segments_are_stitched_in_sequence_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = pathlib.Path(tmp) / "stream_main.c"
            main.write_text(STREAM_MAIN)
            binary = pathlib.Path(tmp) / "tap_stream_test"
            build = subprocess.run(
                ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-D_GNU_SOURCE", "-I", str(SRC), "-I", str(ABI),
                 str(SRC / "tap.c"), str(SRC / "tap_l7.c"), str(main), "-o", str(binary)],
                capture_output=True, text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)


if __name__ == "__main__":
    unittest.main()

