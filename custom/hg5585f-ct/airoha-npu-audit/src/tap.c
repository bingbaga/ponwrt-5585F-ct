/* First-packet tap: forwards slow-path frames to NPU Core 5.
 *
 * FOE binding happens about half a second after a flow starts, so the RX16
 * DPI copy never sees ClientHello, DNS queries or QUIC Initial packets. Those
 * packets are delivered to the CPU anyway. This tap copies the raw frames of
 * audited ports into a shared-memory ring; Core 5 parses them with the same
 * engine as RX16. No protocol parsing happens here.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "npu_audit_abi.h"
#include "tap.h"
#include "tap_l7.h"

#define TAP_BUDGET 64
#define TAP_FRAME_MAX 4096
#define TAP_FLOW_CAP 512
#define TAP_FLOW_WAYS 4
#define TAP_FLOW_MAX_PKTS 6
#define TAP_FLOW_WINDOW_MS 3000
#define TAP_PACKET_CAP 1024
#define TAP_PACKET_WINDOW_MS 2000
#define TAP_STREAM_CAP 64
#define TAP_STREAM_WINDOW_MS 3000
#define TAP_EVENT_DEDUP_CAP 256
#define TAP_EVENT_DEDUP_WINDOW_MS 3000

static const char *const tap_default_interfaces[] = {
	"br-lan", "eth0", "lan1", "lan2", "lan3", "lan4",
	"phy0-ap0", "phy1-ap0",
};

struct tap_flow {
	uint32_t key;
	uint32_t last_ms;
	uint8_t count;
};

static struct tap_flow flows[TAP_FLOW_CAP / TAP_FLOW_WAYS][TAP_FLOW_WAYS];

struct tap_packet {
	uint32_t key;
	uint32_t seen_ms;
};

static struct tap_packet packets[TAP_PACKET_CAP];
static volatile sig_atomic_t tap_stop;

static void tap_on_signal(int signal_number)
{
	(void)signal_number;
	tap_stop = 1;
}

static uint32_t tap_be32(const uint8_t *p);

static uint16_t tap_be16(const uint8_t *p)
{
	return (uint16_t)((p[0] << 8) | p[1]);
}

static int tap_audited_port(uint16_t port)
{
	return port == 53 || port == 80 || port == 443 ||
	       port == 8080 || port == 8443;
}

int tap_offsets(const uint8_t *frame, uint32_t len, uint32_t *l3,
		  uint8_t *proto,
		  uint16_t *dport, uint16_t *sport)
{
	uint32_t eth = 12, ip, l4, payload = 0, doff = 0;
	uint16_t etype;

	if (len < 34)
		return 0;
	etype = tap_be16(frame + eth);
	while ((etype == ETH_P_8021Q || etype == ETH_P_8021AD) && len >= eth + 6) {
		eth += 4;
		etype = tap_be16(frame + eth);
	}
	if (etype != ETH_P_IP && etype != ETH_P_IPV6)
		return 0;
	ip = eth + 2;
	*l3 = ip;
	if (etype == ETH_P_IP) {
		uint32_t ihl, total;

		if (len < ip + 20)
			return 0;
		ihl = (frame[ip] & 0x0f) * 4;
		total = tap_be16(frame + ip + 2);
		if (ihl < 20 || total < ihl || ip + total > len)
			return 0;
		*proto = frame[ip + 9];
		l4 = ip + ihl;
		payload = total - ihl;
	} else {
		uint32_t plen;

		if (len < ip + 40)
			return 0;
		*proto = frame[ip + 6];
		plen = tap_be16(frame + ip + 4);
		l4 = ip + 40;
		if (l4 + plen > len)
			return 0;
		payload = plen;
	}
	if (*proto == IPPROTO_TCP) {

		if (payload < 20)
			return 0;
		doff = (frame[l4 + 12] >> 4) * 4;
		if (doff < 20 || doff > payload)
			return 0;
		payload -= doff;
	} else if (*proto == IPPROTO_UDP) {
		uint32_t ulen;

		if (payload < 8)
			return 0;
		ulen = tap_be16(frame + l4 + 4);
		if (ulen < 8 || ulen > payload)
			return 0;
		payload = ulen - 8;
	} else {
		return 0;
	}
	/* First packets without payload (SYN, handshakes, pure ACKs) carry
	 * nothing to classify. */
	if (!payload)
		return 0;
	*dport = tap_be16(frame + l4 + 2);
	*sport = tap_be16(frame + l4);
	if (tap_audited_port(*dport))
		return (int)l4;
	/* Replies from an audited port carry the plaintext certificate of TLS 1.2
	 * (a handshake record) and the headers of an HTTP response; the kernel
	 * prefilter keeps exactly these. */
	if (*proto == IPPROTO_TCP && tap_audited_port(*sport) &&
	    (frame[l4 + doff] == 0x16 ||
	     (payload >= 4 && tap_be32(frame + l4 + doff) == 0x48545450U)))
		return (int)l4;
	return 0;
}

int tap_l4_offset(const uint8_t *frame, uint32_t len, uint8_t *proto,
			  uint16_t *dport, uint16_t *sport)
{
	uint32_t l3;

	return tap_offsets(frame, len, &l3, proto, dport, sport);
}

int tap_flow_allow(uint32_t key, uint32_t now_ms, uint8_t *count)
{
	/* A collision must not immediately rearm an active bulk flow. */
	struct tap_flow *bucket = flows[(key >> 1) % (TAP_FLOW_CAP / TAP_FLOW_WAYS)];
	struct tap_flow *flow = bucket;

	for (unsigned int i = 0; i < TAP_FLOW_WAYS; i++) {
		if (bucket[i].key == key || !bucket[i].count) {
			flow = &bucket[i];
			break;
		}
		if (now_ms - bucket[i].last_ms > now_ms - flow->last_ms)
			flow = &bucket[i];
	}

	if (flow->key != key ||
	    (uint32_t)(now_ms - flow->last_ms) >= TAP_FLOW_WINDOW_MS) {
		flow->key = key;
		flow->count = 0;
	}
	flow->last_ms = now_ms;
	if (flow->count >= TAP_FLOW_MAX_PKTS)
		return 0;
	flow->count++;
	if (count)
		*count = flow->count;
	return 1;
}

/* Frames the ring can hold and that carry an audited payload. GRO and GSO
 * hand over super-frames larger than a ring slot; they are skipped before
 * the duplicate check so that the wire-sized copies of the same segments,
 * which fit, are still forwarded. */
int tap_audited_frame(const uint8_t *frame, uint32_t len, uint32_t *l3, uint8_t *proto,
		      uint16_t *dport, uint16_t *sport)
{
	if (len > TAP_SW_FRAME_MAX)
		return 0;
	return tap_offsets(frame, len, l3, proto, dport, sport);
}

int tap_packet_duplicate(uint32_t key, uint32_t now_ms)
{
	struct tap_packet *packet = &packets[key % TAP_PACKET_CAP];

	if (packet->key == key &&
	    (uint32_t)(now_ms - packet->seen_ms) < TAP_PACKET_WINDOW_MS)
		return 1;
	packet->key = key;
	packet->seen_ms = now_ms;
	return 0;
}

/* Identity of one packet: ports plus TCP sequence, or ports and length for
 * UDP plus a payload sample. Addresses and the UDP checksum change across
 * NAT. The caller has validated the transport length in tap_offsets(). */
uint32_t tap_packet_key(const uint8_t *frame, uint32_t l4, uint8_t proto)
{
	uint32_t key = 2166136261U + proto;
	uint32_t span = proto == IPPROTO_TCP ? 8U : 6U;

	for (uint32_t offset = 0; offset < span; offset++)
		key = (key ^ frame[l4 + offset]) * 16777619U;
	if (proto == IPPROTO_UDP) {
		uint32_t end = l4 + tap_be16(frame + l4 + 4);

		/* Equal-length DNS requests and padded QUIC Initials need
		 * distinct keys. Include the DNS ID and the trailing tag. */
		for (uint32_t i = l4 + 8; i < end && i < l4 + 10; i++)
			key = (key ^ frame[i]) * 16777619U;
		for (uint32_t i = 0; i < 8 && end > l4 + 10 + i; i++)
			key = (key ^ frame[end - 1 - i]) * 16777619U;
	}
	return key ? key : 1U;
}

/* Kernel prefilter, generated by tools/gen_tap_filter.py. X always holds the
 * offset 12 bytes before the ethertype, so the IP header starts at X + 14
 * (after any VLAN tags); scratch words hold: M0 = IPv4 header length,
 * M1 = that X offset, M2 = L4 offset, M3 = TCP data offset and M4 = IPv4
 * protocol. A load past the end of a frame makes the kernel return 0, which
 * drops the frame.
 *
 * Keep TCP request segments and selected TLS/HTTP replies, DNS requests
 * and QUIC long headers. Reject oversized copies before socket queueing.
 */
#define TAP_BPF_ACCEPT 0xffffffffU

const struct sock_filter tap_filter[] = {
	/*   0 */ BPF_STMT(BPF_LDX|BPF_W|BPF_IMM, 0),
	/*   1 */ BPF_STMT(BPF_LD|BPF_W|BPF_IMM, 0),
	/*   2 */ BPF_STMT(BPF_ST, 3),
	/*   3 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 12),
	/*   4 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x8100, 4, 0),
	/*   5 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x88a8, 3, 0),
	/*   6 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x0800, 18, 0),
	/*   7 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x86dd, 67, 0),
	/*   8 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/*   9 */ BPF_STMT(BPF_MISC|BPF_TXA, 0),
	/*  10 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_K, 4),
	/*  11 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  12 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 12),
	/*  13 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x8100, 4, 0),
	/*  14 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x88a8, 3, 0),
	/*  15 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x0800, 9, 0),
	/*  16 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x86dd, 58, 0),
	/*  17 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/*  18 */ BPF_STMT(BPF_MISC|BPF_TXA, 0),
	/*  19 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_K, 4),
	/*  20 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  21 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 12),
	/*  22 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x0800, 2, 0),
	/*  23 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0x86dd, 51, 0),
	/*  24 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/*  25 */ BPF_STMT(BPF_MISC|BPF_TXA, 0),
	/*  26 */ BPF_STMT(BPF_ST, 1),
	/*  27 */ BPF_STMT(BPF_LD|BPF_B|BPF_IND, 23),
	/*  28 */ BPF_STMT(BPF_ST, 4),
	/*  29 */ BPF_STMT(BPF_LD|BPF_B|BPF_IND, 14),
	/*  30 */ BPF_STMT(BPF_ALU|BPF_AND|BPF_K, 15),
	/*  31 */ BPF_STMT(BPF_ALU|BPF_LSH|BPF_K, 2),
	/*  32 */ BPF_STMT(BPF_ST, 0),
	/*  33 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 1),
	/*  34 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_K, 14),
	/*  35 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  36 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 0),
	/*  37 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_X, 0),
	/*  38 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  39 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 4),
	/*  40 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 6, 2, 0),
	/*  41 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 17, 24, 0),
	/*  42 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/*  43 */ BPF_STMT(BPF_MISC|BPF_TXA, 0),
	/*  44 */ BPF_STMT(BPF_ST, 2),
	/*  45 */ BPF_STMT(BPF_LD|BPF_B|BPF_IND, 12),
	/*  46 */ BPF_STMT(BPF_ALU|BPF_RSH|BPF_K, 4),
	/*  47 */ BPF_STMT(BPF_ALU|BPF_LSH|BPF_K, 2),
	/*  48 */ BPF_STMT(BPF_ST, 3),
	/*  49 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 1),
	/*  50 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_K, 16),
	/*  51 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  52 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 0),
	/*  53 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  54 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 0),
	/*  55 */ BPF_STMT(BPF_ALU|BPF_NEG, 0),
	/*  56 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_X, 0),
	/*  57 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  58 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 3),
	/*  59 */ BPF_STMT(BPF_ALU|BPF_NEG, 0),
	/*  60 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_X, 0),
	/*  61 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0, 0, 1),
	/*  62 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/*  63 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 2),
	/*  64 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  65 */ BPF_STMT(BPF_JMP|BPF_JA, 41),
	/*  66 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 1),
	/*  67 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_K, 14),
	/*  68 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  69 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 0),
	/*  70 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_X, 0),
	/*  71 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  72 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 4),
	/*  73 */ BPF_JUMP(BPF_JMP|BPF_JGT|BPF_K, 8, 33, 0),
	/*  74 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/*  75 */ BPF_STMT(BPF_LD|BPF_B|BPF_IND, 20),
	/*  76 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 6, 2, 0),
	/*  77 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 17, 23, 0),
	/*  78 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/*  79 */ BPF_STMT(BPF_MISC|BPF_TXA, 0),
	/*  80 */ BPF_STMT(BPF_ST, 1),
	/*  81 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_K, 54),
	/*  82 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  83 */ BPF_STMT(BPF_MISC|BPF_TXA, 0),
	/*  84 */ BPF_STMT(BPF_ST, 2),
	/*  85 */ BPF_STMT(BPF_LD|BPF_B|BPF_IND, 12),
	/*  86 */ BPF_STMT(BPF_ALU|BPF_RSH|BPF_K, 4),
	/*  87 */ BPF_STMT(BPF_ALU|BPF_LSH|BPF_K, 2),
	/*  88 */ BPF_STMT(BPF_ST, 3),
	/*  89 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 1),
	/*  90 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  91 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 18),
	/*  92 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/*  93 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 3),
	/*  94 */ BPF_STMT(BPF_ALU|BPF_NEG, 0),
	/*  95 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_X, 0),
	/*  96 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0, 0, 1),
	/*  97 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/*  98 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 2),
	/*  99 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/* 100 */ BPF_STMT(BPF_JMP|BPF_JA, 6),
	/* 101 */ BPF_STMT(BPF_MISC|BPF_TXA, 0),
	/* 102 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_K, 54),
	/* 103 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/* 104 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 4),
	/* 105 */ BPF_JUMP(BPF_JMP|BPF_JGT|BPF_K, 8, 1, 0),
	/* 106 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/* 107 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 3),
	/* 108 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0, 20, 0),
	/* 109 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 2),
	/* 110 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 53, 27, 0),
	/* 111 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 80, 26, 0),
	/* 112 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 443, 25, 0),
	/* 113 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 8080, 24, 0),
	/* 114 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 8443, 23, 0),
	/* 115 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 0),
	/* 116 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 80, 4, 0),
	/* 117 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 443, 3, 0),
	/* 118 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 8080, 2, 0),
	/* 119 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 8443, 1, 0),
	/* 120 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/* 121 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 3),
	/* 122 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_X, 0),
	/* 123 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/* 124 */ BPF_STMT(BPF_LD|BPF_B|BPF_IND, 0),
	/* 125 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 22, 12, 0),
	/* 126 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 0),
	/* 127 */ BPF_STMT(BPF_ALU|BPF_XOR|BPF_K, 18516),
	/* 128 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0, 9, 12),
	/* 129 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 2),
	/* 130 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 53, 7, 0),
	/* 131 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 443, 1, 0),
	/* 132 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 8443, 0, 8),
	/* 133 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 4),
	/* 134 */ BPF_JUMP(BPF_JMP|BPF_JGT|BPF_K, 14, 0, 6),
	/* 135 */ BPF_STMT(BPF_LD|BPF_B|BPF_IND, 8),
	/* 136 */ BPF_STMT(BPF_ALU|BPF_AND|BPF_K, 192),
	/* 137 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 192, 0, 3),
	/* 138 */ BPF_STMT(BPF_LD|BPF_W|BPF_LEN, 0),
	/* 139 */ BPF_JUMP(BPF_JMP|BPF_JGT|BPF_K, TAP_SW_FRAME_MAX, 1, 0),
	/* 140 */ BPF_STMT(BPF_RET|BPF_K, TAP_BPF_ACCEPT),
	/* 141 */ BPF_STMT(BPF_RET|BPF_K, 0),
};
const uint16_t tap_filter_len = (uint16_t)(sizeof(tap_filter) / sizeof(tap_filter[0]));

int tap_attach_filter(int fd)
{
	struct sock_fprog program = { .len = tap_filter_len, .filter = (struct sock_filter *)tap_filter };

	return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program));
}

struct tap_stream {
	uint32_t key;
	uint32_t next_seq;
	uint32_t last_ms;
	uint16_t header_len;
	uint16_t ip_offset;
	uint16_t bytes;
	uint8_t frame[TAP_SW_FRAME_MAX];
};

static struct tap_stream streams[TAP_STREAM_CAP];

static uint32_t tap_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

/* Frame to publish for an audited TCP segment. A post-quantum ClientHello is
 * longer than one segment (1448 bytes of payload) and its server_name comes
 * after the key share, and the taps do not all see the GRO-merged copy: the
 * bridge port delivered the two wire segments while a socket bound to br-lan
 * saw them merged. So the first segments of a flow are stitched in sequence
 * order into one frame that still ends at the last received byte. Anything
 * out of order, a retransmission, UDP, or a stream longer than a ring slot
 * is published as received. */
const uint8_t *tap_stream_frame(const uint8_t *frame, uint32_t len,
					uint32_t l3, uint32_t l4, uint8_t proto,
					uint32_t key, uint32_t now_ms,
					uint32_t *out_len)
{
	struct tap_stream *stream = &streams[key % TAP_STREAM_CAP];
	uint32_t doff, seq, payload, header, end;

	*out_len = len;
	if (proto != IPPROTO_TCP)
		return frame;
	/* Ethernet padding is not part of the TCP sequence space. */
	if (frame[l3] >> 4 == 6U)
		end = l3 + 40 + tap_be16(frame + l3 + 4);
	else
		end = l3 + tap_be16(frame + l3 + 2);
	doff = (frame[l4 + 12] >> 4) * 4U;
	seq = tap_be32(frame + l4 + 4);
	header = l4 + doff;
	if (end > len || end <= header || end > TAP_SW_FRAME_MAX)
		return frame;
	payload = end - header;
	if (stream->key != key ||
	    (uint32_t)(now_ms - stream->last_ms) >= TAP_STREAM_WINDOW_MS) {
		stream->key = key;
		stream->next_seq = seq;
		stream->bytes = 0;
	}
	stream->last_ms = now_ms;
	if (seq != stream->next_seq)
		return frame;
	if (!stream->bytes) {
		memcpy(stream->frame, frame, header);
		stream->header_len = (uint16_t)header;
		stream->ip_offset = (uint16_t)l3;
	}
	if (stream->header_len + stream->bytes + payload > sizeof(stream->frame))
		return frame;
	memcpy(stream->frame + stream->header_len + stream->bytes, frame + header, payload);
	stream->bytes = (uint16_t)(stream->bytes + payload);
	stream->next_seq += payload;
	*out_len = stream->header_len + stream->bytes;
	l3 = stream->ip_offset;
	if (stream->frame[l3] >> 4 == 6U) {
		uint32_t plen = *out_len - l3 - 40;

		stream->frame[l3 + 4] = (uint8_t)(plen >> 8);
		stream->frame[l3 + 5] = (uint8_t)plen;
	} else {
		uint32_t total = *out_len - l3;
		stream->frame[l3 + 2] = (uint8_t)(total >> 8);
		stream->frame[l3 + 3] = (uint8_t)total;
	}
	return stream->frame;
}

/* Flow identity: addresses and ports, without per-packet fields. */
static uint32_t tap_flow_key(const uint8_t *frame, uint32_t l3, uint32_t l4, uint8_t proto)
{
	uint32_t key = 5381U + proto;

	int ipv6 = frame[l3] >> 4 == 6;
	const uint8_t *addresses = frame + l3 + (ipv6 ? 8 : 12);
	unsigned int bytes = ipv6 ? 32 : 8;

	for (unsigned int i = 0; i < bytes; i++)
		key = (key ^ addresses[i]) * 16777619U;
	for (unsigned int i = 0; i < 4; i++)
		key = (key ^ frame[l4 + i]) * 16777619U;
	return key | 1U;
}

static uint32_t tap_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint32_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

static int tap_transfer(int fd, const void *buffer, size_t length, off_t offset,
			int writing)
{
	const uint8_t *bytes = buffer;

	while (length) {
		ssize_t done = writing ? pwrite(fd, bytes, length, offset)
				       : pread(fd, (void *)bytes, length, offset);

		if (done < 0 && errno == EINTR)
			continue;
		if (done <= 0)
			return -1;
		bytes += done;
		offset += done;
		length -= (size_t)done;
	}
	return 0;
}

struct tap_event_dedup {
	uint32_t key;
	uint32_t ms;
};

static struct tap_event_dedup event_dedup[TAP_EVENT_DEDUP_CAP];

static int tap_event_recent(const struct tap_parsed_pkt *pkt, uint32_t now_ms)
{
	uint32_t key = 2166136261U ^ pkt->l7_type ^ ((uint32_t)pkt->ip_ver << 8) ^
		       (uint32_t)pkt->proto_l4;

	for (uint32_t i = 0; i < 4U; i++) {
		key = (key ^ pkt->src_ip[i]) * 16777619U;
		key = (key ^ pkt->dst_ip[i]) * 16777619U;
	}
	key = (key ^ pkt->src_port) * 16777619U;
	key = (key ^ pkt->dst_port) * 16777619U;
	for (uint32_t i = 0; i < pkt->host_len && i < sizeof(pkt->host); i++)
		key = (key ^ (uint8_t)pkt->host[i]) * 16777619U;
	key |= 1U;
	struct tap_event_dedup *slot = &event_dedup[key & (TAP_EVENT_DEDUP_CAP - 1U)];
	if (slot->key == key && (uint32_t)(now_ms - slot->ms) < TAP_EVENT_DEDUP_WINDOW_MS)
		return 1;
	slot->key = key;
	slot->ms = now_ms;
	return 0;
}

static int tap_ring_open(const char *path, struct tap_ring_hdr *hdr)
{
	size_t total = sizeof(*hdr) + TAP_RING_CAP * sizeof(struct tap_ring_slot);
	int fd = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	if (ftruncate(fd, (off_t)total)) {
		close(fd);
		return -1;
	}
	memset(hdr, 0, sizeof(*hdr));
	hdr->magic = TAP_RING_MAGIC;
	hdr->capacity = TAP_RING_CAP;
	hdr->pid = (uint32_t)getpid();
	if (tap_transfer(fd, hdr, sizeof(*hdr), 0, 1)) {
		close(fd);
		return -1;
	}
	return fd;
}

static int tap_publish_parsed(int ring_fd, struct tap_ring_hdr *hdr,
			      const uint8_t *frame, uint32_t len, uint32_t now_ms)
{
	struct tap_parsed_pkt pkt;
	struct tap_ring_slot slot;
	if (!tap_parse_packet(frame, len, &pkt))
		return 0;
	if (tap_src_is_ignored(pkt.ip_ver, pkt.src_ip))
		return 0;
	if (pkt.l7_type == NPU_AUDIT_L7_NONE) {
		hdr->l7_other++;
		return 0;
	}
	if (pkt.l7_type == NPU_AUDIT_L7_TLS_SNI ||
	    pkt.l7_type == NPU_AUDIT_L7_TLS_NO_SNI ||
	    pkt.l7_type == NPU_AUDIT_L7_TLS_CERT)
		hdr->l7_tls++;
	else if (pkt.l7_type == NPU_AUDIT_L7_HTTP_HOST)
		hdr->l7_http++;
	else if (pkt.l7_type == NPU_AUDIT_L7_DNS_QUERY)
		hdr->l7_dns++;
	else if (pkt.l7_type == NPU_AUDIT_L7_QUIC_INIT ||
		 pkt.l7_type == NPU_AUDIT_L7_QUIC_SNI)
		hdr->l7_quic++;
	else
		hdr->l7_other++;

	if (tap_event_recent(&pkt, now_ms))
		return 0;

	memset(&slot, 0, sizeof(slot));
	slot.ev.ts_ms = now_ms;
	slot.ev.qdma_id = NPU_AUDIT_PREBIND_QDMA_ID;
	slot.ev.foe_hash = NPU_AUDIT_FOE_PREBIND;
	slot.ev.crsn = 0x1bU;
	slot.ev.sport = 0xfeU;
	slot.ev.proto_l4 = pkt.proto_l4;
	slot.ev.l7_type = pkt.l7_type;
	slot.ev.pkt_len = (uint16_t)(len > 65535U ? 65535U : len);
	slot.ev.ip_ver = pkt.ip_ver;
	slot.ev.dpi_cleared = 1U;
	slot.ev.flags = pkt.flags | ((uint32_t)pkt.payload_head_len << NPU_AUDIT_L7_FLAG_PLEN_SHIFT);
	for (uint32_t i = 0; i < 4U; i++) {
		slot.ev.src_ip[i] = pkt.src_ip[i];
		slot.ev.dst_ip[i] = pkt.dst_ip[i];
	}
	slot.ev.src_port = pkt.src_port;
	slot.ev.dst_port = pkt.dst_port;
	slot.ev.aux_u16 = pkt.aux_u16;
	slot.ev.host_len = pkt.host_len;
	if (pkt.host_len) {
		size_t n = pkt.host_len < sizeof(slot.ev.host) ? pkt.host_len : sizeof(slot.ev.host);
		memcpy(slot.ev.host, pkt.host, n);
	}
	if (pkt.payload_head_len) {
		size_t n = pkt.payload_head_len < sizeof(slot.ev.payload_head) ?
			   pkt.payload_head_len : sizeof(slot.ev.payload_head);
		memcpy(slot.ev.payload_head, pkt.payload_head, n);
	}
	if (pkt.l7_type == NPU_AUDIT_L7_HTTP_HOST && pkt.target_len &&
	    pkt.target_off < len && pkt.target_len <= len - pkt.target_off) {
		uint16_t tlen = pkt.target_len < sizeof(slot.target.text) ?
				pkt.target_len : (uint16_t)sizeof(slot.target.text);
		slot.target.len = tlen;
		memcpy(slot.target.text, frame + pkt.target_off, tlen);
	}

	uint32_t widx = hdr->write_idx;
	off_t pos = (off_t)(sizeof(*hdr) + (widx % TAP_RING_CAP) * sizeof(slot));
	uint32_t zero_seq = 0;
	uint32_t new_seq = widx + 1U;
	if (tap_transfer(ring_fd, &zero_seq, sizeof(zero_seq), pos, 1))
		return -1;
	slot.seq = new_seq;
	slot.ev.seq = new_seq;
	if (tap_transfer(ring_fd, &slot.ev, sizeof(slot) - sizeof(slot.seq),
			 pos + (off_t)sizeof(slot.seq), 1) ||
	    tap_transfer(ring_fd, &new_seq, sizeof(new_seq), pos, 1))
		return -1;
	hdr->write_idx = new_seq;
	hdr->forwarded++;
	return 1;
}

static int tap_add_interface(int fd, const char *name)
{
	struct sockaddr_ll address;
	unsigned int index = if_nametoindex(name);

	if (!index)
		return 1;	/* optional port: not present on every board */
	memset(&address, 0, sizeof(address));
	address.sll_family = AF_PACKET;
	address.sll_protocol = htons(ETH_P_ALL);
	address.sll_ifindex = (int)index;
	return bind(fd, (struct sockaddr *)&address, sizeof(address));
}

int run_tap(int argc, char **argv)
{
	const char *interfaces[16];
	const char *ring_path = TAP_RING_PATH;
	unsigned int count = 0;
	struct tap_ring_hdr hdr;
	struct pollfd waiters[16] = {0};
	uint8_t frame[TAP_FRAME_MAX];
	struct sigaction action;
	int ring_fd = -1, sockets = 0, result = 0, rcvbuf = 262144;
	uint32_t last_flush_ms = 0;

	for (int index = 0; index < argc; index += 2) {
		if (index + 1 >= argc) {
			fprintf(stderr, "usage: airoha-npu-audit tap [--ifname NAME]... [--ring PATH]\n");
			return 2;
		}
		if (!strcmp(argv[index], "--ifname") && count < 16) {
			interfaces[count++] = argv[index + 1];
		} else if (!strcmp(argv[index], "--ring")) {
			ring_path = argv[index + 1];
		} else {
			fprintf(stderr, "usage: airoha-npu-audit tap [--ifname NAME]... [--ring PATH]\n");
			return 2;
		}
	}
	if (!count) {
		for (unsigned int index = 0;
		     index < sizeof(tap_default_interfaces) / sizeof(tap_default_interfaces[0]);
		     index++)
			interfaces[count++] = tap_default_interfaces[index];
	}

	ring_fd = tap_ring_open(ring_path, &hdr);
	if (ring_fd < 0) {
		perror(ring_path);
		return 1;
	}

	for (unsigned int index = 0; index < count; index++) {
		int sock = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
		int bound;

		if (sock < 0) {
			perror("tap: packet socket");
			result = 1;
			goto out;
		}
		setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
		if (tap_attach_filter(sock)) {
			perror("tap: packet filter");
			close(sock);
			result = 1;
			goto out;
		}
		bound = tap_add_interface(sock, interfaces[index]);
		if (bound < 0) {
			perror(interfaces[index]);
			close(sock);
			result = 1;
			goto out;
		}
		if (bound > 0) {
			close(sock);
			continue;
		}
		waiters[sockets].fd = sock;
		waiters[sockets].events = POLLIN;
		sockets++;
	}
	if (!sockets) {
		fprintf(stderr, "tap: no configured interface is available\n");
		result = 1;
		goto out;
	}

	memset(&action, 0, sizeof(action));
	action.sa_handler = tap_on_signal;
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);

	while (!tap_stop) {
		int ready = poll(waiters, sockets, 200);
		int dirty = 0;
		uint32_t now_ms = tap_now_ms();

		if (ready < 0 && errno != EINTR)
			break;
		for (int index = 0; index < sockets && !tap_stop; index++) {
			unsigned int budget = TAP_BUDGET;

			if (!(waiters[index].revents & POLLIN))
				continue;
			while (budget-- && !tap_stop) {
				const uint8_t *publish;
				uint32_t publish_len;
				int published;
				uint8_t proto;
				uint16_t dport = 0, sport = 0;
				uint32_t key, flow, l4, l3;
				ssize_t length = recv(waiters[index].fd, frame, sizeof(frame),
						      MSG_DONTWAIT);

				if (length < 0)
					break;
				hdr.seen++;
				l4 = (uint32_t)tap_audited_frame(frame, (uint32_t)length, &l3, &proto,
							&dport, &sport);
				if (!l4)
					continue;
				key = tap_packet_key(frame, l4, proto);
				now_ms = tap_now_ms();
				if (tap_packet_duplicate(key, now_ms))
					continue;
				flow = tap_flow_key(frame, l3, l4, proto);
				if (!tap_flow_allow(flow, now_ms, NULL)) {
					hdr.budget_drops++;
					dirty = 1;
					continue;
				}
				publish = tap_stream_frame(frame, (uint32_t)length, l3, l4, proto,
							   flow, now_ms, &publish_len);
				published = tap_publish_parsed(ring_fd, &hdr, publish, publish_len, now_ms);
				if (published < 0) {
					result = 1;
					goto out;
				}
				if (published > 0)
					dirty = 1;
			}
		}
		if (dirty || (uint32_t)(now_ms - last_flush_ms) >= 1000U) {
			if (tap_transfer(ring_fd, &hdr, sizeof(hdr), 0, 1)) {
				result = 1;
				goto out;
			}
			last_flush_ms = now_ms;
		}
	}
out:
	(void)tap_transfer(ring_fd, &hdr, sizeof(hdr), 0, 1);
	printf("{\"seen\":%u,\"forwarded\":%u,\"budget_drops\":%u,\"l7_tls\":%u,\"l7_http\":%u,\"l7_dns\":%u,\"l7_quic\":%u}\n",
	       hdr.seen, hdr.forwarded, hdr.budget_drops, hdr.l7_tls, hdr.l7_http, hdr.l7_dns, hdr.l7_quic);
	while (sockets > 0)
		close(waiters[--sockets].fd);
	if (ring_fd >= 0)
		close(ring_fd);
	return result;
}
