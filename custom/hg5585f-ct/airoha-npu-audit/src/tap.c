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

#ifndef DEBUGFS_ROOT
#define DEBUGFS_ROOT "/sys/kernel/debug"
#endif
#define TAP_SHM DEBUGFS_ROOT "/airoha_npu_aux/shm"

#define TAP_BUDGET 64
#define TAP_FRAME_MAX 4096
#define TAP_FLOW_CAP 512
#define TAP_FLOW_MAX_PKTS 6
#define TAP_FLOW_WINDOW_MS 3000
#define TAP_PACKET_CAP 1024
#define TAP_PACKET_WINDOW_MS 2000
#define TAP_STREAM_CAP 64
#define TAP_STREAM_WINDOW_MS 3000

static const char *const tap_default_interfaces[] = {
	"br-lan", "eth0", "lan1", "lan2", "lan3", "lan4",
	"phy0-ap0", "phy1-ap0",
};

struct tap_flow {
	uint32_t key;
	uint32_t last_ms;
	uint8_t count;
};

static struct tap_flow flows[TAP_FLOW_CAP];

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
	while ((etype == ETH_P_8021Q || etype == ETH_P_8021AD) && len >= eth + 4) {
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
	    (frame[l4 + doff] == 0x16 || tap_be32(frame + l4 + doff) == 0x48545450U))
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
	struct tap_flow *flow = &flows[key % TAP_FLOW_CAP];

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
	if (len > NPU_AUDIT_SW_FRAME_MAX)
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
 * UDP. Addresses and the UDP checksum are excluded because NAT changes them
 * between the ingress and egress copies of the same frame. */
uint32_t tap_packet_key(const uint8_t *frame, uint32_t l4, uint8_t proto)
{
	uint32_t key = 2166136261U + proto;
	uint32_t span = proto == IPPROTO_TCP ? 8U : 6U;

	for (uint32_t offset = 0; offset < span; offset++)
		key = (key ^ frame[l4 + offset]) * 16777619U;
	return key | 1U;
}

/* Kernel prefilter, generated by tools/gen_tap_filter.py. X always holds the
 * offset 12 bytes before the ethertype, so the IP header starts at X + 14
 * (after any VLAN tags); scratch words hold: M0 = IPv4 header length,
 * M1 = that X offset, M2 = L4 offset, M3 = TCP data offset and M4 = IPv4
 * protocol. A load past the end of a frame makes the kernel return 0, which
 * drops the frame.
 *
 * Only payload-bearing TCP or UDP packets to an audited destination port are
 * kept: requests carry the identity (TLS SNI, HTTP Host, DNS query, QUIC
 * Initial), while replies, pure ACKs and other protocols are dropped here so
 * that floods and download data cannot push first packets out of the socket
 * queue.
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
	/* 107 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 2),
	/* 108 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 53, 18, 0),
	/* 109 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 80, 17, 0),
	/* 110 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 443, 16, 0),
	/* 111 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 8080, 15, 0),
	/* 112 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 8443, 14, 0),
	/* 113 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 0),
	/* 114 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 80, 4, 0),
	/* 115 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 443, 3, 0),
	/* 116 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 8080, 2, 0),
	/* 117 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 8443, 1, 0),
	/* 118 */ BPF_STMT(BPF_RET|BPF_K, 0),
	/* 119 */ BPF_STMT(BPF_LD|BPF_W|BPF_MEM, 3),
	/* 120 */ BPF_STMT(BPF_ALU|BPF_ADD|BPF_X, 0),
	/* 121 */ BPF_STMT(BPF_MISC|BPF_TAX, 0),
	/* 122 */ BPF_STMT(BPF_LD|BPF_B|BPF_IND, 0),
	/* 123 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 22, 3, 0),
	/* 124 */ BPF_STMT(BPF_LD|BPF_H|BPF_IND, 0),
	/* 125 */ BPF_STMT(BPF_ALU|BPF_XOR|BPF_K, 18516),
	/* 126 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0, 0, 1),
	/* 127 */ BPF_STMT(BPF_RET|BPF_K, TAP_BPF_ACCEPT),
	/* 128 */ BPF_STMT(BPF_RET|BPF_K, 0),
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
	uint16_t bytes;
	uint8_t frame[NPU_AUDIT_SW_FRAME_MAX];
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
	uint32_t ihl, doff, seq, payload, header, limit;

	*out_len = len;
	if (proto != IPPROTO_TCP)
		return frame;
	ihl = (frame[l3] & 0x0f) * 4U;
	if (frame[l3] >> 4 == 6U)
		ihl = 40U;
	doff = (frame[l4 + 12] >> 4) * 4U;
	seq = tap_be32(frame + l4 + 4);
	header = l4 + doff;
	payload = len - header;
	limit = NPU_AUDIT_SW_FRAME_MAX - header;
	if (stream->key != key ||
	    (uint32_t)(now_ms - stream->last_ms) >= TAP_STREAM_WINDOW_MS) {
		stream->key = key;
		stream->next_seq = seq;
		stream->bytes = 0;
	}
	stream->last_ms = now_ms;
	if (seq != stream->next_seq || payload > limit - stream->bytes)
		return frame;
	if (!stream->bytes) {
		memcpy(stream->frame, frame, header);
		stream->header_len = (uint16_t)header;
	}
	memcpy(stream->frame + header + stream->bytes, frame + header, payload);
	stream->bytes = (uint16_t)(stream->bytes + payload);
	stream->next_seq += payload;
	if (frame[l3] >> 4 == 6U) {
		uint32_t plen = doff + stream->bytes;

		stream->frame[l3 + 4] = (uint8_t)(plen >> 8);
		stream->frame[l3 + 5] = (uint8_t)plen;
	} else {
		uint32_t total = ihl + doff + stream->bytes;
		stream->frame[l3 + 2] = (uint8_t)(total >> 8);
		stream->frame[l3 + 3] = (uint8_t)total;
	}
	*out_len = stream->header_len + stream->bytes;
	return stream->frame;
}

/* Flow identity: addresses and ports, without per-packet fields. */
static uint32_t tap_flow_key(const uint8_t *frame, uint32_t l4, uint8_t proto)
{
	uint32_t key = 5381U + proto;

	for (int offset = -8; offset < 4; offset++)
		key = (key ^ frame[(int)l4 + offset]) * 16777619U;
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

/* Mirrors sw_publish() in the Core 5 firmware. */
static int tap_publish(int shm, const struct npu_audit_sw_meta *meta,
		       const uint8_t *frame, uint32_t len)
{
	static const off_t base = NPU_AUDIT_OFF_SW_RAW;
	off_t slot = base + (off_t)(meta->write_idx % NPU_AUDIT_SW_RAW_CAP) *
			      sizeof(struct npu_audit_sw_slot);
	uint32_t word = len;
	struct npu_audit_sw_meta next = *meta;

	if (tap_transfer(shm, frame, len, slot + offsetof(struct npu_audit_sw_slot, frame), 1) ||
	    tap_transfer(shm, &word, sizeof(word), slot + offsetof(struct npu_audit_sw_slot, flags), 1) ||
	    tap_transfer(shm, &word, sizeof(word), slot, 1))
		return -1;
	next.write_idx++;
	next.injected++;
	return tap_transfer(shm, &next, sizeof(next), NPU_AUDIT_OFF_SW_META, 1);
}

static int tap_add_interface(int fd, const char *name)
{
	struct sockaddr_ll address;
	unsigned int index = if_nametoindex(name);

	if (!index)
		return 1;	/* optional port: not present on every board */
	/* One socket per interface: binding an AF_PACKET socket again
	 * replaces the previous interface instead of adding one. */
	memset(&address, 0, sizeof(address));
	address.sll_family = AF_PACKET;
	address.sll_protocol = htons(ETH_P_ALL);
	address.sll_ifindex = (int)index;
	return bind(fd, (struct sockaddr *)&address, sizeof(address));
}

int run_tap(int argc, char **argv)
{
	const char *interfaces[16];
	unsigned int count = 0, seen = 0, forwarded = 0, budget_drops = 0;
	struct npu_audit_sw_meta meta;
	struct pollfd waiters[16] = {0};
	uint8_t frame[TAP_FRAME_MAX];
	struct sigaction action;
	int shm, sockets = 0, result = 0, rcvbuf = 262144;

	for (unsigned int index = 0; index + 1 < (unsigned int)argc; index += 2) {
		if (strcmp(argv[index], "--ifname") || count >= 16) {
			fprintf(stderr, "usage: airoha-npu-audit tap [--ifname NAME]...\n");
			return 2;
		}
		interfaces[count++] = argv[index + 1];
	}
	if (!count) {
		for (unsigned int index = 0;
		     index < sizeof(tap_default_interfaces) / sizeof(tap_default_interfaces[0]);
		     index++)
			interfaces[count++] = tap_default_interfaces[index];
	}

	shm = open(TAP_SHM, O_RDWR | O_CLOEXEC);
	if (shm < 0) {
		perror(TAP_SHM);
		return 1;
	}
	if (tap_transfer(shm, &meta, sizeof(meta), NPU_AUDIT_OFF_SW_META, 0)) {
		perror("tap: read shared memory");
		close(shm);
		return 1;
	}
	if (meta.magic != NPU_AUDIT_SW_MAGIC || meta.version != NPU_AUDIT_ABI_VERSION) {
		memset(&meta, 0, sizeof(meta));
		meta.magic = NPU_AUDIT_SW_MAGIC;
		meta.version = NPU_AUDIT_ABI_VERSION;
		if (tap_transfer(shm, &meta, sizeof(meta), NPU_AUDIT_OFF_SW_META, 1)) {
			perror("tap: init shared memory");
			close(shm);
			return 1;
		}
	}

	for (unsigned int index = 0; index < count; index++) {
		int sock = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
				  htons(ETH_P_ALL));

		if (sock < 0) {
			perror("tap: packet socket");
			result = 1;
			goto out;
		}
		sockets++;
		setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
		waiters[index].fd = sock;
		waiters[index].events = POLLIN;
		if (tap_attach_filter(sock)) {
			/* Without the prefilter every frame on the interface
			 * reaches this process and floods can push audited
			 * first packets out of the socket queue. */
			perror("tap: packet filter");
			result = 1;
			goto out;
		}
		if (tap_add_interface(sock, interfaces[index]) < 0) {
			perror(interfaces[index]);
			result = 1;
			goto out;
		}
	}

	memset(&action, 0, sizeof(action));
	action.sa_handler = tap_on_signal;
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);

	while (!tap_stop) {
		int ready = poll(waiters, sockets, 200);

		if (ready < 0 && errno != EINTR)
			break;
		for (int index = 0; index < sockets && !tap_stop; index++) {
			unsigned int budget = TAP_BUDGET;

			if (!(waiters[index].revents & POLLIN))
				continue;
			while (budget-- && !tap_stop) {
				const uint8_t *publish;
				uint32_t publish_len, now_ms;
				uint8_t proto, flow_count = 0;
				uint16_t dport = 0, sport = 0;
				uint32_t key, flow, l4, l3;
				ssize_t length = recv(waiters[index].fd, frame, sizeof(frame),
						      MSG_DONTWAIT);

				if (length < 0)
					break;
				seen++;
				l4 = (uint32_t)tap_audited_frame(frame, (uint32_t)length, &l3, &proto,
							&dport, &sport);
				if (!l4)
					continue;
				key = tap_packet_key(frame, l4, proto);
				if (tap_packet_duplicate(key, tap_now_ms()))
					continue;
				flow = tap_flow_key(frame, l4, proto);
				now_ms = tap_now_ms();
				if (!tap_flow_allow(flow, now_ms, &flow_count)) {
					budget_drops++;
					continue;
				}
				if (tap_transfer(shm, &meta, sizeof(meta), NPU_AUDIT_OFF_SW_META, 0)) {
					result = 1;
					goto out;
				}
				if (meta.magic != NPU_AUDIT_SW_MAGIC) {
					result = 1;
					goto out;
				}
				if ((uint32_t)(meta.write_idx - meta.read_idx) >= NPU_AUDIT_SW_RAW_CAP) {
					meta.dropped++;
					if (tap_transfer(shm, &meta, sizeof(meta), NPU_AUDIT_OFF_SW_META, 1)) {
						result = 1;
						goto out;
					}
					continue;
				}
					publish = tap_stream_frame(frame, (uint32_t)length, l3, l4, proto,
								flow, now_ms, &publish_len);
					if (tap_publish(shm, &meta, publish, publish_len)) {
					result = 1;
					goto out;
				}
				forwarded++;
			}
		}
	}
out:
	printf("{\"seen\":%u,\"forwarded\":%u,\"flow_budget_drops\":%u,\"ring_dropped\":%u}\n",
	       seen, forwarded, budget_drops, meta.dropped);
	while (sockets > 0)
		close(waiters[--sockets].fd);
	close(shm);
	return result;
}
