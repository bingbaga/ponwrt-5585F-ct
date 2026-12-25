#ifndef AIROHA_NPU_AUDIT_TAP_L7_H
#define AIROHA_NPU_AUDIT_TAP_L7_H

#include <stdint.h>
#include "npu_audit_abi.h"

#ifndef TAP_RING_PATH
#define TAP_RING_PATH "/var/run/airoha-npu-audit-tap.ring"
#endif

#define TAP_RING_MAGIC		0x54415031U /* "TAP1" */
#define TAP_RING_CAP		512U
#define TAP_SW_FRAME_MAX	2568U

struct tap_ring_hdr {
	uint32_t magic;
	uint32_t capacity;
	uint32_t write_idx;
	uint32_t seen;
	uint32_t forwarded;
	uint32_t budget_drops;
	uint32_t l7_tls;
	uint32_t l7_http;
	uint32_t l7_dns;
	uint32_t l7_quic;
	uint32_t l7_other;
	uint32_t pid;
	uint32_t reserved[4];
};

struct tap_ring_slot {
	uint32_t seq;
	struct npu_audit_l7_event ev;
	struct npu_audit_http_target target;
};

struct tap_parsed_pkt {
	uint8_t ip_ver;
	uint8_t proto_l4;
	uint8_t l7_type;
	uint8_t payload_head_len;
	uint32_t src_ip[4];
	uint32_t dst_ip[4];
	uint16_t src_port;
	uint16_t dst_port;
	uint16_t aux_u16;
	uint16_t host_len;
	uint16_t target_off;
	uint16_t target_len;
	uint32_t flags;
	char host[80];
	uint8_t payload_head[16];
};

/* Parses an Ethernet frame in cacheable userspace memory using the same
 * L2/L3/L4/L7 rules as NPU Core 5 (TLS SNI/ALPN/fp/Cert, HTTP Host/Target/UA,
 * DNS QNAME, QUIC v1/v2 Initial SNI). Returns 1 when L3/L4 was valid. */
int tap_parse_packet(const uint8_t *pkt, uint32_t len, struct tap_parsed_pkt *out);

/* Returns non-zero for loopback, unspecified, link-local or multicast sources. */
int tap_src_is_ignored(uint8_t ip_ver, const uint32_t src_ip[4]);

/* Classifies a parsed event against an in-memory compiled OAF database. */
uint16_t tap_oaf_classify(const struct npu_oaf_db_hdr *db, const uint8_t *base,
			  const struct npu_audit_l7_event *event,
			  const struct npu_audit_http_target *target);

#endif
