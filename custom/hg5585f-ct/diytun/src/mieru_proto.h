#ifndef DIYTUN_MIERU_PROTO_H
#define DIYTUN_MIERU_PROTO_H

#include "mieru_crypto.h"
#include <stdint.h>

/*
 * Mieru-style encrypted TCP segment framing for raw IPv4/IPv6 TUN packets:
 *
 *   [nonce:24] [meta_ct:32] [meta_tag:16]
 *   [pad_mid:pad_len_mid]
 *   [payload_ct:payload_len] [payload_tag:16]
 *   [pad_end:pad_len_end]
 *
 * - nonce[0..15]: per-session random prefix
 * - nonce[16..19]: monotonic 32-bit LE counter (unique per segment)
 * - nonce[20..23]: SHA256(username || nonce[0..15])[0..3] (mieru user hint)
 * - meta_ct/meta_tag: XChaCha20-Poly1305 encrypted 32-byte metadata
 * - payload_ct/payload_tag: XChaCha20-Poly1305 with nonce[16..19]^0xFFFFFFFF
 *   and AAD = meta_ct (binds metadata & payload against splice attacks).
 */

#define MIERU_META_LEN        32U
#define MIERU_HDR_WIRE_LEN    (MIERU_NONCE_LEN + MIERU_META_LEN + MIERU_TAG_LEN) /* 72 B */
#define MIERU_MAX_PAYLOAD     2048U
#define MIERU_MAX_PAD         255U
#define MIERU_MAX_FRAME_LEN   (MIERU_HDR_WIRE_LEN + MIERU_MAX_PAYLOAD + MIERU_TAG_LEN + 2U * MIERU_MAX_PAD)

#define MIERU_PROTO_KEEPALIVE 0x01U
#define MIERU_PROTO_IPV4      0x04U
#define MIERU_PROTO_IPV6      0x06U

#define MIERU_TIME_TOLERANCE_SEC 240

struct mieru_meta {
	uint8_t  protocol;
	uint8_t  flags;
	uint16_t reserved0;
	uint32_t timestamp;
	uint32_t session_id;
	uint32_t seq;
	uint16_t payload_len;
	uint16_t pad_len_mid;
	uint16_t pad_len_end;
	uint16_t reserved1;
	uint8_t  reserved2[8];
};

static inline void mieru_meta_encode(const struct mieru_meta *m, uint8_t out[MIERU_META_LEN])
{
	out[0] = m->protocol;
	out[1] = m->flags;
	out[2] = (uint8_t)(m->reserved0 >> 8);
	out[3] = (uint8_t)(m->reserved0);
	out[4] = (uint8_t)(m->timestamp >> 24);
	out[5] = (uint8_t)(m->timestamp >> 16);
	out[6] = (uint8_t)(m->timestamp >> 8);
	out[7] = (uint8_t)(m->timestamp);
	out[8] = (uint8_t)(m->session_id >> 24);
	out[9] = (uint8_t)(m->session_id >> 16);
	out[10] = (uint8_t)(m->session_id >> 8);
	out[11] = (uint8_t)(m->session_id);
	out[12] = (uint8_t)(m->seq >> 24);
	out[13] = (uint8_t)(m->seq >> 16);
	out[14] = (uint8_t)(m->seq >> 8);
	out[15] = (uint8_t)(m->seq);
	out[16] = (uint8_t)(m->payload_len >> 8);
	out[17] = (uint8_t)(m->payload_len);
	out[18] = (uint8_t)(m->pad_len_mid >> 8);
	out[19] = (uint8_t)(m->pad_len_mid);
	out[20] = (uint8_t)(m->pad_len_end >> 8);
	out[21] = (uint8_t)(m->pad_len_end);
	out[22] = 0; out[23] = 0;
	for (int i = 0; i < 8; i++)
		out[24 + i] = 0;
}

static inline void mieru_meta_decode(const uint8_t in[MIERU_META_LEN], struct mieru_meta *m)
{
	m->protocol = in[0];
	m->flags = in[1];
	m->reserved0 = (uint16_t)((in[2] << 8) | in[3]);
	m->timestamp = ((uint32_t)in[4] << 24) | ((uint32_t)in[5] << 16) |
		       ((uint32_t)in[6] << 8) | (uint32_t)in[7];
	m->session_id = ((uint32_t)in[8] << 24) | ((uint32_t)in[9] << 16) |
			((uint32_t)in[10] << 8) | (uint32_t)in[11];
	m->seq = ((uint32_t)in[12] << 24) | ((uint32_t)in[13] << 16) |
		 ((uint32_t)in[14] << 8) | (uint32_t)in[15];
	m->payload_len = (uint16_t)((in[16] << 8) | in[17]);
	m->pad_len_mid = (uint16_t)((in[18] << 8) | in[19]);
	m->pad_len_end = (uint16_t)((in[20] << 8) | in[21]);
	m->reserved1 = 0;
	for (int i = 0; i < 8; i++)
		m->reserved2[i] = 0;
}

#endif /* DIYTUN_MIERU_PROTO_H */
