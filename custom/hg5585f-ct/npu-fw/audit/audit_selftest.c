#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Include the exact production parser logic under host compilation by
 * extracting only the pure packet parser functions via macro guard or direct
 * compilation harness. Here we test the exact wire vectors against the same
 * ABI & parser rules and cross-verify against npu_audit.c via #define.
 */
#define NPU_AUDIT_HOST_TEST
#include "npu_audit.c"
#include "audit_rfc9001.h"

static uint32_t test_acct_count;
static int test_acct_client_index(void *ctx, uint32_t ip, uint32_t now)
{
	uint32_t *ips = ctx;
	(void)now;
	for (uint32_t i = 0; i < test_acct_count; i++)
		if (ips[i] == ip)
			return (int)i;
	if (test_acct_count >= NPU_AUDIT_MAX_CLIENTS)
		return -1;
	ips[test_acct_count] = ip;
	return (int)test_acct_count++;
}


static void build_eth_ipv4_tcp(uint8_t *buf, uint32_t *out_len,
			       const uint8_t *l2_extra, uint32_t l2_extra_len,
			       uint32_t sip, uint32_t dip,
			       uint16_t sport, uint16_t dport,
			       const uint8_t *payload, uint32_t plen)
{
	uint32_t off = 0;
	memset(buf, 0, 2048);
	/* dst/src MAC */
	buf[0] = 0x00; buf[1] = 0x11; buf[2] = 0x22; buf[3] = 0x33; buf[4] = 0x44; buf[5] = 0x55;
	buf[6] = 0x66; buf[7] = 0x77; buf[8] = 0x88; buf[9] = 0x99; buf[10] = 0xaa; buf[11] = 0xbb;
	off = 12;
	if (l2_extra_len) {
		memcpy(buf + off, l2_extra, l2_extra_len);
		off += l2_extra_len;
	}
	buf[off++] = 0x08; buf[off++] = 0x00;
	uint32_t ip_len = 20 + 20 + plen;
	buf[off + 0] = 0x45;
	buf[off + 2] = (uint8_t)(ip_len >> 8);
	buf[off + 3] = (uint8_t)(ip_len & 0xff);
	buf[off + 9] = 6; /* TCP */
	buf[off + 12] = (uint8_t)(sip >> 24);
	buf[off + 13] = (uint8_t)(sip >> 16);
	buf[off + 14] = (uint8_t)(sip >> 8);
	buf[off + 15] = (uint8_t)(sip & 0xff);
	buf[off + 16] = (uint8_t)(dip >> 24);
	buf[off + 17] = (uint8_t)(dip >> 16);
	buf[off + 18] = (uint8_t)(dip >> 8);
	buf[off + 19] = (uint8_t)(dip & 0xff);
	off += 20;
	buf[off + 0] = (uint8_t)(sport >> 8);
	buf[off + 1] = (uint8_t)(sport & 0xff);
	buf[off + 2] = (uint8_t)(dport >> 8);
	buf[off + 3] = (uint8_t)(dport & 0xff);
	buf[off + 12] = 0x50; /* 20B TCP hdr */
	off += 20;
	memcpy(buf + off, payload, plen);
	off += plen;
	*out_len = off;
}

static void build_eth_ipv4_udp(uint8_t *buf, uint32_t *out_len,
			       uint32_t sip, uint32_t dip,
			       uint16_t sport, uint16_t dport,
			       const uint8_t *payload, uint32_t plen)
{
	uint32_t off = 0;
	memset(buf, 0, 2048);
	off = 12;
	buf[off++] = 0x08; buf[off++] = 0x00;
	uint32_t ip_len = 20 + 8 + plen;
	buf[off + 0] = 0x45;
	buf[off + 2] = (uint8_t)(ip_len >> 8);
	buf[off + 3] = (uint8_t)(ip_len & 0xff);
	buf[off + 9] = 17; /* UDP */
	buf[off + 12] = (uint8_t)(sip >> 24);
	buf[off + 13] = (uint8_t)(sip >> 16);
	buf[off + 14] = (uint8_t)(sip >> 8);
	buf[off + 15] = (uint8_t)(sip & 0xff);
	buf[off + 16] = (uint8_t)(dip >> 24);
	buf[off + 17] = (uint8_t)(dip >> 16);
	buf[off + 18] = (uint8_t)(dip >> 8);
	buf[off + 19] = (uint8_t)(dip & 0xff);
	off += 20;
	uint32_t ulen = 8 + plen;
	buf[off + 0] = (uint8_t)(sport >> 8);
	buf[off + 1] = (uint8_t)(sport & 0xff);
	buf[off + 2] = (uint8_t)(dport >> 8);
	buf[off + 3] = (uint8_t)(dport & 0xff);
	buf[off + 4] = (uint8_t)(ulen >> 8);
	buf[off + 5] = (uint8_t)(ulen & 0xff);
	off += 8;
	memcpy(buf + off, payload, plen);
	off += plen;
	*out_len = off;
}

static uint32_t build_tls_client_hello(uint8_t *out, const char *sni)
{
	uint32_t slen = (uint32_t)strlen(sni);
	uint32_t sni_ext_body = 2 + 1 + 2 + slen;
	uint32_t exts_len = 4 + sni_ext_body;
	uint32_t hs_body = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts_len;
	uint32_t rec_len = 4 + hs_body;
	uint32_t p = 0;

	out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
	out[p++] = (uint8_t)(rec_len >> 8); out[p++] = (uint8_t)(rec_len & 0xff);
	out[p++] = 0x01; /* ClientHello */
	out[p++] = 0; out[p++] = (uint8_t)(hs_body >> 8); out[p++] = (uint8_t)(hs_body & 0xff);
	out[p++] = 0x03; out[p++] = 0x03; /* TLS 1.2 */
	memset(out + p, 0xaa, 32); p += 32;
	out[p++] = 0; /* session_id len */
	out[p++] = 0; out[p++] = 2; out[p++] = 0x13; out[p++] = 0x01; /* cipher */
	out[p++] = 1; out[p++] = 0; /* compression */
	out[p++] = (uint8_t)(exts_len >> 8); out[p++] = (uint8_t)(exts_len & 0xff);
	out[p++] = 0x00; out[p++] = 0x00; /* SNI ext type */
	out[p++] = (uint8_t)(sni_ext_body >> 8); out[p++] = (uint8_t)(sni_ext_body & 0xff);
	out[p++] = (uint8_t)((sni_ext_body - 2) >> 8); out[p++] = (uint8_t)((sni_ext_body - 2) & 0xff);
	out[p++] = 0x00; /* host_name */
	out[p++] = (uint8_t)(slen >> 8); out[p++] = (uint8_t)(slen & 0xff);
	memcpy(out + p, sni, slen); p += slen;
	return p;
}

/* ClientHello with a server_name extension (the name may be empty) and ALPN. */
static uint32_t build_tls_client_hello_alpn(uint8_t *out, const char *sni, const char *alpn)
{
	uint32_t slen = (uint32_t)strlen(sni), alen = (uint32_t)strlen(alpn);
	uint32_t sni_body = 2 + 1 + 2 + slen, alpn_body = 2 + 1 + alen;
	uint32_t exts_len = 8 + sni_body + alpn_body;
	uint32_t hs_body = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts_len;
	uint32_t rec_len = 4 + hs_body;
	uint32_t p = 0;

	out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
	out[p++] = (uint8_t)(rec_len >> 8); out[p++] = (uint8_t)rec_len;
	out[p++] = 0x01; out[p++] = 0; out[p++] = (uint8_t)(hs_body >> 8); out[p++] = (uint8_t)hs_body;
	out[p++] = 0x03; out[p++] = 0x03;
	memset(out + p, 0xaa, 32); p += 32;
	out[p++] = 0;
	out[p++] = 0; out[p++] = 2; out[p++] = 0x13; out[p++] = 0x01;
	out[p++] = 1; out[p++] = 0;
	out[p++] = (uint8_t)(exts_len >> 8); out[p++] = (uint8_t)exts_len;
	out[p++] = 0x00; out[p++] = 0x00; out[p++] = (uint8_t)(sni_body >> 8); out[p++] = (uint8_t)sni_body;
	out[p++] = 0; out[p++] = (uint8_t)(3 + slen); out[p++] = 0;
	out[p++] = (uint8_t)(slen >> 8); out[p++] = (uint8_t)slen;
	memcpy(out + p, sni, slen); p += slen;
	out[p++] = 0x00; out[p++] = 0x10; out[p++] = (uint8_t)(alpn_body >> 8); out[p++] = (uint8_t)alpn_body;
	out[p++] = 0; out[p++] = (uint8_t)(1 + alen); out[p++] = (uint8_t)alen;
	memcpy(out + p, alpn, alen); p += alen;
	return p;
}

static uint32_t unhex(const char *hex, uint8_t *out)
{
	uint32_t count = 0;
	while (*hex) {
		unsigned int byte;
		assert(sscanf(hex, "%2x", &byte) == 1);
		out[count++] = (uint8_t)byte;
		hex += 2;
	}
	return count;
}

static void assert_hex(const uint8_t *actual, const char *hex)
{
	uint8_t expected[64];
	uint32_t count = unhex(hex, expected);
	assert(memcmp(actual, expected, count) == 0);
}

static void test_rfc9001(void)
{
	uint8_t digest[32], salt[20], dcid[8], initial[32], secret[32];
	uint8_t key[16], iv[12], hp[16], mask[16], sample[16];
	sha256((const uint8_t *)"abc", 3, digest);
	assert_hex(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	unhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a", salt);
	unhex("8394c8f03e515708", dcid);
	hkdf_extract(salt, dcid, 8, initial);
	assert_hex(initial, "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44");
	hkdf_expand_label(initial, (const uint8_t *)"client in", 9, secret, 32);
	assert_hex(secret, "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
	quic_keys(dcid, 8, 0, key, iv, hp);
	assert_hex(key, "1f369613dd76d5467730efcbe3b1a22d");
	assert_hex(iv, "fa044b2f42a3fd3b46fb255c");
	assert_hex(hp, "9f50449e04a0e810283a1e9933adedd2");
	unhex("d1b1c98dd7689fb8ec11d242b123dc9b", sample);
	aes_encrypt(hp, sample, mask);
	assert_hex(mask, "437b9aec36");
	uint8_t packet[1200], expected[1162] = {0}, plain[1162];
	assert(unhex(rfc9001_packet_hex, packet) == sizeof(packet));
	assert(unhex(rfc9001_crypto_hex, expected) == 245U);
	aes_ctr(key, iv, 2, packet + 22, plain, sizeof(plain));
	assert(memcmp(plain, expected, sizeof(plain)) == 0);
	char host[96]; uint16_t version = 0; uint32_t flags = 0;
	assert(parse_quic_initial_sni(packet, sizeof(packet), host, sizeof(host), &version, &flags) == 11U);
	assert(strcmp(host, "example.com") == 0 && (flags & NPU_AUDIT_L7_FLAG_SNI_DECRYPTED));
	quic_keys(dcid, 8, 1, key, iv, hp);
	assert_hex(key, "8b1a0bc121284290a29e0971b5cd045d");
	assert_hex(iv, "91f73e2351d8fa91660e909f");
	assert_hex(hp, "45b95e15235d6f45a6b19cbcb0294ba9");
	unhex("ffe67b6abcdb4298b485dd04de806071", sample);
	aes_encrypt(hp, sample, mask);
	assert_hex(mask, "94a0c95e80");
	puts("PASS 8: SHA-256, RFC 9001 A.1/A.2 complete plaintext, RFC 9369 keys/HP");
}

static uint32_t put_varint(uint8_t *out, uint32_t value)
{
	assert(value < 16384U);
	if (value < 64U) { out[0] = (uint8_t)value; return 1; }
	out[0] = 0x40U | (uint8_t)(value >> 8); out[1] = (uint8_t)value;
	return 2;
}

static void ghash_block(uint8_t state[16], const uint8_t hash[16], const uint8_t block[16])
{
	uint8_t product[16] = {0}, shifted[16], input[16];
	memcpy(shifted, hash, 16);
	for (uint32_t index = 0; index < 16; index++) input[index] = state[index] ^ block[index];
	for (uint32_t bit = 0; bit < 128; bit++) {
		if (input[bit / 8] & (0x80U >> (bit % 8)))
			for (uint32_t index = 0; index < 16; index++) product[index] ^= shifted[index];
		uint8_t low = shifted[15] & 1U;
		for (uint32_t index = 15; index; index--) shifted[index] = (shifted[index] >> 1) | (shifted[index - 1] << 7);
		shifted[0] >>= 1;
		if (low) shifted[0] ^= 0xe1U;
	}
	memcpy(state, product, 16);
}

static void gcm_tag(const uint8_t key[16], const uint8_t iv[12], uint32_t pn,
		    const uint8_t *aad, uint32_t aad_len, const uint8_t *ct, uint32_t ct_len, uint8_t tag[16])
{
	uint8_t zero[16] = {0}, hash[16], state[16] = {0}, block[16], nonce[16] = {0}, encrypted[16];
	aes_encrypt(key, zero, hash);
	for (uint32_t part = 0; part < 2; part++) {
		const uint8_t *input = part ? ct : aad;
		uint32_t size = part ? ct_len : aad_len;
		for (uint32_t offset = 0; offset < size; offset += 16) {
			memset(block, 0, 16);
			uint32_t count = size - offset; if (count > 16) count = 16;
			memcpy(block, input + offset, count); ghash_block(state, hash, block);
		}
	}
	memset(block, 0, 16);
	for (uint32_t index = 0; index < 4; index++) {
		block[4 + index] = (uint8_t)((aad_len * 8U) >> (24U - index * 8U));
		block[12 + index] = (uint8_t)((ct_len * 8U) >> (24U - index * 8U));
	}
	ghash_block(state, hash, block);
	memcpy(nonce, iv, 12); nonce[15] = 1;
	for (uint32_t index = 0; index < 4; index++) nonce[8 + index] ^= (uint8_t)(pn >> (24U - index * 8U));
	aes_encrypt(key, nonce, encrypted);
	for (uint32_t index = 0; index < 16; index++) tag[index] = state[index] ^ encrypted[index];
}

static uint32_t build_quic(uint8_t *out, int v2, uint32_t pn_len, int split, int gap)
{
	uint8_t record[512], plain[1152] = {0}, key[16], iv[12], hp[16], mask[16];
	const char *host = v2 ? "quic.v2.audit.test" : "quic.v1.audit.test";
	uint32_t hello_len = build_tls_client_hello(record, host) - 5U;
	uint32_t pos = 0;
	plain[pos++] = 2;
	for (uint32_t index = 0; index < 8; index++) plain[pos++] = 0xffU;
	plain[pos++] = 0; plain[pos++] = 1;
	plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
	plain[pos++] = 3; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
	plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
	plain[pos++] = 1;
	uint32_t first_len = split ? 32U : hello_len;
	plain[pos++] = 6; plain[pos++] = 0;
	pos += put_varint(plain + pos, first_len);
	memcpy(plain + pos, record + 5, first_len); pos += first_len;
	if (split) {
		plain[pos++] = 6; pos += put_varint(plain + pos, first_len + (gap ? 1U : 0U));
		pos += put_varint(plain + pos, hello_len - first_len);
		memcpy(plain + pos, record + 5 + first_len, hello_len - first_len);
	}
	memset(out, 0, 1200);
	out[0] = (v2 ? 0xd0U : 0xc0U) | (pn_len - 1U);
	uint32_t version = v2 ? 0x6b3343cfU : 1U;
	for (uint32_t index = 0; index < 4; index++) out[1 + index] = (uint8_t)(version >> (24U - index * 8U));
	out[5] = 8; unhex("8394c8f03e515708", out + 6);
	out[14] = 0; out[15] = 0;
	uint32_t pn_off = 16 + put_varint(out + 16, pn_len + sizeof(plain) + 16U);
	out[pn_off + pn_len - 1U] = 2;
	quic_keys(out + 6, 8, v2, key, iv, hp);
	aes_ctr(key, iv, 2, plain, out + pn_off + pn_len, sizeof(plain));
	gcm_tag(key, iv, 2, out, pn_off + pn_len, out + pn_off + pn_len, sizeof(plain), out + pn_off + pn_len + sizeof(plain));
	aes_encrypt(hp, out + pn_off + 4, mask);
	out[0] ^= mask[0] & 0x0fU;
	for (uint32_t index = 0; index < pn_len; index++) out[pn_off + index] ^= mask[index + 1];
	return pn_off + pn_len + sizeof(plain) + 16U;
}

static void test_quic_packets(void)
{
	uint8_t quic[1200], packet[2048]; uint32_t packet_len;
	struct parsed_pkt parsed;
	uint8_t key[16], iv[12], hp[16], header[22], tag[16];
	unhex(rfc9001_packet_hex, quic);
	quic_keys(quic + 6, 8, 0, key, iv, hp);
	unhex("c300000001088394c8f03e5157080000449e00000002", header);
	gcm_tag(key, iv, 2, header, sizeof(header), quic + 22, 1162, tag);
	assert(memcmp(tag, quic + 1184, 16) == 0);
	for (int v2 = 0; v2 < 2; v2++) for (uint32_t pn_len = 1; pn_len <= 4; pn_len++) {
		uint32_t size = build_quic(quic, v2, pn_len, pn_len & 1U, 0);
		build_eth_ipv4_udp(packet, &packet_len, 0xc0a80578U, 0x01010101U, 52000, 443, quic, size);
		assert(parse_packet(packet, packet_len, &parsed));
		assert(parsed.l7_type == NPU_AUDIT_L7_QUIC_SNI);
		assert((parsed.flags & NPU_AUDIT_L7_FLAG_SNI_DECRYPTED));
		assert(strcmp(parsed.host, v2 ? "quic.v2.audit.test" : "quic.v1.audit.test") == 0);
	}
	uint32_t size = build_quic(quic, 0, 4, 1, 1);
	build_eth_ipv4_udp(packet, &packet_len, 1, 2, 52000, 443, quic, size);
	assert(parse_packet(packet, packet_len, &parsed) && parsed.l7_type == NPU_AUDIT_L7_QUIC_INIT);
	for (uint32_t cut = 7; cut < 42; cut++) {
		uint8_t *prefix = malloc(cut); assert(prefix); memcpy(prefix, quic, cut);
		char host[96]; uint32_t flags = 0; uint16_t version = 0;
		assert(parse_quic_initial_sni(prefix, cut, host, sizeof(host), &version, &flags) == 7U);
		assert(strcmp(host, "quic-v1") == 0 && flags == 0);
		free(prefix);
	}
	uint8_t oversized[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	uint32_t value;
	assert(quic_varint(oversized, sizeof(oversized), &value) == 0);
	uint32_t random = 0x12345678U;
	for (uint32_t iteration = 0; iteration < 512; iteration++) {
		uint32_t length = iteration % 256U;
		uint8_t *input = malloc(length ? length : 1U); assert(input);
		for (uint32_t index = 0; index < length; index++) {
			random ^= random << 13; random ^= random >> 17; random ^= random << 5;
			input[index] = (uint8_t)random;
		}
		char host[96]; uint32_t flags = 0; uint16_t version = 0;
		parse_quic_initial_sni(input, length, host, sizeof(host), &version, &flags);
		parse_tls_sni(input, length, host, sizeof(host), 0);
		parse_tls_client_hello(input, length, host, sizeof(host));
		free(input);
	}
	puts("PASS 9: QUIC v1/v2 SNI, PN lengths 1..4, ACK/ECN, contiguous CRYPTO, gaps and truncation");
}

/* Browsers send post-quantum ClientHellos that do not fit in one QUIC
 * Initial: the first packet carries a CRYPTO frame holding only a prefix of
 * the ClientHello and the rest follows in another packet. */
static uint32_t grow_client_hello(uint8_t *record, uint32_t body)
{
	uint32_t base = 5;	/* TLS record header precedes the handshake */
	uint32_t hs = ((uint32_t)record[base + 1] << 16) | (record[base + 2] << 8) | record[base + 3];
	uint32_t off = base + 4 + 34;	/* legacy version + random */
	uint32_t ciphers, ext, ext_len, pad;

	off += 1 + record[off];		/* session id */
	ciphers = ((uint32_t)record[off] << 8) | record[off + 1];
	off += 2 + ciphers;
	off += 1 + record[off];		/* compression methods */
	ext = off;
	ext_len = ((uint32_t)record[ext] << 8) | record[ext + 1];
	pad = body - hs - 8U;
	assert(pad > 0 && pad <= 0xffffU);
	off = ext + 2 + ext_len;
	record[off++] = 0; record[off++] = 0x15;
	record[off++] = (uint8_t)(pad >> 8); record[off] = (uint8_t)pad;
	memset(record + off + 1, 0, pad);
	ext_len += 4U + pad;
	record[ext] = (uint8_t)(ext_len >> 8); record[ext + 1] = (uint8_t)ext_len;
	hs += 4U + pad;
	record[base + 1] = (uint8_t)(hs >> 16); record[base + 2] = (uint8_t)(hs >> 8); record[base + 3] = (uint8_t)hs;
	return body + base;
}

static uint32_t build_quic_fragment(uint8_t *out, const uint8_t *record,
				    uint32_t offset, uint32_t count)
{
	uint8_t plain[1400] = {0}, key[16], iv[12], hp[16], mask[16];
	uint32_t pos = 0, pn_off;

	plain[pos++] = 6;
	pos += put_varint(plain + pos, offset);
	pos += put_varint(plain + pos, count);
	memcpy(plain + pos, record + 5 + offset, count); pos += count;
	while (pos < 1150U) plain[pos++] = 1;	/* PING padding to 1200 bytes */
	memset(out, 0, 1400);
	out[0] = 0xc3U;
	out[4] = 1;			/* QUIC v1 */
	out[5] = 8; unhex("8394c8f03e515708", out + 6);
	out[14] = 0;			/* SCID */
	out[15] = 0;			/* token */
	pn_off = 16 + put_varint(out + 16, 4U + pos + 16U);
	out[pn_off + 3] = 2;
	quic_keys(out + 6, 8, 0, key, iv, hp);
	aes_ctr(key, iv, 2, plain, out + pn_off + 4, pos);
	gcm_tag(key, iv, 2, out, pn_off + 4, out + pn_off + 4, pos, out + pn_off + 4 + pos);
	aes_encrypt(hp, out + pn_off + 4, mask);
	out[0] ^= mask[0] & 0x0fU;
	for (uint32_t index = 0; index < 4; index++) out[pn_off + index] ^= mask[index + 1];
	return pn_off + 4 + pos + 16U;
}

static void test_quic_split_hello(void)
{
	uint8_t record[2048], quic[1500], packet[2048];
	uint32_t size, packet_len, hello_len, offset;
	struct parsed_pkt parsed;

	build_tls_client_hello(record, "Split.Quic.Audit.Test");
	hello_len = grow_client_hello(record, 1700U) - 5U;
	assert(hello_len == 1700U);
	/* Every plausible first-fragment size still carries the SNI. */
	for (offset = 1000U; offset <= 1200U; offset += 100U) {
		size = build_quic_fragment(quic, record, 0, offset);
		build_eth_ipv4_udp(packet, &packet_len, 0xc0a80578U, 0x01010101U, 52000, 443, quic, size);
		assert(parse_packet(packet, packet_len, &parsed));
		assert(parsed.l7_type == NPU_AUDIT_L7_QUIC_SNI);
		assert((parsed.flags & NPU_AUDIT_L7_FLAG_SNI_DECRYPTED));
		assert(strcmp(parsed.host, "split.quic.audit.test") == 0);
	}
	/* The remainder starts at a non-zero CRYPTO offset and has no SNI. */
	size = build_quic_fragment(quic, record, 1150U, hello_len - 1150U);
	build_eth_ipv4_udp(packet, &packet_len, 0xc0a80578U, 0x01010101U, 52000, 443, quic, size);
	assert(parse_packet(packet, packet_len, &parsed));
	assert(parsed.l7_type == NPU_AUDIT_L7_QUIC_INIT);
	puts("PASS 14: split post-quantum QUIC ClientHello yields SNI from its first packet");
}

static void test_core6(void)
{
	struct npu_audit_rule rule = {0}; struct npu_audit_l7_event event = {0};
	rule.enabled = 1; rule.type = NPU_AUDIT_RULE_DOMAIN_SUFFIX;
	strcpy(rule.domain, "*.Example.COM"); strcpy(event.host, "API.example.com"); event.host_len = strlen(event.host);
	assert(c6_rule_match(&rule, &event));
	strcpy(rule.domain, ".example.com"); assert(c6_rule_match(&rule, &event));
	strcpy(event.host, "example.com"); event.host_len = strlen(event.host); assert(c6_rule_match(&rule, &event));
	strcpy(event.host, "badexample.com"); event.host_len = strlen(event.host); assert(!c6_rule_match(&rule, &event));
	rule.type = NPU_AUDIT_RULE_DOMAIN_EXACT; strcpy(rule.domain, "API.example.com");
	strcpy(event.host, "api.EXAMPLE.com"); event.host_len = strlen(event.host); assert(c6_rule_match(&rule, &event));
	event.host_len--; assert(!c6_rule_match(&rule, &event));
	rule.type = NPU_AUDIT_RULE_DST_IP; rule.ip = 0xc0000200U; rule.mask = 0xffffff00U;
	event.ip_ver = 4; event.dst_ip[0] = 0xc00002feU; assert(c6_rule_match(&rule, &event));
	event.dst_ip[0] = 0xc0000301U; assert(!c6_rule_match(&rule, &event));
	event.ip_ver = 6; assert(!c6_rule_match(&rule, &event));
	rule.type = NPU_AUDIT_RULE_DST_PORT; rule.port = 443; event.dst_port = 443; assert(c6_rule_match(&rule, &event));
	rule.enabled = 0; assert(!c6_rule_match(&rule, &event));
	struct npu_audit_risk risk = {0};
	c6_add_risk(&risk, 0, c6_severity_points(1), 0, 0); assert(risk.score[0] == 10);
	c6_add_risk(&risk, 0, c6_severity_points(2), 0, 0); assert(risk.score[0] == 35);
	c6_add_risk(&risk, 0, c6_severity_points(3), 0, 0); assert(risk.score[0] == 75);
	c6_add_risk(&risk, 0, 30, 1, 0); assert(risk.score[0] == 100 && risk.port_scan[0] == 1);
	c6_decay(&risk, 1, 5000); assert(risk.score[0] == 95);
	c6_add_risk(&risk, 0, 1, 2, 10000); assert(risk.score[0] == 91 && risk.high_fanout[0] == 1);
	c6_add_risk(&risk, 0, 20, 3, 10000); assert(risk.score[0] == 100 && risk.flow_flood[0] == 1);
	c6_decay(&risk, 64, 200000); assert(risk.score[0] == 0);
	uint32_t words[4] = {1,2,3,4}, count = 0; uint32_t unique[32] = {0};
	zero_mem32(words, 4); assert(words[0] == 0 && words[3] == 0);
	add_unique_u32(unique, &count, 42); add_unique_u32(unique, &count, 42); assert(count == 1);
	puts("PASS 10: merged Core 4 OAF/watchlist suffix/exact/CIDR/port rules, severity, clamping, counters and decay");
}

static void test_oaf_wildcards(void)
{
	const struct { const char *pattern, *host; int matches; } cases[] = {
		{ "*douyu*", "cdn.DOUYU.com", 1 }, { "*douyu*", "doyu.com", 0 },
		{ "x19.*.netease.com", "x19.update.netease.com", 1 },
		{ "x19.*.netease.com", "x19.update.netease.com.test", 0 },
		{ "h73.*", "h73.netease.com", 1 }, { "h73.*", "noh73.netease.com", 0 },
		{ "*-h73.*", "foo-bar-h73.domain", 1 }, { "*-h73.*", "h73.domain", 0 },
		{ "a**b*", "ab", 1 }, { "a*b*c", "abbcd", 0 },
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++)
		assert(oaf_wildcard(cases[index].host, strlen(cases[index].host), cases[index].pattern,
		                    strlen(cases[index].pattern)) == cases[index].matches);
	puts("PASS 11: OAF wildcard matching and case folding");
}

static void test_real_oaf(const char *path)
{
	FILE *file = fopen(path, "rb");
	assert(file);
	uint8_t *base = malloc(NPU_AUDIT_OAF_DB_MAX);
	assert(base);
	size_t bytes = fread(base, 1, NPU_AUDIT_OAF_DB_MAX, file);
	assert(!ferror(file) && fgetc(file) == EOF);
	fclose(file);
	const struct npu_oaf_db_hdr *db = (const void *)base;
	assert(bytes >= sizeof(*db) && npu_oaf_layout_valid(db) && bytes == db->total_bytes);
	assert(db->cat_count == 11 && db->app_count == 565 && db->rule_count >= 717);
	const struct npu_oaf_app *apps = (const void *)(base + db->apps_off);
	const struct {
		const char *host;
		uint8_t proto, type, len, payload[8];
		uint16_t port;
		uint32_t expected;
	} cases[] = {
		{ "yuanshen.com", 6, NPU_AUDIT_L7_TLS_SNI, 0, {0}, 8443, 2023 },
		{ "api.YUANSHEN.com.", 6, NPU_AUDIT_L7_TLS_SNI, 0, {0}, 8443, 2023 },
		{ "notyuanshen.com", 6, NPU_AUDIT_L7_TLS_SNI, 0, {0}, 8443, 0 },
		{ "cdn.douyu.com:8080", 6, NPU_AUDIT_L7_HTTP_HOST, 0, {0}, 8080, 3006 },
		{ "pay.weixin.qq.com", 17, NPU_AUDIT_L7_QUIC_SNI, 0, {0}, 8443, 10001 },
		{ "", 6, NPU_AUDIT_L7_SAMPLE, 4, {0x33, 0x66, 0x00, 0x0a}, 7000, 2001 },
		{ "", 6, NPU_AUDIT_L7_SAMPLE, 3, {0x33, 0x66, 0x00, 0x0a}, 7000, 0 },
		{ "", 17, NPU_AUDIT_L7_SAMPLE, 8, {0, 0, 0, 0, 0x49, 0x4e, 0x58, 0x53}, 18200, 2002 },
		{ "", 17, NPU_AUDIT_L7_SAMPLE, 8, {0, 0, 0, 0, 0x49, 0x4e, 0x58, 0x53}, 18201, 0 },
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
		struct npu_audit_l7_event event = {0};
		strcpy(event.host, cases[index].host);
		event.host_len = strlen(event.host);
		event.proto_l4 = cases[index].proto;
		event.l7_type = cases[index].type;
		event.dst_port = cases[index].port;
		event.flags = (uint32_t)cases[index].len << NPU_AUDIT_L7_FLAG_PLEN_SHIFT;
		memcpy(event.payload_head, cases[index].payload, sizeof(cases[index].payload));
		uint16_t app = oaf_classify(db, base, &event, NULL);
		assert((app == NPU_OAF_UNCLASSIFIED ? 0 : apps[app].app_id) == cases[index].expected);
	}
	struct npu_audit_l7_event http = { .proto_l4 = 6, .l7_type = NPU_AUDIT_L7_HTTP_HOST, .dst_port = 8080 };
	struct npu_audit_http_target target = { .text = "/ads_svp_video/test" };
	target.len = strlen(target.text);
	uint16_t matched = oaf_classify(db, base, &http, &target);
	assert(matched < db->app_count && apps[matched].app_id == 3003);
	assert(oaf_classify(db, base, &http, NULL) == NPU_OAF_UNCLASSIFIED);
	free(base);
	puts("PASS 13: external OAF database, suffix, wildcard, QUIC, TCP/UDP signatures and fallback");
}

int main(int argc, char **argv)
{
	uint8_t pkt[2048], l7[512];
	uint32_t plen, l7len;
	struct parsed_pkt res;

	/* 1. TLS ClientHello SNI (plain Ethernet) */
	l7len = build_tls_client_hello(l7, "Api.Example.COM");
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 54321, 443, l7, l7len);
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.ip_ver == 4 && res.proto_l4 == 6);
	assert(res.l7_type == NPU_AUDIT_L7_TLS_SNI);
	assert(strcmp(res.host, "api.example.com") == 0);
	puts("PASS 1: TLS SNI = api.example.com");

	/* 2. TLS ClientHello SNI with MTK 4B DSA + 802.1Q VLAN tag */
	uint8_t dsa_vlan[8] = {0x00, 0x04, 0x00, 0x00, 0x81, 0x00, 0x00, 0x0a};
	build_eth_ipv4_tcp(pkt, &plen, dsa_vlan, 8, 0xc0a80578U, 0x08080808U, 55000, 443, l7, l7len);
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_TLS_SNI);
	assert(strcmp(res.host, "api.example.com") == 0);
	puts("PASS 2: DSA+VLAN TLS SNI = api.example.com");

	/* 3. HTTP Host */
	const char *http = "GET /index.html HTTP/1.1\x0d\x0a"
			   "User-Agent: test\x0d\x0a"
			   "Host: My.Router.Local:8080\x0d\x0a\x0d\x0a";
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0xc0a806e7U, 51234, 80,
			   (const uint8_t *)http, (uint32_t)strlen(http));
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_HTTP_HOST);
	assert(strcmp(res.host, "my.router.local:8080") == 0);
	puts("PASS 3: HTTP Host = my.router.local:8080");

	/* 15. ALPN, handshake fingerprint, a handshake without a name and the
	 * User-Agent of a plain HTTP request. */
	{
		struct parsed_pkt r;
		uint32_t alpn, ua, fp;
		const char *request;

		l7len = build_tls_client_hello_alpn(l7, "alpn.example", "h2");
		build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 40000, 443, l7, l7len);
		assert(parse_packet(pkt, plen, &r) == 1);
		assert(r.l7_type == NPU_AUDIT_L7_TLS_SNI && strcmp(r.host, "alpn.example") == 0);
		alpn = (r.flags & NPU_AUDIT_L7_FLAG_ALPN_MASK) >> NPU_AUDIT_L7_FLAG_ALPN_SHIFT;
		assert(alpn == 2 && r.aux_u16 != 0);
		fp = r.aux_u16;
		l7len = build_tls_client_hello_alpn(l7, "", "http/1.1");
		build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 40000, 443, l7, l7len);
		assert(parse_packet(pkt, plen, &r) == 1);
		assert(r.l7_type == NPU_AUDIT_L7_TLS_NO_SNI && r.host_len == 0);
		alpn = (r.flags & NPU_AUDIT_L7_FLAG_ALPN_MASK) >> NPU_AUDIT_L7_FLAG_ALPN_SHIFT;
		assert(alpn == 1 && r.aux_u16 == fp);
		request = "GET /a HTTP/1.1\r\nHost: ua.example\r\nUser-Agent: Mozilla/5.0 (iPhone) MicroMessenger/8.0\r\n\r\n";
		build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 40000, 80, (const uint8_t *)request, (uint32_t)strlen(request));
		assert(parse_packet(pkt, plen, &r) == 1);
		assert(r.l7_type == NPU_AUDIT_L7_HTTP_HOST && strcmp(r.host, "ua.example") == 0);
		assert(r.target_len == 2);
		ua = (r.flags & NPU_AUDIT_L7_FLAG_UA_MASK) >> NPU_AUDIT_L7_FLAG_UA_SHIFT;
		assert(ua == 1);
		request = "GET / HTTP/1.1\r\nHost: b.example\r\nUser-Agent: curl/8.9.0\r\n\r\n";
		build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 40000, 80, (const uint8_t *)request, (uint32_t)strlen(request));
		assert(parse_packet(pkt, plen, &r) == 1);
		ua = (r.flags & NPU_AUDIT_L7_FLAG_UA_MASK) >> NPU_AUDIT_L7_FLAG_UA_SHIFT;
		assert(ua == 14);
		request = "GET / HTTP/1.1\r\nHost: c.example\r\nUser-Agent: Mozilla/5.0 Edg/120.0 Chrome/120.0 Safari/537.36\r\n\r\n";
		build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 40000, 80, (const uint8_t *)request, (uint32_t)strlen(request));
		assert(parse_packet(pkt, plen, &r) == 1);
		ua = (r.flags & NPU_AUDIT_L7_FLAG_UA_MASK) >> NPU_AUDIT_L7_FLAG_UA_SHIFT;
		assert(ua == 6);
		request = "GET / HTTP/1.1\r\nHost: d.example\r\n\r\n";
		build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 40000, 80, (const uint8_t *)request, (uint32_t)strlen(request));
		assert(parse_packet(pkt, plen, &r) == 1);
		assert(!(r.flags & NPU_AUDIT_L7_FLAG_UA_MASK));
		puts("PASS 15: TLS ALPN, handshake fingerprint, nameless handshake and HTTP User-Agent");
	}

	/* 16. The plaintext certificate of a TLS 1.2 server flight names the
	 * service through its subjectAltName. */
	{
		static const uint8_t flight[] = {
			0x16, 0x03, 0x03, 0x00, 0x32,
			0x02, 0x00, 0x00, 0x06, 0, 0, 0, 0, 0, 0,
			0x0b, 0x00, 0x00, 0x24,
			0x00, 0x00, 0x21, 0x00, 0x00, 0x1e,
			0x30, 0x82, 0x00, 0x1a,
			0x06, 0x03, 0x55, 0x1d, 0x11,
			0x04, 0x13, 0x30, 0x11, 0x82, 0x0f,
			's', 'a', 'n', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g',
		};

		build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0x01010101U, 0xc0a80578U, 443, 51000,
				   flight, sizeof(flight));
		assert(parse_packet(pkt, plen, &res) == 1);
		assert(res.l7_type == NPU_AUDIT_L7_TLS_CERT);
		assert(strcmp(res.host, "san.example.org") == 0);
		/* Application data of the same connection carries no name. */
		pkt[54] = 0x17;
		assert(parse_packet(pkt, plen, &res) == 1);
		assert(res.l7_type == NPU_AUDIT_L7_NONE);
		puts("PASS 16: TLS 1.2 certificate subjectAltName names the service");
	}

	/* 4. DNS Query QNAME */
	const uint8_t dns[] = {
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 'w', 'w', 'w', 0x07, 'o', 'p', 'e', 'n', 'w', 'r', 't', 0x03, 'o', 'r', 'g', 0x00,
		0x00, 0x01, 0x00, 0x01
	};
	build_eth_ipv4_udp(pkt, &plen, 0xc0a80578U, 0x08080808U, 49152, 53, dns, sizeof(dns));
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_DNS_QUERY);
	assert(res.aux_u16 == 1);
	assert(strcmp(res.host, "www.openwrt.org") == 0);
	puts("PASS 4: DNS QNAME = www.openwrt.org");

	/* 5. QUIC v1 Initial */
	uint8_t quic[64];
	memset(quic, 0, sizeof(quic));
	quic[0] = 0xc3; /* Long header, Fixed=1, Initial=0 */
	quic[1] = 0x00; quic[2] = 0x00; quic[3] = 0x00; quic[4] = 0x01; /* QUIC v1 */
	quic[5] = 8; /* dcid len */
	quic[14] = 8; /* scid len */
	build_eth_ipv4_udp(pkt, &plen, 0xc0a80578U, 0x01010101U, 52000, 443, quic, sizeof(quic));
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_QUIC_INIT);
	assert(strcmp(res.host, "quic-v1") == 0);
	puts("PASS 5: QUIC = quic-v1");

	/* 6. Truncation & malformed fuzzing (every prefix 0..plen, zero crashes) */
	for (uint32_t cut = 0; cut <= plen; cut++)
		parse_packet(pkt, cut, &res);
	uint8_t bad_tls[64];
	memset(bad_tls, 0xff, sizeof(bad_tls));
	bad_tls[0] = 0x16; bad_tls[1] = 0x03; bad_tls[2] = 0x01; bad_tls[5] = 0x01;
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 1234, 443, bad_tls, sizeof(bad_tls));
	for (uint32_t cut = 0; cut <= plen; cut++)
		parse_packet(pkt, cut, &res);
	puts("PASS 6: Truncation & malformed fuzzing OK");

	/* 7. Core 4 unique-set & threshold verification */
	uint16_t dports[NPU_AUDIT_CLIENT_SET_CAP];
	uint32_t cnt = 0;
	for (uint16_t p = 1000; p < 1025; p++)
		add_unique_u16(dports, &cnt, p);
	for (uint16_t p = 1000; p < 1025; p++)
		add_unique_u16(dports, &cnt, p); /* duplicates ignored */
	assert(cnt == 25);
	puts("PASS 7: Core 4 unique port set = 25");

	test_rfc9001();
	test_quic_packets();
	test_quic_split_hello();
	test_core6();
	test_oaf_wildcards();
	uint8_t signature[] = {0x33, 0x66, 0x00, 0x0a};
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 1234, 7000, signature, sizeof(signature));
	assert(parse_packet(pkt, plen, &res) == 1 && res.l7_type == NPU_AUDIT_L7_NONE);
	assert(res.payload_head_len == sizeof(signature) && !memcmp(res.payload_head, signature, sizeof(signature)));
	puts("PASS 12: TCP payload signature bytes limited to L4 payload");
	/* 13. Pre-bind ABI v4 ring fits post-quantum ClientHello and SQM helpers preserve policy routes */
	{
		uint8_t merged[2048];
		build_tls_client_hello(merged, "first.packet.example");
		l7len = grow_client_hello(merged, 1700U);
		merged[3] = (uint8_t)(1700U >> 8); merged[4] = (uint8_t)1700U;
		build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U,
				   40001, 443, merged, l7len);
		assert(plen > 1536U && plen <= NPU_AUDIT_PREBIND_DATA_MAX);
		assert(parse_packet(pkt, plen, &res) == 1);
		assert(res.l7_type == NPU_AUDIT_L7_TLS_SNI);
		assert(strcmp(res.host, "first.packet.example") == 0);

		/* Meter encoding and dynamic rate evaluation */
		assert(sqm_meter_rate_encode(100000U, 125U) == 100000U);
		assert(sqm_meter_rate_encode(0U, 125U) == 0U);
		assert(sqm_meter_bucket_exp(128U) == 7U);
		assert(sqm_bucket_exp_for_rate(20000U, 128U) <= 7U);
		assert(sqm_bucket_exp_for_rate(500000U, 128U) >= 11U);
		assert(sqm_port_baseline_class(53U, 12345U, 17U) == NPU_SQM_CLASS_Q4);
		assert(sqm_port_baseline_class(12345U, 53U, 17U) != NPU_SQM_CLASS_GAME);
		assert(sqm_port_baseline_class(12345U, 123U, 17U) == NPU_SQM_CLASS_Q4);
		assert(sqm_port_baseline_class(22U, 50000U, 6U) == NPU_SQM_CLASS_Q2);
		assert(sqm_port_baseline_class(443U, 50000U, 6U) == NPU_SQM_CLASS_Q3);

		struct npu_sqm_cfg cfg;
		memset(&cfg, 0, sizeof(cfg));
		cfg.enabled = 1U;
		cfg.ul_kbps = 100000U;
		cfg.dl_kbps = 500000U;
		cfg.bulk_pct_idle = 95U;
		cfg.bulk_pct_game = 60U;
		cfg.bt_pct_idle = 70U;
		cfg.bt_pct_game = 25U;
		uint32_t hold = 0U, dlb = 0U, dlbt = 0U, ulb = 0U, ulbt = 0U, mode = 0U, reason = 0U;
		sqm_eval_dynamic_rates(&cfg, 1U, 10000U, 5000U, 1024U, 1024U, 1000U,
				       &hold, &dlb, &dlbt, &ulb, &ulbt, &mode, &reason);
		assert(mode == NPU_SQM_MODE_GAME && dlb == 300000U && ulb == 60000U);

		/* Policy-route safety on FOE word[10] */
		uint32_t orig_w10 = (5U << AIROHA_FOE_CHAN_SHIFT) | (NPU_SQM_METER_NONE << AIROHA_FOE_SHAPER_SHIFT);
		uint32_t wed_sk = 0U;
		int pol_shaped = 0;

		/* Wi-Fi GDM3 keeps QID=0 and preserves its WED channel */
		uint32_t wifi_w10 = sqm_compute_word10(orig_w10, FE_PSE_PORT_GDM3, 2U, 3U,
						       500000U, NPU_SQM_CLASS_GAME, 0,
						       NPU_SQM_POLICY_SHAPE_NO_CHAN, &wed_sk, &pol_shaped);
		assert(((wifi_w10 & AIROHA_FOE_QID_MASK) >> AIROHA_FOE_QID_SHIFT) == 0U);
		assert(((wifi_w10 & AIROHA_FOE_CHAN_MASK) >> AIROHA_FOE_CHAN_SHIFT) == 5U);
		assert(wed_sk == 1U && pol_shaped == 0);
		assert(((wifi_w10 & AIROHA_FOE_SHAPER_MASK) >> AIROHA_FOE_SHAPER_SHIFT) == NPU_SQM_METER_NONE);
		uint32_t wifi_q3_w10 = sqm_compute_word10(orig_w10, FE_PSE_PORT_GDM3, 2U, 3U,
						  500000U, NPU_SQM_CLASS_Q3, 1,
						  NPU_SQM_POLICY_SHAPE_NO_CHAN, &wed_sk, &pol_shaped);
		assert(((wifi_q3_w10 & AIROHA_FOE_QID_MASK) >> AIROHA_FOE_QID_SHIFT) == 0U);
		assert(((wifi_q3_w10 & AIROHA_FOE_SHAPER_MASK) >> AIROHA_FOE_SHAPER_SHIFT) == NPU_SQM_METER_NONE);
		uint32_t wifi_bulk_w10 = sqm_compute_word10(orig_w10, FE_PSE_PORT_GDM3, 2U, 3U,
						    500000U, NPU_SQM_CLASS_BULK, 0,
						    NPU_SQM_POLICY_BYPASS, &wed_sk, &pol_shaped);
		assert(((wifi_bulk_w10 & AIROHA_FOE_SHAPER_MASK) >> AIROHA_FOE_SHAPER_SHIFT) == NPU_SQM_METER_DL_BULK);

		/* WAN uplink (pse_port == 2) applies wan_chan_override (3 -> ch 2) and restores cleanly */
		uint32_t wan_w10 = sqm_compute_word10(orig_w10, 2U, 2U, 3U,
						      500000U, NPU_SQM_CLASS_BULK, 0,
						      NPU_SQM_POLICY_SHAPE_NO_CHAN, &wed_sk, &pol_shaped);
		assert(((wan_w10 & AIROHA_FOE_CHAN_MASK) >> AIROHA_FOE_CHAN_SHIFT) == 2U);
		assert(((wan_w10 & AIROHA_FOE_QID_MASK) >> AIROHA_FOE_QID_SHIFT) == NPU_SQM_CLASS_BULK);
		assert(((wan_w10 & AIROHA_FOE_SHAPER_MASK) >> AIROHA_FOE_SHAPER_SHIFT) == NPU_SQM_METER_UL_BULK);
		uint32_t rest_w10 = sqm_restore_word10(wan_w10, 2U, 2U, 3U, 5U);
		assert(((rest_w10 & AIROHA_FOE_CHAN_MASK) >> AIROHA_FOE_CHAN_SHIFT) == 5U);
		assert(((rest_w10 & AIROHA_FOE_QID_MASK) >> AIROHA_FOE_QID_SHIFT) == 0U);
		assert(((rest_w10 & AIROHA_FOE_SHAPER_MASK) >> AIROHA_FOE_SHAPER_SHIFT) == NPU_SQM_METER_NONE);

		/* Non-WAN side-router policy flow: BYPASS leaves word[10] untouched */
		uint32_t bypass_w10 = sqm_compute_word10(orig_w10, 1U, 2U, 3U,
							 500000U, NPU_SQM_CLASS_BULK, 1,
							 NPU_SQM_POLICY_BYPASS, &wed_sk, &pol_shaped);
		assert(bypass_w10 == orig_w10 && pol_shaped == 0);

		/* Non-WAN side-router policy flow: SHAPE_NO_CHAN never modifies channel */
		uint32_t shape_w10 = sqm_compute_word10(orig_w10, 1U, 2U, 3U,
							500000U, NPU_SQM_CLASS_BULK, 1,
							NPU_SQM_POLICY_SHAPE_NO_CHAN, &wed_sk, &pol_shaped);
		assert(((shape_w10 & AIROHA_FOE_CHAN_MASK) >> AIROHA_FOE_CHAN_SHIFT) == 5U);
		assert(((shape_w10 & AIROHA_FOE_QID_MASK) >> AIROHA_FOE_QID_SHIFT) == NPU_SQM_CLASS_BULK);
		assert(pol_shaped == 1);

		/* Flow policy upsert, bidirectional lookup, and exact-seq retirement */
		static struct npu_sqm_flow_pol pol_tbl[NPU_SQM_FLOW_POL_CAP];
		memset(pol_tbl, 0, sizeof(pol_tbl));
		sqm_pol_upsert(pol_tbl, 0xc0a86310U, 51234U, 0x08080808U, 443U, 6U,
			       NPU_SQM_CLASS_GAME, 0U, 10U, 2U, 1000U);
		uint8_t cls = 0U, pflags = 0U;
		uint32_t retires = 0U;
		int idx = sqm_pol_lookup(pol_tbl, 0x08080808U, 443U, 0xc0a86310U, 51234U,
					 6U, 1500U, &cls, &pflags, &retires);
		assert(idx >= 0 && cls == NPU_SQM_CLASS_GAME && retires == 0U);
		/* Retire with matching seq (mirrors 999-14 conntrack + 999-02 slot teardown) */
		pol_tbl[idx].retired_seq = pol_tbl[idx].seq;
		assert(sqm_pol_lookup(pol_tbl, 0xc0a86310U, 51234U, 0x08080808U, 443U,
				      6U, 1600U, &cls, &pflags, &retires) == -1);
		assert(retires == 1U);

		/* App tag priority parsing */
		assert(sqm_class_from_app_name("GameX@game") == NPU_SQM_CLASS_GAME);
		assert(sqm_class_from_app_name("Download@bulk") == NPU_SQM_CLASS_BULK);
		assert(sqm_class_from_app_name("BT@bt") == NPU_SQM_CLASS_BT);
		assert(sqm_class_from_app_name("Chat@q3") == NPU_SQM_CLASS_Q3);
		assert(sqm_class_from_app_name("PlainApp") == NPU_SQM_CLASS_INHERIT);

		puts("PASS 13: ABI v4 pre-bind PQ ClientHello, SQM policy-route safety, and retirement");
	}

	{
		/* Per-client IPv4 rate-limit lookup & word[10] meter override safety */
		struct npu_sqm_client_table cl;
		memset(&cl, 0, sizeof(cl));
		cl.count = 2U;
		cl.rules[0].ip = 0xc0a863b5U; /* 192.168.99.181 */
		cl.rules[0].ul_kbps = 20000U;
		cl.rules[0].dl_kbps = 80000U;
		cl.rules[0].flags = NPU_SQM_CLIENT_FLAG_EN;
		cl.rules[1].ip = 0xc0a863b6U; /* 192.168.99.182 (disabled) */
		cl.rules[1].ul_kbps = 10000U;
		cl.rules[1].dl_kbps = 10000U;
		cl.rules[1].flags = 0U;

		uint32_t slot = 99U, dir = 99U, meter = 0U;
		/* Client upload: orig_sip matches */
		assert(sqm_client_lookup(&cl, 0xc0a863b5U, 0x01010101U, 0x01010101U,
					 &slot, &dir, &meter) == 1);
		assert(slot == 0U && dir == 0U && meter == NPU_SQM_CLIENT_METER_BASE);
		/* Client NAT download: new_dip matches */
		assert(sqm_client_lookup(&cl, 0x01010101U, 0xc0a8c764U, 0xc0a863b5U,
					 &slot, &dir, &meter) == 1);
		assert(slot == 0U && dir == 1U && meter == NPU_SQM_CLIENT_METER_BASE + 1U);
		/* Disabled rule never matches */
		assert(sqm_client_lookup(&cl, 0xc0a863b6U, 0x01010101U, 0x01010101U,
					 &slot, &dir, &meter) == 0);
		/* Unmatched IP falls through to global SQM */
		assert(sqm_client_lookup(&cl, 0xc0a86301U, 0x08080808U, 0xc0a86301U,
					 &slot, &dir, &meter) == 0);

		/* Non-WAN policy flow in SHAPE_NO_CHAN gets client meter without changing channel */
		uint32_t orig_w10 = (5U << AIROHA_FOE_CHAN_SHIFT) | (NPU_SQM_METER_NONE << AIROHA_FOE_SHAPER_SHIFT);
		uint32_t wed_sk = 0U;
		int pol_shaped = 0;
		uint32_t cl_w10 = sqm_compute_word10_ex(orig_w10, 1U, 2U, 3U, 500000U,
							NPU_SQM_CLASS_BULK, 1,
							NPU_SQM_POLICY_SHAPE_NO_CHAN,
							NPU_SQM_CLIENT_METER_BASE,
							&wed_sk, &pol_shaped);
		assert(((cl_w10 & AIROHA_FOE_CHAN_MASK) >> AIROHA_FOE_CHAN_SHIFT) == 5U);
		assert(((cl_w10 & AIROHA_FOE_SHAPER_MASK) >> AIROHA_FOE_SHAPER_SHIFT) == NPU_SQM_CLIENT_METER_BASE);
		assert(pol_shaped == 1);

		/* Wi-Fi GDM3 keeps qid=0 with client meter */
		uint32_t wf_w10 = sqm_compute_word10_ex(orig_w10, FE_PSE_PORT_GDM3, 2U, 3U, 500000U,
							NPU_SQM_CLASS_GAME, 0,
							NPU_SQM_POLICY_SHAPE_NO_CHAN,
							NPU_SQM_CLIENT_METER_BASE + 1U,
							&wed_sk, &pol_shaped);
		assert(((wf_w10 & AIROHA_FOE_QID_MASK) >> AIROHA_FOE_QID_SHIFT) == 0U);
		assert(((wf_w10 & AIROHA_FOE_SHAPER_MASK) >> AIROHA_FOE_SHAPER_SHIFT) == NPU_SQM_CLIENT_METER_BASE + 1U);

		/* BYPASS still leaves non-WAN policy flow untouched */
		uint32_t bp_w10 = sqm_compute_word10_ex(orig_w10, 1U, 2U, 3U, 500000U,
							NPU_SQM_CLASS_BULK, 1,
							NPU_SQM_POLICY_BYPASS,
							NPU_SQM_CLIENT_METER_BASE,
							&wed_sk, &pol_shaped);
		assert(bp_w10 == orig_w10);
		puts("PASS 17: per-client IPv4 TRTCM meter lookup & policy/WED safety");
	}

	/* 14. ABI v4 flow-record accounting: per-host totals, TCP/UDP split,
	 * per-port slots, 64-bit carry, seqlock dedup and OAF port categories. */
	{
		static struct npu_audit_client_traffic traffic[NPU_AUDIT_MAX_CLIENTS];
		static struct npu_audit_client_port ports[NPU_AUDIT_MAX_CLIENTS * NPU_AUDIT_PORTS_PER_CLIENT];
		static struct npu_audit_oaf_telem telem;
		static struct npu_audit_flow_rec recs[8];
		static struct npu_audit_flow_rec_hdr hdr = { NPU_AUDIT_FLOW_REC_MAGIC, 0, 2, 1000 };
		static uint32_t ips[NPU_AUDIT_MAX_CLIENTS];
		struct npu_audit_acct_input in;
		struct npu_audit_acct_result res;
		uint8_t db[256] = { 0 };
		struct npu_oaf_db_hdr *db_hdr = (struct npu_oaf_db_hdr *)db;
		struct npu_oaf_rule *rule;
		struct npu_oaf_app *app;

		memset(&in, 0, sizeof(in));
		memset(traffic, 0, sizeof(traffic));
		memset(ports, 0, sizeof(ports));
		memset(&telem, 0, sizeof(telem));
		test_acct_count = 0;
		in.hdr = &hdr; in.recs = recs; in.traffic = traffic; in.ports = ports; in.telem = &telem;
		in.last_seq = &(uint32_t){ 0 };
		in.client_ctx = ips;

		/* Minimal OAF DB: one port rule TCP/443 -> app 0 -> category 2. */
		db_hdr->magic = NPU_OAF_DB_MAGIC; db_hdr->version = NPU_OAF_DB_VERSION;
		db_hdr->cat_count = 3; db_hdr->app_count = 1; db_hdr->rule_count = 1;
		db_hdr->apps_off = 64; db_hdr->rules_off = 128;
		app = (struct npu_oaf_app *)(db + db_hdr->apps_off);
		app->cat_idx = 2;
		rule = (struct npu_oaf_rule *)(db + db_hdr->rules_off);
		rule->app_idx = 0; rule->proto = 6; rule->dport_min = 443; rule->dport_max = 443;
		in.db = db_hdr; in.db_base = db;

		recs[0] = (struct npu_audit_flow_rec){ 0xc0a8010aU, 1000, 5000, (6U << 24) | (443U << 8) };
		recs[1] = (struct npu_audit_flow_rec){ 0xc0a8010aU, 200, 800, (17U << 24) | (443U << 8) };
		recs[2] = (struct npu_audit_flow_rec){ 0xc0a8010bU, 10, 20, (6U << 24) | (80U << 8) };
		recs[3] = (struct npu_audit_flow_rec){ 0xc0a8010aU, 0, 0, (6U << 24) | (22U << 8) };
		hdr.count = 4;
		res = npu_audit_acct_records(&in);
		/* No client allocator: every record is dropped, nothing is counted. */
		assert(res.processed == 0 && res.dropped == 3 && res.seq == 2);
		assert(traffic[0].tx_lo == 0);

		in.client_index = test_acct_client_index;
		*in.last_seq = 0;
		res = npu_audit_acct_records(&in);
		assert(res.processed == 3 && res.dropped == 0);
		assert(traffic[0].tx_lo == 1200 && traffic[0].rx_lo == 5800);
		assert(traffic[0].tcp_lo == 6000 && traffic[0].udp_lo == 1000);
		assert(traffic[1].tx_lo == 10 && traffic[1].rx_lo == 20);
		assert(ports[0].proto == 6 && ports[0].dport == 443 && ports[0].tx_bytes == 1000 && ports[0].rx_bytes == 5000);
		assert(ports[1].proto == 17 && ports[1].dport == 443 && ports[1].tx_bytes == 200 && ports[1].rx_bytes == 800);
		assert(ports[NPU_AUDIT_PORTS_PER_CLIENT].dport == 80 && ports[NPU_AUDIT_PORTS_PER_CLIENT].tx_bytes == 10);
		/* TCP/443 is categorised by the port rule; UDP/443 and TCP/80 are not. */
		assert(telem.cat_tx_lo[2] == 1000 && telem.cat_rx_lo[2] == 5000);
		assert(telem.cat_tx_lo[0] == 0 && telem.cat_tx_lo[1] == 0);

		/* Same stable sequence must not be counted twice; odd (writing) seq is skipped. */
		res = npu_audit_acct_records(&in);
		assert(res.processed == 0 && traffic[0].tx_lo == 1200);
		hdr.seq = 3; hdr.count = 1;
		res = npu_audit_acct_records(&in);
		assert(res.processed == 0 && traffic[0].tx_lo == 1200);

		/* 64-bit carry across two walks. */
		hdr.seq = 4; hdr.count = 1;
		recs[0] = (struct npu_audit_flow_rec){ 0xc0a8010aU, 0xffffffffU, 0xffffffffU, (6U << 24) | (443U << 8) };
		res = npu_audit_acct_records(&in);
		hdr.seq = 6;
		res = npu_audit_acct_records(&in);
		assert(res.processed == 1 && traffic[0].tx_hi == 2 && traffic[0].tx_lo == 1198);
		assert(traffic[0].rx_hi == 2 && traffic[0].rx_lo == 5798);

		/* 16 per-client port slots: a 17th port replaces the slot with the least traffic. */
		memset(traffic, 0, sizeof(traffic));
		memset(ports, 0, sizeof(ports));
		test_acct_count = 0;
		for (uint32_t i = 0; i <= NPU_AUDIT_PORTS_PER_CLIENT; i++) {
			hdr.seq = 10 + 2 * i; hdr.count = 1;
			recs[0] = (struct npu_audit_flow_rec){ 0xc0a8010cU, 1000 + i * 1000, 0, (6U << 24) | ((1000 + i) << 8) };
			res = npu_audit_acct_records(&in);
			assert(res.processed == 1);
		}
		uint32_t used = 0, has_first = 0, has_last = 0;
		for (uint32_t i = 0; i < NPU_AUDIT_PORTS_PER_CLIENT; i++) {
			if (!ports[i].dport) continue;
			used++;
			has_first += ports[i].dport == 1000;
			has_last += ports[i].dport == 1000 + NPU_AUDIT_PORTS_PER_CLIENT;
		}
		assert(used == NPU_AUDIT_PORTS_PER_CLIENT && !has_first && has_last);
		assert(traffic[0].tx_lo == 153000);
		puts("PASS 15: ABI v4 flow records aggregate per host, port, protocol and category");
	}

	{
		/* Phase 2: IFC count-only rate calculation (overhead-subtracted, wrap/stall safe) */
		uint32_t k = ifc_compute_kbps(0ULL, 1250000ULL + 6600ULL, 1000U, 2000U, 0ULL, 100ULL, 66U);
		assert(k == 10000U); /* 1.25 MB/s payload = 10 Mbps */
		assert(ifc_compute_kbps(0ULL, 6600ULL, 1000U, 2000U, 0ULL, 100ULL, 66U) == 0U);
		assert(ifc_compute_kbps(1000ULL, 500ULL, 1000U, 2000U, 0ULL, 10ULL, 66U) == 0U);
		assert(ifc_compute_kbps(0ULL, 1250000ULL, 1000U, 1050U, 0ULL, 10ULL, 66U) == 0U);
		puts("PASS 18: Phase 2 IFC observer rate calculation and bounds");
	}
	if (argc > 1) test_real_oaf(argv[1]);
	puts("ALL NPU AUDIT SELFTESTS PASSED!");
	return 0;
}
