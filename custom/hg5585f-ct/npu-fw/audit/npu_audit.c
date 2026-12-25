#ifndef NPU_AUDIT_HOST_TEST
#include "../npu_aux.h"
#endif
#include "npu_audit_abi.h"

#define NPU_AUX_CMD_STOP	2U
#define FE_BASE			0x1fb50000U
#define QDMA0_BASE		(FE_BASE + 0x4000U)
#define QDMA1_BASE		(FE_BASE + 0x6000U)
#define RX16_RING_OFF		0x0e00U
#define QDMA_DESC_DONE		0x80000000U
#define QDMA_DESC_MORE		0x20000000U
#define PPE1_BASE		(FE_BASE + 0x0c00U)
#define PPE2_BASE		(FE_BASE + 0x1c00U)
#define PPE_TB_BASE_OFF		0x0220U
#define PPE_RAM_CTRL_OFF	0x031cU
#define PPE_RAM_ENTRY_OFF	0x0320U
#define AIROHA_FOE_DPI_BIT	0x00000080U
#define AIROHA_FOE_QID_MASK	0x00000700U
#define AIROHA_FOE_QID_SHIFT	8U
#define AIROHA_FOE_CHAN_MASK	0x0000f800U
#define AIROHA_FOE_CHAN_SHIFT	11U
#define AIROHA_FOE_SHAPER_MASK	0x00ff0000U
#define AIROHA_FOE_SHAPER_SHIFT	16U
#define FE_PSE_PORT_GDM3	8U
#define QDMA_INGRESS_TRTCM_CFG	0x0070U
#define QDMA_INGRESS_TRTCM_PAR	0x0074U
#define QDMA_INGRESS_TRTCM_LO	0x0078U
#define QDMA_INGRESS_TRTCM_HI	0x007cU
#define QDMA_LMGR_FREE_OFF	0x10f0U
#define FE_PSE_P7_OQ_OFF	0x016cU
#define NPU_CYCLES_PER_MS	880000U
#define NPU_CYCLES_PER_US	880U

/* GDM MIB bases (from airoha_regs.h) */
#define GDM_MIB_BASE_1		0x0500U
#define GDM_MIB_BASE_2		0x1500U
#define GDM_MIB_BASE_3		0x1100U
#define GDM_MIB_BASE_4		0x2500U

struct qdma_rx_desc {
	uint32_t tcp_ts_reply;
	uint32_t ctrl;
	uint32_t addr;
	uint32_t data;
	uint32_t msg0;
	uint32_t msg1;
	uint32_t msg2;
	uint32_t msg3;
};

struct rx16_ring_ctx {
	uint32_t qdma_base;
	uint32_t desc_phys;
	uint32_t buf_phys;
	uint32_t ndesc;
	uint32_t cpu_idx;
	uint32_t tail_idx;
	uint32_t active;
	uint32_t in_sg;
};

struct parsed_pkt {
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

#ifndef NPU_AUDIT_HOST_TEST
static inline void mem_fence(void)
{
	__asm__ volatile("fence iorw, iorw" ::: "memory");
}

static inline uint32_t rd32(uint32_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void wr32(uint32_t addr, uint32_t val)
{
	*(volatile uint32_t *)addr = val;
}

static inline uint32_t rd_mcycle(void)
{
	uint32_t v;

	__asm__ volatile("csrr %0, mcycle" : "=r"(v));
	return v;
}

static inline uint32_t phys_to_uncached(uint32_t phys)
{
	return 0x40000000U | (phys & 0x3fffffffU);
}
#endif

static inline uint16_t rd_be16(const volatile uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static inline uint32_t rd_be32(const volatile uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline int is_ascii_host_char(uint8_t c)
{
	if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	    (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' ||
	    c == ':')
		return 1;
	return 0;
}

static inline uint8_t ascii_lower(uint8_t c)
{
	if (c >= 'A' && c <= 'Z')
		return (uint8_t)(c + ('a' - 'A'));
	return c;
}

/* ---------- Text-only SHA-256/HKDF/AES helpers for QUIC Initial ---------- */

static uint32_t rotr32(uint32_t x, uint32_t n)
{
	return (x >> n) | (x << (32U - n));
}

static void sha_constants(volatile uint32_t constants[64])
{
	constants[0]=0x428a2f98U; constants[1]=0x71374491U;
	constants[2]=0xb5c0fbcfU; constants[3]=0xe9b5dba5U;
	constants[4]=0x3956c25bU; constants[5]=0x59f111f1U;
	constants[6]=0x923f82a4U; constants[7]=0xab1c5ed5U;
	constants[8]=0xd807aa98U; constants[9]=0x12835b01U;
	constants[10]=0x243185beU; constants[11]=0x550c7dc3U;
	constants[12]=0x72be5d74U; constants[13]=0x80deb1feU;
	constants[14]=0x9bdc06a7U; constants[15]=0xc19bf174U;
	constants[16]=0xe49b69c1U; constants[17]=0xefbe4786U;
	constants[18]=0x0fc19dc6U; constants[19]=0x240ca1ccU;
	constants[20]=0x2de92c6fU; constants[21]=0x4a7484aaU;
	constants[22]=0x5cb0a9dcU; constants[23]=0x76f988daU;
	constants[24]=0x983e5152U; constants[25]=0xa831c66dU;
	constants[26]=0xb00327c8U; constants[27]=0xbf597fc7U;
	constants[28]=0xc6e00bf3U; constants[29]=0xd5a79147U;
	constants[30]=0x06ca6351U; constants[31]=0x14292967U;
	constants[32]=0x27b70a85U; constants[33]=0x2e1b2138U;
	constants[34]=0x4d2c6dfcU; constants[35]=0x53380d13U;
	constants[36]=0x650a7354U; constants[37]=0x766a0abbU;
	constants[38]=0x81c2c92eU; constants[39]=0x92722c85U;
	constants[40]=0xa2bfe8a1U; constants[41]=0xa81a664bU;
	constants[42]=0xc24b8b70U; constants[43]=0xc76c51a3U;
	constants[44]=0xd192e819U; constants[45]=0xd6990624U;
	constants[46]=0xf40e3585U; constants[47]=0x106aa070U;
	constants[48]=0x19a4c116U; constants[49]=0x1e376c08U;
	constants[50]=0x2748774cU; constants[51]=0x34b0bcb5U;
	constants[52]=0x391c0cb3U; constants[53]=0x4ed8aa4aU;
	constants[54]=0x5b9cca4fU; constants[55]=0x682e6ff3U;
	constants[56]=0x748f82eeU; constants[57]=0x78a5636fU;
	constants[58]=0x84c87814U; constants[59]=0x8cc70208U;
	constants[60]=0x90befffaU; constants[61]=0xa4506cebU;
	constants[62]=0xbef9a3f7U; constants[63]=0xc67178f2U;
}

static void sha256_compress(uint32_t *s, const uint8_t *b)
{
	uint32_t w[16], a, bb, c, d, e, f, g, h;
	volatile uint32_t constants[64];
	sha_constants(constants);
	for (uint32_t i = 0; i < 16; i++)
		w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
		       ((uint32_t)b[i * 4 + 2] << 8) | b[i * 4 + 3];
	a = s[0]; bb = s[1]; c = s[2]; d = s[3]; e = s[4]; f = s[5]; g = s[6]; h = s[7];
	for (uint32_t i = 0; i < 64; i++) {
		if (i >= 16U) {
			uint32_t prev15 = w[(i - 15U) & 15U];
			uint32_t prev2 = w[(i - 2U) & 15U];
			uint32_t sigma0 = rotr32(prev15, 7) ^ rotr32(prev15, 18) ^ (prev15 >> 3);
			uint32_t sigma1 = rotr32(prev2, 17) ^ rotr32(prev2, 19) ^ (prev2 >> 10);
			w[i & 15U] += sigma0 + w[(i - 7U) & 15U] + sigma1;
		}
		uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = h + s1 + ch + constants[i] + w[i & 15U];
		uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
		uint32_t t2 = s0 + maj;
		h = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
	}
	s[0] += a; s[1] += bb; s[2] += c; s[3] += d;
	s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

struct sha256_ctx {
	uint32_t state[8];
	uint32_t bytes;
	uint32_t used;
	uint8_t block[64];
};

static void sha256_init(struct sha256_ctx *ctx)
{
	ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
	ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
	ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
	ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
	ctx->bytes = 0; ctx->used = 0;
}

static void sha256_update(struct sha256_ctx *ctx, const volatile uint8_t *in, uint32_t len)
{
	ctx->bytes += len;
	for (uint32_t index = 0; index < len; index++) {
		ctx->block[ctx->used++] = in[index];
		if (ctx->used == 64U) {
			sha256_compress(ctx->state, ctx->block);
			ctx->used = 0;
		}
	}
}

static void sha256_final(struct sha256_ctx *ctx, uint8_t out[32])
{
	uint32_t bits_lo = ctx->bytes << 3, bits_hi = ctx->bytes >> 29;
	ctx->block[ctx->used++] = 0x80;
	if (ctx->used > 56U) {
		while (ctx->used < 64U) ctx->block[ctx->used++] = 0;
		sha256_compress(ctx->state, ctx->block);
		ctx->used = 0;
	}
	while (ctx->used < 56U) ctx->block[ctx->used++] = 0;
	for (uint32_t index = 0; index < 4; index++) {
		ctx->block[56 + index] = (uint8_t)(bits_hi >> (24U - index * 8U));
		ctx->block[60 + index] = (uint8_t)(bits_lo >> (24U - index * 8U));
	}
	sha256_compress(ctx->state, ctx->block);
	for (uint32_t i = 0; i < 8; i++) {
		out[i * 4] = (uint8_t)(ctx->state[i] >> 24); out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8); out[i * 4 + 3] = (uint8_t)ctx->state[i];
	}
}

static void sha256(const volatile uint8_t *in, uint32_t len, uint8_t out[32])
{
	struct sha256_ctx ctx;
	sha256_init(&ctx);
	sha256_update(&ctx, in, len);
	sha256_final(&ctx, out);
}

static void hmac_sha256(const volatile uint8_t *key, uint32_t klen, const volatile uint8_t *msg,
				uint32_t mlen, uint8_t out[32])
{
	uint8_t k0[64], pad[64], inner[32];
	struct sha256_ctx ctx;
	for (uint32_t i = 0; i < 64; i++) k0[i] = 0;
	if (klen > 64U) { sha256(key, klen, k0); } else for (uint32_t i = 0; i < klen; i++) k0[i] = key[i];
	for (uint32_t i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x36U;
	sha256_init(&ctx); sha256_update(&ctx, pad, 64); sha256_update(&ctx, msg, mlen); sha256_final(&ctx, inner);
	for (uint32_t i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x5cU;
	sha256_init(&ctx); sha256_update(&ctx, pad, 64); sha256_update(&ctx, inner, 32); sha256_final(&ctx, out);
}

static void hkdf_extract(const volatile uint8_t *salt, const volatile uint8_t *ikm, uint32_t ilen,
				 uint8_t out[32])
{
	hmac_sha256(salt, 20, ikm, ilen, out);
}

static void hkdf_expand_label(const uint8_t *secret, const volatile uint8_t *label,
				      uint32_t llen, uint8_t *out, uint32_t olen)
{
	uint8_t info[64], t[32];
	uint32_t n = 0;
	info[n++] = (uint8_t)(olen >> 8); info[n++] = (uint8_t)olen;
	info[n++] = (uint8_t)(6U + llen);
	info[n++] = 't'; info[n++] = 'l'; info[n++] = 's'; info[n++] = '1'; info[n++] = '3'; info[n++] = ' ';
	for (uint32_t i = 0; i < llen; i++) info[n++] = label[i];
	info[n++] = 0; /* empty context */
	uint8_t one[65];
	for (uint32_t i = 0; i < n; i++) one[i] = info[i];
	one[n] = 1;
	hmac_sha256(secret, 32, one, n + 1U, t);
	for (uint32_t i = 0; i < olen; i++) out[i] = t[i];
}

static uint8_t aes_xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1bU)); }
static uint8_t aes_gfmul(uint8_t a, uint8_t b)
{
	uint8_t r = 0;
	for (uint32_t i = 0; i < 8; i++) { if (b & 1U) r ^= a; a = aes_xtime(a); b >>= 1; }
	return r;
}
static uint8_t aes_sbox(uint8_t x)
{
	uint8_t y = x;
	for (uint32_t index = 0; index < 6; index++) y = aes_gfmul(aes_gfmul(y, y), x);
	y = aes_gfmul(y, y);
	return (uint8_t)(y ^ (uint8_t)((y << 1) | (y >> 7)) ^ (uint8_t)((y << 2) | (y >> 6)) ^
			(y << 3 | y >> 5) ^ (y << 4 | y >> 4) ^ 0x63U);
}
static void aes_expand(const uint8_t key[16], uint8_t rk[176])
{
	for (uint32_t i = 0; i < 16; i++) rk[i] = key[i];
	uint32_t bytes = 16; uint8_t rc = 1;
	while (bytes < 176) {
		uint8_t t0 = rk[bytes - 4], t1 = rk[bytes - 3], t2 = rk[bytes - 2], t3 = rk[bytes - 1];
		if ((bytes & 15U) == 0) { uint8_t q = t0; t0 = aes_sbox(t1) ^ rc; t1 = aes_sbox(t2); t2 = aes_sbox(t3); t3 = aes_sbox(q); rc = aes_xtime(rc); }
		rk[bytes] = rk[bytes - 16] ^ t0; rk[bytes + 1] = rk[bytes - 15] ^ t1;
		rk[bytes + 2] = rk[bytes - 14] ^ t2; rk[bytes + 3] = rk[bytes - 13] ^ t3; bytes += 4;
	}
}
static void aes_encrypt_expanded(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];
	for (uint32_t i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
	for (uint32_t round = 1; round <= 10; round++) {
		uint8_t t[16];
		for (uint32_t i = 0; i < 16; i++) t[i] = aes_sbox(s[i]);
		for (uint32_t c = 0; c < 4; c++) {
			uint8_t a0=t[c*4], a1=t[c*4+1], a2=t[c*4+2], a3=t[c*4+3];
			s[c*4] = a0; s[c*4+1] = a1; s[c*4+2] = a2; s[c*4+3] = a3;
		}
		uint8_t u[16];
		for (uint32_t r = 0; r < 4; r++) for (uint32_t c = 0; c < 4; c++) u[c*4+r] = s[((c + r) & 3U) * 4 + r];
		for (uint32_t c = 0; c < 4; c++) {
			uint8_t a0=u[c*4], a1=u[c*4+1], a2=u[c*4+2], a3=u[c*4+3];
			if (round != 10) { s[c*4]=aes_gfmul(a0,2)^aes_gfmul(a1,3)^a2^a3; s[c*4+1]=a0^aes_gfmul(a1,2)^aes_gfmul(a2,3)^a3; s[c*4+2]=a0^a1^aes_gfmul(a2,2)^aes_gfmul(a3,3); s[c*4+3]=aes_gfmul(a0,3)^a1^a2^aes_gfmul(a3,2); }
			else { s[c*4]=a0; s[c*4+1]=a1; s[c*4+2]=a2; s[c*4+3]=a3; }
		}
		for (uint32_t i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
	}
	for (uint32_t i = 0; i < 16; i++) out[i] = s[i];
}

static void aes_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
	uint8_t rk[176];
	aes_expand(key, rk);
	aes_encrypt_expanded(rk, in, out);
}

static void aes_ctr(const uint8_t key[16], const uint8_t iv[12], uint32_t pn,
			    const volatile uint8_t *in, uint8_t *out, uint32_t len)
{
	uint8_t ctr[16], stream[16], rk[176];
	aes_expand(key, rk);
	for (uint32_t i = 0; i < 12; i++) ctr[i] = iv[i];
	ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 2;
	/* QUIC nonce is IV XOR packet number encoded in the low 8 bytes. */
	for (uint32_t i = 0; i < 4; i++) ctr[8 + i] ^= (uint8_t)(pn >> (24U - i * 8U));
	for (uint32_t off = 0; off < len; off += 16) {
		aes_encrypt_expanded(rk, ctr, stream);
		uint32_t n = len - off; if (n > 16) n = 16;
		for (uint32_t i = 0; i < n; i++) out[off + i] = in[off + i] ^ stream[i];
		for (int i = 15; i >= 12; i--) { ctr[i]++; if (ctr[i]) break; }
	}
}

static void zero_mem32(volatile uint32_t *dst, uint32_t words)
{
	for (uint32_t i = 0; i < words; i++)
		dst[i] = 0;
}

/* ---------- L7 Parsers (all strictly bounds-checked, zero libc) ---------- */

/* What a ClientHello reveals besides its server name: ALPN and a 16-bit
 * fingerprint of the cipher suites, extension types, groups and point
 * formats (a JA3-like hash), for connections that carry no name. */
struct tls_hello_info {
	uint8_t valid;
	uint8_t alpn;
	uint16_t fingerprint;
};

static uint32_t fnv_byte(uint32_t hash, uint32_t byte)
{
	return (hash ^ byte) * 16777619U;
}

/* ALPN code of the first protocol name of an ALPN extension. */
static uint8_t tls_alpn_code(const volatile uint8_t *p, uint32_t len)
{
	uint32_t list, pos, end, nlen;

	if (len < 2)
		return 0;
	list = rd_be16(p);
	pos = 2;
	end = pos + list < len ? pos + list : len;
	if (pos >= end)
		return 0;
	nlen = p[pos++];
	if (!nlen || pos + nlen > end)
		return 0;
	if (nlen == 2 && p[pos] == 'h' && p[pos + 1] == '2')
		return 2;
	if (nlen == 3 && p[pos] == 'd' && p[pos + 1] == 'o' && p[pos + 2] == 't')
		return 3;
	if (nlen == 3 && p[pos] == 'd' && p[pos + 1] == 'o' && p[pos + 2] == 'q')
		return 4;
	if (nlen == 3 && p[pos] == 'h' && p[pos + 1] == 'q' && p[pos + 2] == '-')
		return 5;
	if (nlen == 8 && p[pos] == 'h' && p[pos + 1] == 't' && p[pos + 2] == 't' && p[pos + 3] == 'p' &&
	    p[pos + 4] == '/' && p[pos + 5] == '1' && p[pos + 6] == '.' && p[pos + 7] == '1')
		return 1;
	return 6;
}

static uint16_t parse_tls_client_hello_ex(const volatile uint8_t *p, uint32_t len,
					 char *out, uint32_t cap, int truncated, struct tls_hello_info *info)
{
	uint32_t off, hs_len, ext_end, hash = 2166136261U, sni_len = 0;
	uint32_t cipher_off = 0, cipher_len = 0;

	if (info) { info->valid = 0; info->alpn = 0; info->fingerprint = 0; }

	if (len < 4 || p[0] != 0x01)
		return 0;
	hs_len = ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
	if (!cap || hs_len < 38U)
		return 0;
	/* QUIC may deliver only the leading fragment of a large ClientHello. The
	 * server_name extension comes first, so a truncated hello still names
	 * the service when the caller allows it. */
	if (hs_len + 4U <= len)
		len = hs_len + 4U;
	else if (!truncated)
		return 0;
	off = 4;
	/* client_version(2) + random(32) */
	off += 34;
	if (off >= len)
		return 0;
	/* session_id */
	uint32_t sid_len = p[off++];
	if (sid_len > 32 || off + sid_len + 2 > len)
		return 0;
	off += sid_len;
	/* cipher_suites */
	uint32_t cs_len = rd_be16(p + off);
	off += 2;
	if (cs_len == 0 || (cs_len & 1) || off + cs_len + 1 > len)
		return 0;
	cipher_off = off;
	cipher_len = cs_len < 64U ? cs_len : 64U;
	if (info) info->valid = 1;
	off += cs_len;
	/* compression_methods */
	uint32_t cm_len = p[off++];
	if (cm_len == 0 || off + cm_len + 2 > len)
		return 0;
	off += cm_len;
	/* extensions */
	uint32_t ext_len = rd_be16(p + off);
	off += 2;
	ext_end = off + ext_len;
	if (ext_end > len) {
		if (!truncated)
			return 0;
		ext_end = len;
	}

	for (uint32_t iter = 0; iter < 64 && off + 4 <= ext_end; iter++) {
		uint16_t etype = rd_be16(p + off);
		uint16_t elen = rd_be16(p + off + 2);
		off += 4;
		if (info) {
			hash = fnv_byte(hash, etype >> 8); hash = fnv_byte(hash, etype & 0xffU);
			if ((etype == 0x000a || etype == 0x000b) && off + elen <= len)
				for (uint32_t i = 0; i < elen; i++) hash = fnv_byte(hash, p[off + i]);
			if (etype == 0x0010 && off + elen <= len) info->alpn = tls_alpn_code(p + off, elen);
		}
		if (off + elen > ext_end)
			break;
		if (etype == 0x0000 && elen >= 5) {
			uint32_t list_len = rd_be16(p + off);
			uint32_t pos = off + 2;
			uint32_t end = pos + list_len;
			if (end > off + elen)
				end = off + elen;
			if (pos + 3 <= end && p[pos] == 0x00) {
				uint16_t nlen = rd_be16(p + pos + 1);
				pos += 3;
				if (nlen > 0 && pos + nlen <= end) {
					uint16_t out_len = 0;
					for (uint32_t i = 0; i < nlen && (uint32_t)out_len + 1U < cap; i++) {
						uint8_t c = p[pos + i];
						if (!is_ascii_host_char(c))
							return 0;
						out[out_len++] = (char)ascii_lower(c);
					}
					out[out_len] = 0;
					sni_len = out_len;
				}
			}
		}
		off += elen;
	}
	if (info) {
		for (uint32_t i = 0; i < cipher_len; i++) hash = fnv_byte(hash, p[cipher_off + i]);
		info->fingerprint = (uint16_t)(hash ^ (hash >> 16));
	}
	return (uint16_t)sni_len;
}

#ifdef NPU_AUDIT_HOST_TEST
static uint16_t parse_tls_client_hello(const volatile uint8_t *p, uint32_t len,
				       char *out, uint32_t cap)
{
	return parse_tls_client_hello_ex(p, len, out, cap, 0, 0);
}
#endif

static uint16_t parse_tls_sni(const volatile uint8_t *p, uint32_t len,
			      char *out, uint32_t cap, struct tls_hello_info *info)
{
	if (len < 9 || p[0] != 0x16 || p[1] != 0x03 || p[2] < 0x01 || p[2] > 0x04)
		return 0;
	uint32_t rec_len = rd_be16(p + 3);
	if (rec_len > len - 5U || rec_len < 4U)
		return 0;
	return parse_tls_client_hello_ex(p + 5, rec_len, out, cap, 0, info);
}

static uint32_t quic_varint(const volatile uint8_t *p, uint32_t len, uint32_t *v)
{
	if (!len) return 0;
	uint8_t b = p[0]; uint32_t n = 1U << (b >> 6); if (n > len) return 0;
	uint32_t x = b & 0x3fU;
	for (uint32_t i = 1; i < n; i++) {
		if (x > 0x00ffffffU) return 0;
		x = (x << 8) | p[i];
	}
	*v = x; return n;
}

static uint32_t quic_skip_varint(const uint8_t *input, uint32_t length)
{
	if (!length) return 0;
	uint32_t size = 1U << (input[0] >> 6);
	return size <= length ? size : 0U;
}

static uint16_t quic_fallback_label(char *out, uint32_t cap, int version)
{
	if (version == 0) {
		if (cap < 11U) return 0;
		out[0]='q'; out[1]='u'; out[2]='i'; out[3]='c'; out[4]='-';
		out[5]='d'; out[6]='r'; out[7]='a'; out[8]='f'; out[9]='t'; out[10]=0;
		return 10;
	}
	if (cap < 8U) return 0;
	out[0]='q'; out[1]='u'; out[2]='i'; out[3]='c'; out[4]='-'; out[5]='v'; out[6]=version==2?'2':'1'; out[7]=0;
	return 7;
}

static void quic_keys(const volatile uint8_t *dcid, uint32_t dcid_len, int v2,
		      uint8_t key[16], uint8_t iv[12], uint8_t hp[16])
{
	volatile uint8_t salt[20], label[10];
	uint8_t initial[32], secret[32];
	if (v2) {
		salt[0]=0x0d; salt[1]=0xed; salt[2]=0xe3; salt[3]=0xde; salt[4]=0xf7;
		salt[5]=0x00; salt[6]=0xa6; salt[7]=0xdb; salt[8]=0x81; salt[9]=0x93;
		salt[10]=0x81; salt[11]=0xbe; salt[12]=0x6e; salt[13]=0x26; salt[14]=0x9d;
		salt[15]=0xcb; salt[16]=0xf9; salt[17]=0xbd; salt[18]=0x2e; salt[19]=0xd9;
	} else {
		salt[0]=0x38; salt[1]=0x76; salt[2]=0x2c; salt[3]=0xf7; salt[4]=0xf5;
		salt[5]=0x59; salt[6]=0x34; salt[7]=0xb3; salt[8]=0x4d; salt[9]=0x17;
		salt[10]=0x9a; salt[11]=0xe6; salt[12]=0xa4; salt[13]=0xc8; salt[14]=0x0c;
		salt[15]=0xad; salt[16]=0xcc; salt[17]=0xbb; salt[18]=0x7f; salt[19]=0x0a;
	}
	hkdf_extract(salt, dcid, dcid_len, initial);
	label[0]='c'; label[1]='l'; label[2]='i'; label[3]='e'; label[4]='n';
	label[5]='t'; label[6]=' '; label[7]='i'; label[8]='n';
	hkdf_expand_label(initial, label, 9, secret, 32);
	label[0]='q'; label[1]='u'; label[2]='i'; label[3]='c';
	uint32_t end = 4U;
	if (v2) { label[end++]='v'; label[end++]='2'; }
	label[end++]=' '; label[end]='k'; label[end+1]='e'; label[end+2]='y';
	hkdf_expand_label(secret, label, end+3, key, 16);
	label[end]='i'; label[end+1]='v';
	hkdf_expand_label(secret, label, end+2, iv, 12);
	label[end]='h'; label[end+1]='p';
	hkdf_expand_label(secret, label, end+2, hp, 16);
}

static uint16_t parse_quic_initial_sni(const volatile uint8_t *p, uint32_t len,
				       char *out, uint32_t cap, uint16_t *ver_out,
				       uint32_t *flags_out)
{
	if (len < 7 || (p[0] & 0xc0U) != 0xc0U) return 0;
	uint32_t ver = rd_be32(p + 1); int v1 = ver == 1U, v2 = ver == 0x6b3343cfU;
	if ((v1 && (p[0] & 0x30U) != 0) || (v2 && (p[0] & 0x30U) != 0x10U)) return 0;
	if (ver_out) *ver_out = (uint16_t)ver;
	int version = v1 ? 1 : (v2 ? 2 : 0);
	if (!v1 && !v2) return ver ? quic_fallback_label(out, cap, version) : 0;
	uint32_t off = 5, n;
	uint8_t dcid_len = p[off++]; if (dcid_len > 20U || off + dcid_len + 1U > len) return quic_fallback_label(out, cap, version);
	const volatile uint8_t *dcid = p + off; off += dcid_len;
	uint8_t scid_len = p[off++]; if (scid_len > 20U || off + scid_len > len) return quic_fallback_label(out, cap, version); off += scid_len;
	uint32_t token_len; n = quic_varint(p + off, len - off, &token_len); if (!n || token_len > len - off - n) return quic_fallback_label(out, cap, version); off += n + token_len;
	uint32_t payload_len; n = quic_varint(p + off, len - off, &payload_len); if (!n) return quic_fallback_label(out, cap, version); off += n;
	if (payload_len > len - off) payload_len = len - off;
	uint32_t pn_offset = off;
	if (payload_len < 20U) return quic_fallback_label(out, cap, version);
	uint8_t key[16], iv[12], hp[16], sample[16], mask[16];
	quic_keys(dcid, dcid_len, v2, key, iv, hp);
	for (uint32_t i=0;i<16;i++) sample[i]=p[pn_offset+4+i];
	aes_encrypt(hp, sample, mask);
	uint8_t first = p[0] ^ (mask[0] & 0x0fU); uint32_t pn_len = (first & 3U) + 1U;
	if ((first & 0x0cU) || payload_len < pn_len + 16U) return quic_fallback_label(out, cap, version);
	uint32_t pn = 0; for (uint32_t i=0;i<pn_len;i++) { uint8_t q=p[pn_offset+i]^mask[i+1]; pn=(pn<<8)|q; }
	uint32_t ct_len = payload_len - pn_len - 16U; if (ct_len > 1400U) ct_len=1400U;
	uint8_t plain[1400]; aes_ctr(key, iv, pn, p + pn_offset + pn_len, plain, ct_len);
	uint8_t crypto[1280]; uint32_t crypto_len=0, pos=0;
	while (pos < ct_len) {
		uint8_t ft=plain[pos++]; if (ft==0 || ft==1) continue;
		if (ft==2 || ft==3) {
			uint32_t value, ranges=0;
			for (uint32_t field=0; field<4; field++) {
				n=field==2 ? quic_varint(plain+pos,ct_len-pos,&value) :
					quic_skip_varint(plain+pos,ct_len-pos);
				if (!n) return quic_fallback_label(out,cap,version);
				pos+=n; if(field==2) ranges=value;
			}
			if (ranges > (ct_len-pos)/2U) break;
			uint32_t fields=ranges*2U+(ft==3 ? 3U : 0U);
			for (uint32_t field=0;field<fields;field++) {
				n=quic_skip_varint(plain+pos,ct_len-pos);
				if (!n) return quic_fallback_label(out,cap,version);
				pos+=n;
			}
			continue;
		}
		if (ft != 6) break;
		uint32_t co, cl; n=quic_varint(plain+pos,ct_len-pos,&co); if(!n)break; pos+=n;
		n=quic_varint(plain+pos,ct_len-pos,&cl); if(!n)break; pos+=n;
		if (co != crypto_len)
			break;
		if (cl>ct_len-pos || cl>sizeof(crypto)-crypto_len) {
			/* Larger than this packet: keep the leading part. */
			uint32_t avail = ct_len-pos;
			if (avail > sizeof(crypto)-crypto_len) avail = sizeof(crypto)-crypto_len;
			for (uint32_t i=0;i<avail;i++) crypto[crypto_len+i]=plain[pos+i];
			crypto_len += avail;
			break;
		}
		for (uint32_t i=0;i<cl;i++) crypto[crypto_len+i]=plain[pos+i];
		crypto_len+=cl;
		pos += cl;
	}
	if (ver_out) *ver_out = (uint16_t)(ver & 0xffffU);
	struct tls_hello_info info = {0, 0, 0};
	uint16_t host_len=parse_tls_client_hello_ex(crypto, crypto_len, out, cap, 1, &info);
	if (flags_out) *flags_out |= (uint32_t)info.alpn << NPU_AUDIT_L7_FLAG_ALPN_SHIFT;
	if (host_len) { if (flags_out) *flags_out |= NPU_AUDIT_L7_FLAG_SNI_DECRYPTED; return host_len; }
	return quic_fallback_label(out, cap, version);
}

/* Case-insensitive search for a word of up to 16 ASCII characters given as
 * four big-endian words; a zero byte ends the word. The words are passed as
 * arguments because the firmware allows no read-only data. */
static int find_word(const volatile uint8_t *p, uint32_t len, uint32_t w0, uint32_t w1,
		     uint32_t w2, uint32_t w3)
{
	uint32_t words[4] = {w0, w1, w2, w3};
	uint32_t nlen = 16U, pos, k;

	while (nlen && !((words[(nlen - 1U) / 4U] >> ((3U - (nlen - 1U) % 4U) * 8U)) & 0xffU))
		nlen--;
	if (!nlen || nlen > len)
		return 0;
	for (pos = 0; pos + nlen <= len; pos++) {
		for (k = 0; k < nlen; k++) {
			uint8_t c = (uint8_t)(words[k / 4U] >> ((3U - k % 4U) * 8U));

			if (ascii_lower(p[pos + k]) != c)
				break;
		}
		if (k == nlen)
			return 1;
	}
	return 0;
}

#define WORD4(a, b, c, d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))

/* Family of a User-Agent header value, the way nDPI tells clients apart. */
static uint8_t http_user_agent_code(const volatile uint8_t *p, uint32_t pos, uint32_t end)
{
	if (end > pos + 256U)
		end = pos + 256U;
	if (end <= pos)
		return 0;
	end -= pos;
	p += pos;
	if (find_word(p, end, WORD4('m','i','c','r'), WORD4('o','m','e','s'), WORD4('s','e','n','g'), WORD4('e','r',0,0))) return 1;
	if (find_word(p, end, WORD4('w','e','c','h'), WORD4('a','t',0,0), 0, 0)) return 2;
	if (find_word(p, end, WORD4('q','u','a','r'), WORD4('k',0,0,0), 0, 0)) return 7;
	if (find_word(p, end, WORD4('u','c','b','r'), WORD4('o','w','s','e'), WORD4('r',0,0,0), 0)) return 8;
	if (find_word(p, end, WORD4('q','q','b','r'), WORD4('o','w','s','e'), WORD4('r',0,0,0), 0)) return 9;
	if (find_word(p, end, WORD4('m','i','u','i'), WORD4('b','r','o','w'), WORD4('s','e','r',0), 0)) return 10;
	if (find_word(p, end, WORD4('h','u','a','w'), WORD4('e','i','b','r'), WORD4('o','w','s','e'), WORD4('r',0,0,0))) return 11;
	if (find_word(p, end, WORD4('h','a','r','m'), WORD4('o','n','y',0), 0, 0)) return 11;
	if (find_word(p, end, WORD4('o','k','h','t'), WORD4('t','p',0,0), 0, 0)) return 12;
	if (find_word(p, end, WORD4('d','a','l','v'), WORD4('i','k',0,0), 0, 0)) return 13;
	if (find_word(p, end, WORD4('c','u','r','l'), WORD4('/',0,0,0), 0, 0)) return 14;
	if (find_word(p, end, WORD4('w','g','e','t'), 0, 0, 0)) return 15;
	if (find_word(p, end, WORD4('p','y','t','h'), WORD4('o','n','-',0), 0, 0)) return 16;
	if (find_word(p, end, WORD4('g','o','-','h'), WORD4('t','t','p','-'), WORD4('c','l','i','e'), WORD4('n','t',0,0))) return 17;
	if (find_word(p, end, WORD4('j','a','v','a'), WORD4('/',0,0,0), 0, 0)) return 18;
	if (find_word(p, end, WORD4('h','t','t','p'), WORD4('c','l','i','e'), WORD4('n','t',0,0), 0)) return 18;
	if (find_word(p, end, WORD4('d','o','w','n'), WORD4('l','o','a','d'), WORD4('m','a','n','a'), WORD4('g','e','r',0))) return 19;
	if (find_word(p, end, WORD4('f','b','a','n'), 0, 0, 0)) return 20;
	if (find_word(p, end, WORD4('f','b','a','v'), 0, 0, 0)) return 20;
	if (find_word(p, end, WORD4('f','b','_','i'), WORD4('a','b',0,0), 0, 0)) return 20;
	if (find_word(p, end, WORD4('i','n','s','t'), WORD4('a','g','r','a'), WORD4('m',0,0,0), 0)) return 21;
	/* Edge, Chrome and Safari all name each other: look for Edge first. */
	if (find_word(p, end, WORD4('e','d','g','/'), 0, 0, 0)) return 6;
	if (find_word(p, end, WORD4('f','i','r','e'), WORD4('f','o','x','/'), 0, 0)) return 5;
	if (find_word(p, end, WORD4('c','h','r','o'), WORD4('m','e','/',0), 0, 0)) return 3;
	if (find_word(p, end, WORD4('s','a','f','a'), WORD4('r','i','/',0), 0, 0)) return 4;
	return 0;
}

/* Host, request target and User-Agent family of a plain HTTP request. */
static uint16_t parse_http_host(const volatile uint8_t *p, uint32_t len,
				char *out, uint32_t cap, uint16_t *target_off,
				uint16_t *target_len, uint8_t *user_agent)
{
	uint32_t w0, scan_lim, target = 0, end = 0, i, host_len = 0;

	if (len < 16)
		return 0;
	w0 = rd_be32(p);
	/* GET , POST, HEAD, PUT , DELE, PATC, OPTI, CONN */
	if (w0 != 0x47455420U && w0 != 0x504f5354U && w0 != 0x48454144U &&
	    w0 != 0x50555420U && w0 != 0x44454c45U && w0 != 0x50415443U &&
	    w0 != 0x4f505449U && w0 != 0x434f4e4eU)
		return 0;

	scan_lim = len > 512 ? 512 : len;
	while (target < scan_lim && p[target] > ' ') target++;
	if (target < scan_lim && p[target] == ' ') {
		end = ++target;
		while (end < scan_lim && p[end] > ' ') end++;
		if (end < scan_lim && p[end] == ' ' && end + 6U < scan_lim &&
		    rd_be32(p + end + 1U) == 0x48545450U && p[end + 5] == '/' && end > target) {
			*target_off = (uint16_t)target;
			*target_len = (uint16_t)(end - target > NPU_AUDIT_HTTP_TARGET_MAX ? NPU_AUDIT_HTTP_TARGET_MAX : end - target);
		}
	}
	for (i = 4; i + 7U < scan_lim && !host_len; i++) {
		if (p[i] == 0x0a &&
		    ascii_lower(p[i + 1]) == 'h' &&
		    ascii_lower(p[i + 2]) == 'o' &&
		    ascii_lower(p[i + 3]) == 's' &&
		    ascii_lower(p[i + 4]) == 't' &&
		    p[i + 5] == ':') {
			uint32_t pos = i + 6;
			uint16_t out_len = 0;

			while (pos < scan_lim && (p[pos] == ' ' || p[pos] == 0x09))
				pos++;
			while (pos < scan_lim && p[pos] != 0x0d && p[pos] != 0x0a &&
			       (uint32_t)out_len + 1U < cap) {
				uint8_t c = p[pos++];

				if (c == ' ' || c == 0x09)
					break;
				if (!is_ascii_host_char(c))
					goto host_done;
				out[out_len++] = (char)ascii_lower(c);
			}
			out[out_len] = 0;
			host_len = out_len;
		}
		/* Stop at end of HTTP headers */
		if (p[i] == 0x0d && i + 3 < scan_lim &&
		    p[i + 1] == 0x0a && p[i + 2] == 0x0d && p[i + 3] == 0x0a)
			goto host_done;
	}
	/* The User-Agent follows the Host header: keep scanning the headers. */
	for (; i + 13U < scan_lim; i++) {
		if (p[i] == 0x0a &&
		    ascii_lower(p[i + 1]) == 'u' && ascii_lower(p[i + 2]) == 's' &&
		    ascii_lower(p[i + 3]) == 'e' && ascii_lower(p[i + 4]) == 'r' &&
		    p[i + 5] == '-' &&
		    ascii_lower(p[i + 6]) == 'a' && ascii_lower(p[i + 7]) == 'g' &&
		    ascii_lower(p[i + 8]) == 'e' && ascii_lower(p[i + 9]) == 'n' &&
		    ascii_lower(p[i + 10]) == 't' && p[i + 11] == ':') {
			uint32_t pos = i + 12U;

			while (pos < scan_lim && (p[pos] == ' ' || p[pos] == 0x09))
				pos++;
			end = pos;
			while (end < scan_lim && p[end] != 0x0d && p[end] != 0x0a)
				end++;
			*user_agent = http_user_agent_code(p, pos, end);
			break;
		}
		if (p[i] == 0x0d && i + 3 < scan_lim &&
		    p[i + 1] == 0x0a && p[i + 2] == 0x0d && p[i + 3] == 0x0a)
			break;
	}
host_done:
	return (uint16_t)host_len;
}

static uint16_t parse_dns_qname(const volatile uint8_t *p, uint32_t len,
				char *out, uint32_t cap, uint16_t *qtype_out)
{
	if (len < 17)
		return 0;
	/* QR=0 (query), OPCODE=0, QDCOUNT>=1 */
	if ((p[2] & 0xf8) != 0)
		return 0;
	uint16_t qdcount = rd_be16(p + 4);
	if (qdcount == 0 || qdcount > 8)
		return 0;

	uint32_t off = 12;
	uint16_t out_len = 0;
	for (uint32_t labels = 0; labels < 16 && off < len; labels++) {
		uint8_t llen = p[off++];
		if (llen == 0) {
			if (off + 2 <= len && qtype_out)
				*qtype_out = rd_be16(p + off);
			out[out_len] = 0;
			return out_len;
		}
		if ((llen & 0xc0) || llen > 63 || off + llen > len)
			return 0;
		if (out_len > 0 && (uint32_t)out_len + 1U < cap)
			out[out_len++] = '.';
		for (uint32_t i = 0; i < llen; i++) {
			uint8_t c = p[off++];
			if ((uint32_t)out_len + 1U < cap)
				out[out_len++] = is_ascii_host_char(c) ?
						 (char)ascii_lower(c) : '?';
		}
	}
	return 0;
}

/* ---------- L2/L3/L4 + L7 Packet Decoder ---------- */

static void capture_payload_head(struct parsed_pkt *out, const volatile uint8_t *payload,
				 uint32_t length)
{
	if (length > sizeof(out->payload_head))
		length = sizeof(out->payload_head);
	out->payload_head_len = (uint8_t)length;
	for (uint32_t index = 0; index < length; index++)
		out->payload_head[index] = payload[index];
}

/* First dNSName of the subjectAltName extension (2.5.29.17) of a
 * certificate, the way nDPI reads it: the extension is located by its
 * object identifier and followed by the first host name. */
static uint16_t certificate_san(const volatile uint8_t *p, uint32_t len,
				char *out, uint32_t cap)
{
	uint32_t limit = len < 2048U ? len : 2048U;

	for (uint32_t i = 0; i + 7U < limit; i++) {
		if (p[i] != 0x06 || p[i + 1] != 0x03 || p[i + 2] != 0x55 ||
		    p[i + 3] != 0x1d || p[i + 4] != 0x11)
			continue;
		for (uint32_t j = i + 5U; j + 2U < limit && j < i + 300U; j++) {
			uint32_t n = p[j + 1], k = 0, out_len = 0;

			if (p[j] != 0x82 || !n || n > 63U || j + 2U + n > limit)
				continue;
			for (; k < n; k++) {
				uint8_t c = ascii_lower(p[j + 2U + k]);

				if (!is_ascii_host_char(c) || out_len + 1U >= cap)
					break;
				out[out_len++] = (char)c;
			}
			if (k == n) {
				out[out_len] = 0;
				return (uint16_t)out_len;
			}
		}
		return 0;
	}
	return 0;
}

/* Server name of the first certificate in a TLS server flight. Only TLS 1.2
 * and earlier send it in clear text; TLS 1.3 encrypts the handshake. */
static uint16_t parse_tls_certificate(const volatile uint8_t *p, uint32_t len,
				      char *out, uint32_t cap)
{
	uint32_t rec = 0;

	for (uint32_t iter = 0; iter < 8U && rec + 5U <= len; iter++) {
		uint32_t rlen, end, msg;

		if (p[rec] != 0x16 || p[rec + 1] != 0x03)
			return 0;
		rlen = rd_be16(p + rec + 3);
		if (rlen < 4U || rec + 5U + rlen > len)
			return 0;
		msg = rec + 5U;
		end = msg + rlen;
		rec = end;
		while (msg + 4U <= end) {
			uint32_t mlen = ((uint32_t)p[msg + 1] << 16) | ((uint32_t)p[msg + 2] << 8) | p[msg + 3];
			uint32_t body = msg + 4U, list, clen;

			if (mlen < 6U || body + mlen > end)
				break;
			if (p[msg] == 11) {
				list = ((uint32_t)p[body] << 16) | ((uint32_t)p[body + 1] << 8) | p[body + 2];
				clen = ((uint32_t)p[body + 3] << 16) | ((uint32_t)p[body + 4] << 8) | p[body + 5];
				if (list + 3U > mlen || clen + 6U > mlen)
					return 0;
				return certificate_san(p + body + 6U, clen, out, cap);
			}
			msg = body + mlen;
		}
	}
	return 0;
}

static int parse_packet(const volatile uint8_t *pkt, uint32_t len,
			struct parsed_pkt *out)
{
	uint32_t off = 12;
	uint16_t etype;

	out->ip_ver = 0;
	out->proto_l4 = 0;
	out->l7_type = NPU_AUDIT_L7_NONE;
	out->src_port = 0;
	out->dst_port = 0;
	out->aux_u16 = 0;
	out->host_len = 0;
	out->target_len = 0;
	out->flags = 0;
	out->payload_head_len = 0;
	out->host[0] = 0;
	for (uint32_t i = 0; i < 4; i++) {
		out->src_ip[i] = 0;
		out->dst_ip[i] = 0;
	}

	if (len < 34)
		return 0;

	etype = rd_be16(pkt + off);
	/* Skip optional 4-byte MTK DSA special tag (eth0 switch port) */
	if (etype != 0x0800 && etype != 0x86dd &&
	    etype != 0x8100 && etype != 0x88a8 && etype != 0x8864) {
		if (off + 6 <= len) {
			uint16_t next_et = rd_be16(pkt + off + 4);
			if (next_et == 0x0800 || next_et == 0x86dd ||
			    next_et == 0x8100 || next_et == 0x88a8 ||
			    next_et == 0x8864) {
				off += 4;
				etype = next_et;
			}
		}
	}

	/* Skip up to 2 VLAN tags */
	for (uint32_t v = 0; v < 2 && (etype == 0x8100 || etype == 0x88a8); v++) {
		off += 4;
		if (off + 2 > len)
			return 0;
		etype = rd_be16(pkt + off);
	}
	off += 2;

	/* Skip PPPoE session header (8 bytes) */
	if (etype == 0x8864) {
		if (off + 8 > len)
			return 0;
		uint16_t ppp_proto = rd_be16(pkt + off + 6);
		off += 8;
		if (ppp_proto == 0x0021)
			etype = 0x0800;
		else if (ppp_proto == 0x0057)
			etype = 0x86dd;
		else
			return 0;
	}

	uint32_t l4_off = 0, l3_end = len;
	if (etype == 0x0800) {
		if (off + 20 > len)
			return 0;
		if ((pkt[off] >> 4) != 4)
			return 0;
		uint32_t ihl = (uint32_t)(pkt[off] & 0x0f) * 4U;
		if (ihl < 20 || off + ihl > len)
			return 0;
		uint32_t tot_len = rd_be16(pkt + off + 2);
		if (tot_len >= ihl && off + tot_len <= len)
			l3_end = off + tot_len;
		out->ip_ver = 4;
		out->proto_l4 = pkt[off + 9];
		out->src_ip[0] = rd_be32(pkt + off + 12);
		out->dst_ip[0] = rd_be32(pkt + off + 16);
		if (rd_be16(pkt + off + 6) & 0x1fffU)
			return 1;
		l4_off = off + ihl;
	} else if (etype == 0x86dd) {
		if (off + 40 > len)
			return 0;
		if ((pkt[off] >> 4) != 6)
			return 0;
		uint32_t plen = rd_be16(pkt + off + 4);
		if (off + 40 + plen <= len)
			l3_end = off + 40 + plen;
		out->ip_ver = 6;
		out->proto_l4 = pkt[off + 6];
		for (uint32_t i = 0; i < 4; i++) {
			out->src_ip[i] = rd_be32(pkt + off + 8 + i * 4);
			out->dst_ip[i] = rd_be32(pkt + off + 24 + i * 4);
		}
		l4_off = off + 40;
	} else {
		return 0;
	}

	uint32_t app_off = 0, app_len = 0;
	if (out->proto_l4 == 6) {
		if (l4_off + 20 > l3_end)
			return 1;
		out->src_port = rd_be16(pkt + l4_off);
		out->dst_port = rd_be16(pkt + l4_off + 2);
		uint32_t doff = (uint32_t)(pkt[l4_off + 12] >> 4) * 4U;
		if (doff < 20 || l4_off + doff > l3_end)
			return 1;
		app_off = l4_off + doff;
		app_len = l3_end - app_off;
		if (app_len > 0) {
			capture_payload_head(out, pkt + app_off, app_len);
			/* Replies of TLS 1.2 carry the certificate in clear text. */
			if (pkt[app_off] == 0x16 && app_len > 5U && pkt[app_off + 5] != 0x01) {
				uint16_t cert = parse_tls_certificate(pkt + app_off, app_len,
						     out->host, sizeof(out->host));

				if (cert) {
					out->l7_type = NPU_AUDIT_L7_TLS_CERT;
					out->host_len = cert;
					return 1;
				}
			}
			struct tls_hello_info info = {0, 0, 0};
			uint16_t n = parse_tls_sni(pkt + app_off, app_len,
					   out->host, sizeof(out->host), &info);
			out->flags |= (uint32_t)info.alpn << NPU_AUDIT_L7_FLAG_ALPN_SHIFT;
			out->aux_u16 = info.fingerprint;
			if (n > 0) {
				out->l7_type = NPU_AUDIT_L7_TLS_SNI;
				out->host_len = n;
				return 1;
			}
			if (info.valid) {
				/* A handshake without a server name: ALPN and the port name it. */
				out->l7_type = NPU_AUDIT_L7_TLS_NO_SNI;
				return 1;
			}
			uint8_t user_agent = 0;
			uint16_t target_off = 0;
			n = parse_http_host(pkt + app_off, app_len,
					    out->host, sizeof(out->host), &target_off, &out->target_len,
					    &user_agent);
			out->flags |= (uint32_t)user_agent << NPU_AUDIT_L7_FLAG_UA_SHIFT;
			if (n > 0 || out->target_len) {
				out->l7_type = NPU_AUDIT_L7_HTTP_HOST;
				out->host_len = n;
				out->target_off = (uint16_t)(app_off + target_off);
				return 1;
			}
		}
	} else if (out->proto_l4 == 17) {
		if (l4_off + 8 > l3_end)
			return 1;
		out->src_port = rd_be16(pkt + l4_off);
		out->dst_port = rd_be16(pkt + l4_off + 2);
		uint32_t ulen = rd_be16(pkt + l4_off + 4);
		if (ulen >= 8 && l4_off + ulen <= l3_end)
			app_len = ulen - 8;
		else
			app_len = l3_end - (l4_off + 8);
		app_off = l4_off + 8;
		if (app_len > 0) {
			capture_payload_head(out, pkt + app_off, app_len);
			if (out->dst_port == 53 || out->src_port == 53) {
				uint16_t qtype = 0;
				uint16_t n = parse_dns_qname(pkt + app_off, app_len,
							     out->host, sizeof(out->host),
							     &qtype);
				if (n > 0) {
					out->l7_type = NPU_AUDIT_L7_DNS_QUERY;
					out->aux_u16 = qtype;
					out->host_len = n;
					return 1;
				}
			}
			if (out->dst_port == 443 || out->dst_port == 8443) {
				uint16_t qver = 0;
				uint16_t n = parse_quic_initial_sni(pkt + app_off, app_len,
						out->host, sizeof(out->host), &qver, &out->flags);
				if (n > 0) {
					out->l7_type = (out->flags & NPU_AUDIT_L7_FLAG_SNI_DECRYPTED) ?
						NPU_AUDIT_L7_QUIC_SNI : NPU_AUDIT_L7_QUIC_INIT;
					out->aux_u16 = qver;
					out->host_len = n;
					return 1;
				}
			}
		}
	}

	return 1;
}

/* ---------- Software first-packet ring: ARM tap -> Core 5 ---------- */

#ifdef NPU_AUDIT_HOST_TEST
#define sw_fence() ((void)0)
#else
#define sw_fence() mem_fence()
#endif

/* ---------- Pure-text SQM Helpers (unit-testable on host) ---------- */

/* ---------- Phase 2: Count-only SQM IFC Observer (TCAM 80..81, MIB 30..31) ---------- */
static uint32_t ifc_compute_kbps(uint64_t prev_bytes, uint64_t cur_bytes,
				 uint32_t prev_ms, uint32_t cur_ms,
				 uint64_t prev_pkts, uint64_t cur_pkts,
				 uint32_t overhead_bytes)
{
	uint32_t dt_ms = cur_ms - prev_ms;
	if (dt_ms < 100U || dt_ms > 5000U)
		return 0U;
	if (cur_bytes < prev_bytes || cur_pkts < prev_pkts)
		return 0U;
	uint64_t dbytes = cur_bytes - prev_bytes;
	uint64_t dpkts = cur_pkts - prev_pkts;
	uint64_t oh = dpkts * (uint64_t)overhead_bytes;
	if (dbytes <= oh)
		return 0U;
	uint64_t payload = dbytes - oh;
	/* Avoid libgcc __udivdi3 in freestanding RV32IMC build. */
	uint32_t hi = (uint32_t)(payload >> 32);
	uint32_t lo = (uint32_t)payload;
	if (hi >= dt_ms)
		return 0xffffffffULL;
	uint32_t rem = hi;
	uint32_t q = 0U;
	for (int i = 31; i >= 0; i--) {
		rem = (rem << 1) | ((lo >> i) & 1U);
		if (rem >= dt_ms) {
			rem -= dt_ms;
			q |= (1U << i);
		}
	}
	if (q > 0x1fffffffU)
		return 0xffffffffU;
	return q * 8U + (rem * 8U) / dt_ms;
}

#ifndef NPU_AUDIT_HOST_TEST
static void ifc_step_group(volatile struct npu_ifc_observer *box,
			   uint32_t *last_seq, uint32_t *last_epoch,
			   uint32_t *prev_ms, uint64_t *prev_bytes,
			   uint64_t *prev_pkts, uint32_t active_gen,
			   int pressure)
{
	uint32_t s1 = box->seq;
	if (!s1 || (s1 & 1U) || s1 == *last_seq)
		return;
	mem_fence();
	uint32_t magic = box->magic;
	uint32_t epoch = box->epoch;
	uint32_t ms = box->ms;
	uint64_t bytes = ((uint64_t)box->bytes_hi << 32) | box->bytes_lo;
	uint64_t pkts = ((uint64_t)box->packets_hi << 32) | box->packets_lo;
	uint32_t pgen = box->policy_gen;
	mem_fence();
	if (box->seq != s1)
		return;
	*last_seq = s1;
	if (magic != NPU_IFC_V3 || !epoch || (active_gen && pgen != active_gen)) {
		box->kbps = 0U;
		box->decision = 0U;
		box->ack = s1;
		*last_epoch = 0U;
		return;
	}
	uint32_t kbps = 0U;
	if (epoch == *last_epoch)
		kbps = ifc_compute_kbps(*prev_bytes, bytes, *prev_ms, ms,
					*prev_pkts, pkts, 66U);
	*last_epoch = epoch;
	*prev_ms = ms;
	*prev_bytes = bytes;
	*prev_pkts = pkts;
	box->kbps = kbps;
	/* Only demote on high pressure and sustained >= NPU_SQM_ELEPHANT_KBPS. */
	box->decision = (pressure && kbps >= NPU_SQM_ELEPHANT_KBPS) ? 1U : 0U;
	mem_fence();
	box->ack = s1;
}
#endif

static uint32_t sqm_meter_rate_encode(uint32_t rate_kbps, uint32_t fast_tick_us)
{
	if (!rate_kbps || !fast_tick_us)
		return 0U;
	uint32_t q = rate_kbps / 125U;
	uint32_t r = rate_kbps % 125U;
	uint32_t raw = q * fast_tick_us + (r * fast_tick_us) / 125U;
	if (raw == 0U)
		raw = 1U;
	if (raw > 0x00ffffffU)
		raw = 0x00ffffffU;
	return raw;
}

static uint32_t sqm_meter_bucket_exp(uint32_t bucket_kib)
{
	if (bucket_kib < 4U)
		bucket_kib = 4U;
	uint32_t burst = bucket_kib << 10;
	uint32_t v = burst - 1U;
	uint32_t fls = 0U;
	while (v) {
		v >>= 1;
		fls++;
	}
	uint32_t exp = fls > 10U ? (fls - 10U) : 2U;
	if (exp < 2U)
		exp = 2U;
	if (exp > 17U)
		exp = 17U;
	return exp;
}

static uint32_t sqm_bucket_exp_for_rate(uint32_t rate_kbps, uint32_t bucket_kib)
{
	uint32_t bucket = bucket_kib ? bucket_kib : 128U;
	if (rate_kbps < 50000U) {
		uint32_t cap = rate_kbps / 400U;
		if (cap < 16U)
			cap = 16U;
		if (bucket > cap)
			bucket = cap;
	} else if (rate_kbps > 64000U) {
		uint32_t minimum = rate_kbps / 250U;
		if (minimum > 8192U)
			minimum = 8192U;
		if (bucket < minimum)
			bucket = minimum;
	}
	return sqm_meter_bucket_exp(bucket);
}

/* Policy-route-safe FOE word[10] computation:
 * - Wi-Fi WED v1 (GDM3) always keeps QID=0 and preserves its WED channel.
 * - WAN uplink (pse_port == wan_pse_port) may apply wan_chan_override.
 * - Non-WAN / side-router policy flows:
 *     - policy_qos_mode == NPU_SQM_POLICY_BYPASS: leave word[10] unchanged.
 *     - policy_qos_mode == NPU_SQM_POLICY_SHAPE_NO_CHAN: shape QID/meter only,
 *       NEVER modify AIROHA_FOE_CHAN_MASK or egress metadata.
 */
static uint32_t sqm_compute_word10_ex(uint32_t old_w10, uint32_t pse_port,
				      uint32_t wan_pse_port, uint32_t wan_chan_ov,
				      uint32_t dl_kbps, uint8_t sqm_class,
				      int policy, uint32_t policy_qos_mode,
				      uint32_t meter_override,
				      uint32_t *wed_skipped, int *policy_shaped)
{
	uint32_t is_ul = (wan_pse_port != 0U && pse_port == wan_pse_port) ? 1U : 0U;
	uint32_t is_wifi = (pse_port == FE_PSE_PORT_GDM3) ? 1U : 0U;
	uint32_t is_non_wan_lan = (!is_ul && !is_wifi && wan_pse_port != 0U) ? 1U : 0U;

	if (is_non_wan_lan && policy_qos_mode == NPU_SQM_POLICY_BYPASS)
		return old_w10;

	uint32_t w10 = old_w10 & ~(AIROHA_FOE_QID_MASK | AIROHA_FOE_SHAPER_MASK);
	uint32_t qid = sqm_class & 7U;
	uint32_t shaper = NPU_SQM_METER_NONE;

	if (is_wifi) {
		if (qid != 0U && wed_skipped)
			(*wed_skipped)++;
		qid = 0U;
	} else if (is_ul && wan_chan_ov > 0U && wan_chan_ov <= 32U) {
		w10 = (w10 & ~AIROHA_FOE_CHAN_MASK) |
		      (((wan_chan_ov - 1U) & 0x1fU) << AIROHA_FOE_CHAN_SHIFT);
	}

	if (meter_override != NPU_SQM_METER_NONE) {
		shaper = meter_override & 0x7fU;
	} else if (sqm_class == NPU_SQM_CLASS_BULK) {
		shaper = is_ul ? NPU_SQM_METER_UL_BULK : NPU_SQM_METER_DL_BULK;
	} else if (sqm_class == NPU_SQM_CLASS_BT) {
		shaper = is_ul ? NPU_SQM_METER_UL_BT : NPU_SQM_METER_DL_BT;
	/* Guardrail: do NOT attach hidden DL_CEIL or DL_POLICY_Q3 meters to
	 * ordinary Wi-Fi Q3/Q4/Q2 flows; only explicit client_limit, BULK, or
	 * BT rules shape traffic so !cn/high-speed downloads never cap at 300M. */
	}

	(void)policy;
	(void)dl_kbps;
	if (is_non_wan_lan && policy_shaped)
		*policy_shaped = 1;

	w10 |= (qid << AIROHA_FOE_QID_SHIFT) | (shaper << AIROHA_FOE_SHAPER_SHIFT);
	return w10;
}

static __attribute__((unused)) uint32_t sqm_compute_word10(uint32_t old_w10, uint32_t pse_port,
				   uint32_t wan_pse_port, uint32_t wan_chan_ov,
				   uint32_t dl_kbps, uint8_t sqm_class,
				   int policy, uint32_t policy_qos_mode,
				   uint32_t *wed_skipped, int *policy_shaped)
{
	return sqm_compute_word10_ex(old_w10, pse_port, wan_pse_port, wan_chan_ov,
				     dl_kbps, sqm_class, policy, policy_qos_mode,
				     NPU_SQM_METER_NONE, wed_skipped, policy_shaped);
}

static int sqm_client_lookup(const struct npu_sqm_client_table *tbl,
			     uint32_t orig_sip, uint32_t orig_dip,
			     uint32_t new_dip, uint32_t *slot_out,
			     uint32_t *dir_out, uint32_t *meter_out)
{
	uint32_t cnt = tbl->count;
	if (cnt > NPU_SQM_CLIENT_CAP)
		cnt = NPU_SQM_CLIENT_CAP;
	for (uint32_t i = 0; i < cnt; i++) {
		const struct npu_sqm_client_rule *r = &tbl->rules[i];
		if (!(r->flags & NPU_SQM_CLIENT_FLAG_EN) || !r->ip)
			continue;
		if (orig_sip == r->ip && r->ul_kbps > 0U) {
			if (slot_out) *slot_out = i;
			if (dir_out) *dir_out = 0U;
			if (meter_out) *meter_out = NPU_SQM_CLIENT_METER_BASE + i * 2U;
			return 1;
		}
		if ((new_dip == r->ip || orig_dip == r->ip) && r->dl_kbps > 0U) {
			if (slot_out) *slot_out = i;
			if (dir_out) *dir_out = 1U;
			if (meter_out) *meter_out = NPU_SQM_CLIENT_METER_BASE + i * 2U + 1U;
			return 1;
		}
	}
	return 0;
}

static uint32_t sqm_restore_word10(uint32_t old_w10, uint32_t pse_port,
				   uint32_t wan_pse_port, uint32_t wan_chan_ov,
				   uint32_t wan_chan_orig)
{
	uint32_t w10 = old_w10 & ~(AIROHA_FOE_QID_MASK | AIROHA_FOE_SHAPER_MASK);
	if (wan_chan_ov > 0U && wan_pse_port != 0U && pse_port == wan_pse_port) {
		w10 = (w10 & ~AIROHA_FOE_CHAN_MASK) |
		      ((wan_chan_orig & 0x1fU) << AIROHA_FOE_CHAN_SHIFT);
	}
	return w10 | (NPU_SQM_METER_NONE << AIROHA_FOE_SHAPER_SHIFT);
}

static void sqm_normalize_key_v4(uint32_t sip, uint16_t sport,
				 uint32_t dip, uint16_t dport,
				 uint32_t *ip_lo, uint32_t *ip_hi,
				 uint16_t *p_lo, uint16_t *p_hi)
{
	if (sip < dip || (sip == dip && sport <= dport)) {
		*ip_lo = sip;
		*ip_hi = dip;
		*p_lo = sport;
		*p_hi = dport;
	} else {
		*ip_lo = dip;
		*ip_hi = sip;
		*p_lo = dport;
		*p_hi = sport;
	}
}

static uint32_t sqm_pol_hash(uint32_t ip_lo, uint32_t ip_hi,
			     uint16_t p_lo, uint16_t p_hi, uint8_t proto)
{
	uint32_t h = ip_lo ^ (ip_hi * 2654435761U);
	h ^= ((uint32_t)p_lo << 16) | p_hi;
	h ^= (uint32_t)proto * 2246822519U;
	h ^= h >> 16;
	h *= 0x7feb352dU;
	h ^= h >> 15;
	return h & (NPU_SQM_FLOW_POL_CAP - 1U);
}

/* Guardrail: DNS (UDP/53) and NTP (UDP/123) get high-priority Q4 queue
 * without triggering GAME mode (avoids slashing bulk/policy rates to 60%). */
static uint8_t sqm_port_baseline_class(uint16_t sport, uint16_t dport, uint8_t proto)
{
	if (proto == 17U && (sport == 53U || dport == 53U || sport == 123U || dport == 123U))
		return NPU_SQM_CLASS_Q4;
	if (sport == 22U || dport == 22U)
		return NPU_SQM_CLASS_Q2;
	return NPU_SQM_CLASS_Q3;
}

static void sqm_pol_fence(void)
{
#ifndef NPU_AUDIT_HOST_TEST
	mem_fence();
#else
	__asm__ volatile("" ::: "memory");
#endif
}

static void sqm_pol_upsert(volatile struct npu_sqm_flow_pol *table,
			   uint32_t sip, uint16_t sport,
			   uint32_t dip, uint16_t dport,
			   uint8_t proto, uint8_t sqm_class,
			   uint8_t flags, uint16_t app_idx, uint16_t cat_idx,
			   uint32_t ts_ms)
{
	uint32_t ip_lo, ip_hi;
	uint16_t p_lo, p_hi;
	sqm_normalize_key_v4(sip, sport, dip, dport, &ip_lo, &ip_hi, &p_lo, &p_hi);
	uint32_t base = sqm_pol_hash(ip_lo, ip_hi, p_lo, p_hi, proto);
	uint32_t target = base;
	uint32_t oldest_ts = 0xffffffffU;
	int found = 0;

	for (uint32_t i = 0; i < 4U; i++) {
		uint32_t idx = (base + i) & (NPU_SQM_FLOW_POL_CAP - 1U);
		volatile struct npu_sqm_flow_pol *e = &table[idx];
		if ((e->flags & NPU_SQM_POL_VALID) &&
		    e->ip_lo == ip_lo && e->ip_hi == ip_hi &&
		    e->port_lo == p_lo && e->port_hi == p_hi &&
		    e->proto == proto && e->ip_ver == 4U) {
			target = idx;
			found = 1;
			break;
		}
		if (!(e->flags & NPU_SQM_POL_VALID)) {
			target = idx;
			break;
		}
		uint32_t age = ts_ms - e->ts_ms;
		if (age < oldest_ts || i == 0U) {
			oldest_ts = age;
			target = idx;
		}
	}

	volatile struct npu_sqm_flow_pol *e = &table[target];
	uint32_t next_seq = (e->seq + 2U) | 1U;
	if (!next_seq)
		next_seq = 1U;
	e->seq = next_seq;
	sqm_pol_fence();
	e->ip_lo = ip_lo;
	e->ip_hi = ip_hi;
	e->port_lo = p_lo;
	e->port_hi = p_hi;
	e->proto = proto;
	e->ip_ver = 4U;
	e->sqm_class = sqm_class;
	e->flags = (uint8_t)(flags | NPU_SQM_POL_VALID);
	e->ts_ms = ts_ms;
	e->app_idx = app_idx;
	e->cat_idx = cat_idx;
	if (!found) {
		e->foe_hash_fwd = 0xffffffffU;
		e->foe_hash_rev = 0xffffffffU;
	}
	e->retired_seq = 0U;
	sqm_pol_fence();
	e->seq = next_seq + 1U;
	sqm_pol_fence();
}

static int sqm_pol_lookup(volatile struct npu_sqm_flow_pol *table,
			  uint32_t sip, uint16_t sport,
			  uint32_t dip, uint16_t dport,
			  uint8_t proto, uint32_t ts_ms,
			  uint8_t *cls_out, uint8_t *flags_out,
			  uint32_t *retire_cnt)
{
	uint32_t ip_lo, ip_hi;
	uint16_t p_lo, p_hi;
	sqm_normalize_key_v4(sip, sport, dip, dport, &ip_lo, &ip_hi, &p_lo, &p_hi);
	uint32_t base = sqm_pol_hash(ip_lo, ip_hi, p_lo, p_hi, proto);

	for (uint32_t i = 0; i < 4U; i++) {
		uint32_t idx = (base + i) & (NPU_SQM_FLOW_POL_CAP - 1U);
		volatile struct npu_sqm_flow_pol *e = &table[idx];
		uint32_t seq = e->seq;
		if (!seq || (seq & 1U) || !(e->flags & NPU_SQM_POL_VALID))
			continue;
		if (e->ip_lo != ip_lo || e->ip_hi != ip_hi ||
		    e->port_lo != p_lo || e->port_hi != p_hi ||
		    e->proto != proto || e->ip_ver != 4U)
			continue;
		if (e->retired_seq && e->retired_seq == seq) {
			e->flags = 0U;
			e->retired_seq = 0U;
			if (retire_cnt)
				(*retire_cnt)++;
			continue;
		}
		if ((uint32_t)(ts_ms - e->ts_ms) > 120000U) {
			e->flags = 0U;
			continue;
		}
		if (cls_out)
			*cls_out = e->sqm_class;
		if (flags_out)
			*flags_out = e->flags;
		return (int)idx;
	}
	return -1;
}

static void sqm_eval_dynamic_rates(const struct npu_sqm_cfg *cfg,
				   uint32_t game_active,
				   uint32_t wan_rx_kbps, uint32_t wan_tx_kbps,
				   uint32_t lmgr_free_q0, uint32_t lmgr_free_q1,
				   uint32_t now_ms, uint32_t *hold_windows,
				   uint32_t *dl_bulk, uint32_t *dl_bt,
				   uint32_t *ul_bulk, uint32_t *ul_bt,
				   uint32_t *mode_out, uint32_t *reason_out)
{
	uint32_t bulk_idle = cfg->bulk_pct_idle ? cfg->bulk_pct_idle : 95U;
	uint32_t bulk_game = cfg->bulk_pct_game ? cfg->bulk_pct_game : 60U;
	uint32_t bt_idle = cfg->bt_pct_idle ? cfg->bt_pct_idle : 70U;
	uint32_t bt_game = cfg->bt_pct_game ? cfg->bt_pct_game : 25U;
	if (bulk_idle > 100U) bulk_idle = 100U;
	if (bulk_game > bulk_idle) bulk_game = bulk_idle;
	if (bt_idle > 100U) bt_idle = 100U;
	if (bt_game > bt_idle) bt_game = bt_idle;

	int rtt_spike = 0;
	if ((cfg->flags & NPU_SQM_FLAG_RTT_PROBE) &&
	    cfg->rtt_ms > 0U && cfg->rtt_base_ms > 0U) {
		uint32_t thresh = cfg->rtt_thresh_ms ? cfg->rtt_thresh_ms : 15U;
		if ((cfg->rtt_ts_ms == 0U || (uint32_t)(now_ms - cfg->rtt_ts_ms) < 5000U) &&
		    cfg->rtt_ms > cfg->rtt_base_ms + thresh)
			rtt_spike = 1;
	}

	int high_load = 0;
	if ((cfg->dl_kbps > 0U && wan_rx_kbps >= cfg->dl_kbps - cfg->dl_kbps / 4U) ||
	    (cfg->ul_kbps > 0U && wan_tx_kbps >= cfg->ul_kbps - cfg->ul_kbps / 4U) ||
	    (lmgr_free_q0 > 0U && lmgr_free_q0 < 512U) ||
	    (lmgr_free_q1 > 0U && lmgr_free_q1 < 512U))
		high_load = 1;

	if (!cfg->auto_demote_en || game_active || rtt_spike)
		*hold_windows = 0U;
	else if (high_load)
		*hold_windows = 2U;
	else if (*hold_windows) {
		(*hold_windows)--;
		high_load = 1;
	}

	uint32_t bulk_pct, bt_pct, mode, reason;
	if (game_active) {
		mode = NPU_SQM_MODE_GAME;
		reason = NPU_SQM_REASON_GAME_ACTIVE;
		bulk_pct = bulk_game;
		bt_pct = bt_game;
	} else if (rtt_spike) {
		mode = NPU_SQM_MODE_RTT;
		reason = NPU_SQM_REASON_RTT_SPIKE;
		bulk_pct = bulk_game;
		bt_pct = bt_game;
	} else if (high_load) {
		mode = NPU_SQM_MODE_CONGESTION;
		reason = NPU_SQM_REASON_HIGH_LOAD;
		bulk_pct = (bulk_idle + bulk_game) / 2U;
		bt_pct = (bt_idle + bt_game) / 2U;
	} else {
		mode = NPU_SQM_MODE_IDLE;
		reason = NPU_SQM_REASON_IDLE_RECOVER;
		bulk_pct = bulk_idle;
		bt_pct = bt_idle;
	}

	if (cfg->dl_kbps > 0U) {
		uint32_t b = (cfg->dl_kbps / 100U) * bulk_pct + ((cfg->dl_kbps % 100U) * bulk_pct) / 100U;
		uint32_t p = (cfg->dl_kbps / 100U) * bt_pct + ((cfg->dl_kbps % 100U) * bt_pct) / 100U;
		*dl_bulk = b < 1000U ? 1000U : b;
		*dl_bt = p < 500U ? 500U : p;
	} else {
		*dl_bulk = 0U;
		*dl_bt = 0U;
	}

	if (cfg->ul_kbps > 0U) {
		uint32_t b = (cfg->ul_kbps / 100U) * bulk_pct + ((cfg->ul_kbps % 100U) * bulk_pct) / 100U;
		uint32_t p = (cfg->ul_kbps / 100U) * bt_pct + ((cfg->ul_kbps % 100U) * bt_pct) / 100U;
		*ul_bulk = b < 1000U ? 1000U : b;
		*ul_bt = p < 500U ? 500U : p;
	} else {
		*ul_bulk = 0U;
		*ul_bt = 0U;
	}

	*mode_out = mode;
	*reason_out = reason;
}

static uint8_t sqm_class_from_app_name(const volatile char *name)
{
	/* Match simple trailing priority tags (@game/@q7/@q3/@bulk/@bt) */
	uint32_t len = 0U;
	while (len < 40U && name[len])
		len++;
	for (uint32_t i = 0; i < len; i++) {
		if (name[i] != '@')
			continue;
		if (i + 4U < len && ascii_lower((uint8_t)name[i + 1U]) == 'g' &&
		    ascii_lower((uint8_t)name[i + 2U]) == 'a' &&
		    ascii_lower((uint8_t)name[i + 3U]) == 'm' &&
		    ascii_lower((uint8_t)name[i + 4U]) == 'e')
			return NPU_SQM_CLASS_GAME;
		if (i + 4U < len && ascii_lower((uint8_t)name[i + 1U]) == 'b' &&
		    ascii_lower((uint8_t)name[i + 2U]) == 'u' &&
		    ascii_lower((uint8_t)name[i + 3U]) == 'l' &&
		    ascii_lower((uint8_t)name[i + 4U]) == 'k')
			return NPU_SQM_CLASS_BULK;
		if (i + 2U < len && ascii_lower((uint8_t)name[i + 1U]) == 'b' &&
		    ascii_lower((uint8_t)name[i + 2U]) == 't')
			return NPU_SQM_CLASS_BT;
		if (i + 2U < len && ascii_lower((uint8_t)name[i + 1U]) == 'q') {
			uint8_t d = (uint8_t)name[i + 2U];
			if (d == '7') return NPU_SQM_CLASS_GAME;
			if (d == '4') return NPU_SQM_CLASS_Q4;
			if (d == '3') return NPU_SQM_CLASS_Q3;
			if (d == '2') return NPU_SQM_CLASS_Q2;
			if (d == '1') return NPU_SQM_CLASS_BULK;
			if (d == '0') return NPU_SQM_CLASS_BT;
		}
	}
	return NPU_SQM_CLASS_INHERIT;
}

/* ---------- Core 5: PPE FOE DPI Auto-Clear with Peterson Lock ---------- */

#ifndef NPU_AUDIT_HOST_TEST
static int sram_lock_acquire(volatile struct npu_audit_sram_lock *lock)
{
	uint32_t start = rd_mcycle();

	lock->npu_want = 1;
	mem_fence();
	lock->turn = 0;
	mem_fence();

	while (lock->arm_want && lock->turn == 0) {
		if ((uint32_t)(rd_mcycle() - start) > 500U * NPU_CYCLES_PER_US) {
			lock->npu_want = 0;
			mem_fence();
			return 0;
		}
	}
	return 1;
}

static void sram_lock_release(volatile struct npu_audit_sram_lock *lock)
{
	mem_fence();
	lock->npu_want = 0;
	mem_fence();
}

static int ppe_ram_wait(uint32_t ctrl_reg)
{
	for (uint32_t i = 0; i < 4000; i++) {
		if (rd32(ctrl_reg) & 0x80000000U)
			return 1;
	}
	return 0;
}

static int clear_foe_dpi_bit(uint32_t foe_hash, uint32_t foe_dram_base,
			     volatile struct npu_audit_sram_lock *lock,
			     volatile struct npu_audit_stats *stats)
{
	if (foe_hash >= NPU_AUDIT_FOE_MAX)
		return 0;

	if (foe_hash >= NPU_AUDIT_FOE_SRAM_MAX) {
		/* DRAM FOE entry: directly clear word[10] bit 7 */
		if (!foe_dram_base)
			return 0;
		uint32_t entry_addr = phys_to_uncached(foe_dram_base + foe_hash * 80U);
		uint32_t ib1 = rd32(entry_addr);
		if (((ib1 >> 28) & 3U) != 2U)
			return 0;
		uint32_t w10 = rd32(entry_addr + 40U);
		if (!(w10 & AIROHA_FOE_DPI_BIT))
			return 1;
		wr32(entry_addr + 40U, w10 & ~AIROHA_FOE_DPI_BIT);
		mem_fence();
		stats->dpi_clears_ok++;
		stats->dpi_clears_dram++;
		return 1;
	}

	/* SRAM FOE entry: serialize against ARM64 ppe_lock via Peterson lock */
	if (!sram_lock_acquire(lock)) {
		stats->dpi_clear_busy++;
		return 0;
	}

	uint32_t ppe_base = foe_hash < 8192U ? PPE1_BASE : PPE2_BASE;
	uint32_t ctrl_reg = ppe_base + PPE_RAM_CTRL_OFF;
	uint32_t entry_reg = ppe_base + PPE_RAM_ENTRY_OFF;
	uint32_t words[20];
	int cleared = 0;

	wr32(ctrl_reg, (foe_hash << 8) | 1U);
	if (ppe_ram_wait(ctrl_reg)) {
		for (uint32_t i = 0; i < 20; i++)
			words[i] = rd32(entry_reg + i * 4U);
		if (((words[0] >> 28) & 3U) == 2U) {
			if (words[10] & AIROHA_FOE_DPI_BIT) {
				words[10] &= ~AIROHA_FOE_DPI_BIT;
				for (uint32_t i = 0; i < 20; i++)
					wr32(entry_reg + i * 4U, words[i]);
				mem_fence();
				wr32(ctrl_reg, (foe_hash << 8) | 3U);
				if (ppe_ram_wait(ctrl_reg)) {
					cleared = 1;
					/* Keep coherent DRAM shadow aligned */
					if (foe_dram_base) {
						uint32_t sh = phys_to_uncached(foe_dram_base + foe_hash * 80U);
						wr32(sh + 40U, words[10]);
					}
					stats->dpi_clears_ok++;
					stats->dpi_clears_sram++;
				}
			} else {
				cleared = 1;
			}
		}
	}

	sram_lock_release(lock);
	return cleared;
}

/* ---------- Core 5: Exclusive QDMA RX16 Polling & L7 DPI Engine ---------- */

static int init_rx16_ctx(struct rx16_ring_ctx *ctx, uint32_t qdma_base,
			 uint32_t expected_desc_phys, uint32_t expected_buf_phys,
			 uint32_t expected_ndesc)
{
	uint32_t base = rd32(qdma_base + RX16_RING_OFF);
	uint32_t size = rd32(qdma_base + RX16_RING_OFF + 4U) & 0xffffU;
	uint32_t cpu = rd32(qdma_base + RX16_RING_OFF + 8U) & 0xffffU;

	ctx->active = 0;
	if (base != expected_desc_phys || size != expected_ndesc || cpu >= expected_ndesc)
		return 0;

	/* Verify RX16 IRQ bits remain masked in all 4 IRQ banks */
	for (uint32_t bank = 0; bank < 4; bank++) {
		uint32_t irq_base = qdma_base + 0x740U + bank * 32U;
		uint32_t en2 = rd32(irq_base);
		uint32_t en3 = rd32(irq_base + 4U);
		if ((en2 & 0x00010001U) || (en3 & 0x00010000U))
			return 0;
	}

	ctx->qdma_base = qdma_base;
	ctx->desc_phys = expected_desc_phys;
	ctx->buf_phys = expected_buf_phys;
	ctx->ndesc = expected_ndesc;
	ctx->cpu_idx = cpu;
	ctx->tail_idx = (cpu + 1U) % expected_ndesc;
	ctx->active = 1;
	ctx->in_sg = 0;
	return 1;
}

static void emit_l7_event(volatile struct npu_audit_ring_meta *rings,
			  volatile struct npu_audit_l7_event *ev_ring,
			  uint32_t ts_ms, uint16_t qdma_id, uint16_t foe_hash,
			  uint8_t crsn, uint8_t sport, uint16_t pkt_len,
			  uint8_t dpi_cleared, const struct parsed_pkt *pkt,
			  const volatile uint8_t *buffer)
{
	uint32_t widx = rings->l7_write_idx;
	uint32_t slot_idx = widx % NPU_AUDIT_L7_CAP;
	volatile struct npu_audit_l7_event *ev = &ev_ring[slot_idx];

	if ((uint32_t)(widx - rings->l7_read_idx) >= NPU_AUDIT_L7_CAP)
		rings->l7_overflow++;

	ev->seq = 0;
	mem_fence();
	ev->ts_ms = ts_ms;
	ev->qdma_id = qdma_id;
	ev->foe_hash = foe_hash;
	ev->crsn = crsn;
	ev->sport = sport;
	ev->proto_l4 = pkt->proto_l4;
	ev->l7_type = pkt->l7_type;
	ev->pkt_len = pkt_len;
	ev->ip_ver = pkt->ip_ver;
	ev->dpi_cleared = dpi_cleared;
	ev->flags = pkt->flags | ((uint32_t)pkt->payload_head_len << NPU_AUDIT_L7_FLAG_PLEN_SHIFT);
	for (uint32_t i = 0; i < 4; i++) {
		ev->src_ip[i] = pkt->src_ip[i];
		ev->dst_ip[i] = pkt->dst_ip[i];
	}
	ev->src_port = pkt->src_port;
	ev->dst_port = pkt->dst_port;
	ev->aux_u16 = pkt->aux_u16;
	ev->host_len = pkt->host_len;
	for (uint32_t i = 0; i < sizeof(ev->host); i++)
		ev->host[i] = i < pkt->host_len ? pkt->host[i] : 0;
	for (uint32_t i = 0; i < sizeof(ev->payload_head); i++)
		ev->payload_head[i] = i < pkt->payload_head_len ? pkt->payload_head[i] : 0;
	if (pkt->l7_type == NPU_AUDIT_L7_HTTP_HOST) {
		volatile struct npu_audit_http_target *targets = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HTTP_TARGETS);
		volatile struct npu_audit_http_target *target = &targets[slot_idx];
		target->len = pkt->target_len;
		for (uint32_t index = 0; index < pkt->target_len; index++)
			target->text[index] = (char)buffer[pkt->target_off + index];
	}

	mem_fence();
	ev->seq = widx + 1U;
	mem_fence();
	rings->l7_write_idx = widx + 1U;
	mem_fence();
}

static uint32_t poll_rx16_ring(struct rx16_ring_ctx *ctx, uint16_t qdma_id,
			       uint32_t ts_ms, uint32_t max_sample_pkts,
			       uint32_t foe_dram_base,
			       volatile struct npu_audit_sram_lock *lock,
			       volatile struct npu_audit_stats *stats,
			       volatile struct npu_audit_ring_meta *rings,
			       volatile struct npu_audit_l7_event *ev_ring,
			       volatile uint8_t *foe_pkt_cnt,
			       volatile uint16_t *foe_sig,
			       int draining)
{
	if (!ctx->active)
		return 0;

	volatile struct qdma_rx_desc *descs =
		(volatile struct qdma_rx_desc *)phys_to_uncached(ctx->desc_phys);
	uint32_t handled = 0;

	while (handled < 32U) {
		uint32_t tail = ctx->tail_idx;
		uint32_t ctrl = descs[tail].ctrl;
		if (!(ctrl & QDMA_DESC_DONE))
			break;

		uint32_t pkt_len = ctrl & 0xffffU;
		uint32_t msg1 = descs[tail].msg1;
		uint32_t addr = descs[tail].addr;
		uint32_t is_cont = ctx->in_sg;
		ctx->in_sg = (ctrl & QDMA_DESC_MORE) ? 1U : 0U;

		uint8_t crsn = (uint8_t)((msg1 >> 16) & 0x1fU);
		uint8_t sport = (uint8_t)((msg1 >> 21) & 0x1fU);
		uint16_t foe_hash = (uint16_t)(msg1 & 0xffffU);

		if (!is_cont)
			stats->rx16_pkts++;

		if (!draining && !is_cont && crsn == 0x1bU && addr >= ctx->buf_phys &&
		    addr < ctx->buf_phys + ctx->ndesc * NPU_AUDIT_RX_BUF_SIZE) {
			stats->rx16_crsn_dpi++;

			uint32_t scan_len = pkt_len;
			if (scan_len > NPU_AUDIT_RX_BUF_SIZE)
				scan_len = NPU_AUDIT_RX_BUF_SIZE;

			struct parsed_pkt pkt;
			const volatile uint8_t *buf =
				(const volatile uint8_t *)phys_to_uncached(addr);
			int parsed = parse_packet(buf, scan_len, &pkt);

			uint16_t sig = (uint16_t)((pkt.src_port ^ pkt.dst_port ^
						   (pkt.dst_ip[0] & 0xffffU)) | 1U);
			uint8_t state = 0;
			if (foe_hash < NPU_AUDIT_FOE_MAX) {
				if (foe_sig[foe_hash] != sig) {
					foe_sig[foe_hash] = sig;
					foe_pkt_cnt[foe_hash] = 0;
				}
				state = foe_pkt_cnt[foe_hash];
			}

			uint8_t cnt = state & NPU_AUDIT_MAX_SAMPLE_PKTS;
			uint8_t emitted = state & 0xc0U;
			if (cnt < NPU_AUDIT_MAX_SAMPLE_PKTS)
				cnt++;

			uint8_t cleared = 0;
			int should_clear = (pkt.l7_type != NPU_AUDIT_L7_NONE) ||
					   (cnt >= max_sample_pkts);
			if (should_clear && foe_hash < NPU_AUDIT_FOE_MAX)
				cleared = (uint8_t)clear_foe_dpi_bit(foe_hash,
								     foe_dram_base,
								     lock, stats);

			if (pkt.l7_type != NPU_AUDIT_L7_NONE) {
				if (pkt.l7_type == NPU_AUDIT_L7_TLS_SNI || pkt.l7_type == NPU_AUDIT_L7_TLS_NO_SNI ||
				pkt.l7_type == NPU_AUDIT_L7_TLS_CERT)
					stats->l7_tls++;
				else if (pkt.l7_type == NPU_AUDIT_L7_HTTP_HOST)
					stats->l7_http++;
				else if (pkt.l7_type == NPU_AUDIT_L7_DNS_QUERY)
					stats->l7_dns++;
				else if (pkt.l7_type == NPU_AUDIT_L7_QUIC_INIT ||
					 pkt.l7_type == NPU_AUDIT_L7_QUIC_SNI)
					stats->l7_quic++;
				if (!(emitted & 0x80U)) {
					emit_l7_event(rings, ev_ring, ts_ms, qdma_id,
						      foe_hash, crsn, sport,
							      (uint16_t)pkt_len, cleared, &pkt, buf);
					emitted |= 0x80U;
				}
			} else {
				stats->l7_other++;
				if (parsed && !emitted && pkt.payload_head_len) {
					pkt.l7_type = NPU_AUDIT_L7_SAMPLE;
					emit_l7_event(rings, ev_ring, ts_ms, qdma_id,
						      foe_hash, crsn, sport,
							      (uint16_t)pkt_len, cleared, &pkt, buf);
					emitted |= 0x40U;
				}
			}

			if (foe_hash < NPU_AUDIT_FOE_MAX)
				foe_pkt_cnt[foe_hash] = (uint8_t)(emitted | cnt);
		} else if (!is_cont) {
			stats->rx16_other++;
		}

		/* Sentinel-preserving recycle:
		 * - tail becomes the new empty sentinel
		 * - previous sentinel (cpu_idx) is re-armed for hardware DMA
		 * - RX_CPU_IDX advances to tail
		 */
		uint32_t old_cpu = ctx->cpu_idx;
		descs[tail].ctrl = 0;
		descs[tail].addr = 0;
		descs[tail].data = 0;
		descs[tail].msg0 = 0;
		descs[tail].msg1 = 0;
		descs[tail].msg2 = 0;
		descs[tail].msg3 = 0;

		descs[old_cpu].tcp_ts_reply = 0;
		descs[old_cpu].addr = ctx->buf_phys + old_cpu * NPU_AUDIT_RX_BUF_SIZE;
		descs[old_cpu].data = (old_cpu + 1U) % ctx->ndesc;
		descs[old_cpu].msg0 = 0;
		descs[old_cpu].msg1 = 0;
		descs[old_cpu].msg2 = 0;
		descs[old_cpu].msg3 = 0;
		mem_fence();
		descs[old_cpu].ctrl = NPU_AUDIT_RX_BUF_SIZE;
		mem_fence();

		wr32(ctx->qdma_base + RX16_RING_OFF + 8U, tail);
		ctx->cpu_idx = tail;
		ctx->tail_idx = (tail + 1U) % ctx->ndesc;
		handled++;
	}

	return handled;
}

/* Suppress repeated pre-bind L7 events for the same flow, protocol and host
 * within the short dedup window (matching the former sw_event_recent). */
static int prebind_event_recent(volatile struct npu_audit_prebind_recent *recent,
				const struct parsed_pkt *pkt, uint32_t ts_ms)
{
	volatile struct npu_audit_prebind_recent *slot;
	uint32_t key = 2166136261U ^ pkt->l7_type ^ ((uint32_t)pkt->ip_ver << 8) ^
		       (uint32_t)pkt->proto_l4;

	for (uint32_t index = 0; index < 4U; index++) {
		key = (key ^ pkt->src_ip[index]) * 16777619U;
		key = (key ^ pkt->dst_ip[index]) * 16777619U;
	}
	key = (key ^ pkt->src_port) * 16777619U;
	key = (key ^ pkt->dst_port) * 16777619U;
	for (uint32_t index = 0; index < pkt->host_len && index < sizeof(pkt->host); index++)
		key = (key ^ (uint8_t)pkt->host[index]) * 16777619U;
	key |= 1U;
	slot = &recent[key & (NPU_AUDIT_PREBIND_EVENT_CAP - 1U)];
	if (slot->key == key && (uint32_t)(ts_ms - slot->ms) < NPU_AUDIT_PREBIND_EVENT_WINDOW_MS)
		return 1;
	slot->key = key;
	slot->ms = ts_ms;
	return 0;
}

/* Drain first-packet frames fed by the kernel pre-bind ring (999-13). */
static __attribute__((noinline)) void poll_prebind_ring(uint32_t ts_ms,
			      volatile struct npu_audit_stats *stats,
			      volatile struct npu_audit_ring_meta *rings,
			      volatile struct npu_audit_l7_event *ev_ring)
{
	volatile struct npu_audit_prebind_hdr *phdr =
		(volatile struct npu_audit_prebind_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_PREBIND_RING);
	volatile struct npu_audit_prebind_slot *slots =
		(volatile struct npu_audit_prebind_slot *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_PREBIND_RING + sizeof(*phdr));
	volatile struct npu_audit_prebind_recent *recent =
		(volatile struct npu_audit_prebind_recent *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_PREBIND_RECENT);

	uint32_t cap = phdr->capacity;
	if (cap != NPU_AUDIT_PREBIND_CAP)
		return;

	uint32_t ridx = phdr->read_idx;
	uint32_t widx = phdr->write_idx;
	if (widx == ridx)
		return;
	if ((uint32_t)(widx - ridx) > cap)
		ridx = widx - cap;

	for (uint32_t batch = 0; ridx != widx && batch < 8U; batch++) {
		uint32_t sidx = ridx % cap;
		volatile struct npu_audit_prebind_slot *sl = &slots[sidx];
		uint32_t seq = sl->seq;
		mem_fence();
		if (seq != ridx + 1U)
			break;

		uint32_t pkt_len = sl->pkt_len;
		uint8_t sport = sl->sport;
		if (pkt_len >= 34U && pkt_len <= NPU_AUDIT_PREBIND_DATA_MAX) {
			struct parsed_pkt pkt;
			int parsed = parse_packet(sl->data, pkt_len, &pkt);
			stats->rx16_pkts++;
			stats->rx16_crsn_dpi++;
			if (parsed && pkt.l7_type != NPU_AUDIT_L7_NONE) {
				if (pkt.l7_type == NPU_AUDIT_L7_TLS_SNI ||
				    pkt.l7_type == NPU_AUDIT_L7_TLS_NO_SNI ||
				    pkt.l7_type == NPU_AUDIT_L7_TLS_CERT)
					stats->l7_tls++;
				else if (pkt.l7_type == NPU_AUDIT_L7_HTTP_HOST)
					stats->l7_http++;
				else if (pkt.l7_type == NPU_AUDIT_L7_DNS_QUERY)
					stats->l7_dns++;
				else if (pkt.l7_type == NPU_AUDIT_L7_QUIC_INIT ||
					 pkt.l7_type == NPU_AUDIT_L7_QUIC_SNI)
					stats->l7_quic++;
				if (!prebind_event_recent(recent, &pkt, ts_ms)) {
					emit_l7_event(rings, ev_ring, ts_ms, NPU_AUDIT_PREBIND_QDMA_ID,
						      NPU_AUDIT_FOE_PREBIND, 0x1bU, sport,
						      (uint16_t)pkt_len, 1U, &pkt, sl->data);
				}
			} else {
				stats->l7_other++;
			}
		}

		ridx++;
		phdr->consumed_pkts++;
		phdr->read_idx = ridx;
		mem_fence();
	}
}

static uint32_t run_core5(uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	volatile struct npu_audit_hdr *hdr =
		(volatile struct npu_audit_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HDR);
	volatile struct npu_audit_sram_lock *lock =
		(volatile struct npu_audit_sram_lock *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SRAM_LOCK);
	volatile struct npu_audit_stats *stats =
		(volatile struct npu_audit_stats *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_STATS);
	volatile struct npu_audit_ring_meta *rings =
		(volatile struct npu_audit_ring_meta *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RINGS);
	volatile struct npu_audit_l7_event *ev_ring =
		(volatile struct npu_audit_l7_event *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_L7_EVENTS);
	volatile uint8_t *foe_pkt_cnt =
		(volatile uint8_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_PKT_CNT);
	volatile uint16_t *foe_sig =
		(volatile uint16_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_SIG);

	if (hdr->magic != NPU_AUDIT_MAGIC || hdr->version != NPU_AUDIT_ABI_VERSION || (arg & 1U)) {
		zero_mem32((volatile uint32_t *)hdr, sizeof(*hdr) / 4U);
		zero_mem32((volatile uint32_t *)lock, sizeof(*lock) / 4U);
		zero_mem32((volatile uint32_t *)stats, sizeof(*stats) / 4U);
		zero_mem32((volatile uint32_t *)rings, sizeof(*rings) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CORE6_HDR), sizeof(struct npu_audit_core6_hdr) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RULE_HITS), (NPU_AUDIT_RULE_HIT_CAP * sizeof(struct npu_audit_rule_hit)) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RISK), sizeof(struct npu_audit_risk) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RULES), (NPU_AUDIT_MAX_RULES * sizeof(struct npu_audit_rule)) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_OAF_DB), sizeof(struct npu_oaf_db_hdr) / 4U);
		hdr->version = NPU_AUDIT_ABI_VERSION;
		hdr->max_sample_pkts = NPU_AUDIT_DEF_MAX_SAMPLE_PKTS;
		hdr->port_scan_thresh = NPU_AUDIT_DEF_PORT_SCAN_THRESH;
		hdr->fanout_thresh = NPU_AUDIT_DEF_FANOUT_THRESH;
		hdr->flow_flood_thresh = NPU_AUDIT_DEF_FLOW_FLOOD_THRESH;
		hdr->window_ms = NPU_AUDIT_DEF_WINDOW_MS;
		rings->l7_capacity = NPU_AUDIT_L7_CAP;
		rings->alert_capacity = NPU_AUDIT_ALERT_CAP;
		rings->client_capacity = NPU_AUDIT_MAX_CLIENTS;
		rings->rule_hit_capacity = NPU_AUDIT_RULE_HIT_CAP;
		mem_fence();
		hdr->magic = NPU_AUDIT_MAGIC;
	}

	/* Initialize kernel pre-bind ring header at 0xC8000 (kernel 0x5e8000). */
	{
		volatile struct npu_audit_prebind_hdr *phdr =
			(volatile struct npu_audit_prebind_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_PREBIND_RING);
		zero_mem32((volatile uint32_t *)phdr, sizeof(*phdr) / 4U);
		/* Keep pre-bind ring disarmed (capacity=0) to avoid P7 IQ=128 stalls
		 * triggered during active pre-bind parsing; HW RX16 DPI, SQM, and
		 * sram_lock remain enabled. */
		phdr->capacity = 0U;
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_PREBIND_RECENT),
			   (NPU_AUDIT_PREBIND_EVENT_CAP * sizeof(struct npu_audit_prebind_recent)) / 4U);
		mem_fence();
	}

	/* Reset Core 5 per-FOE tracking arrays */
	zero_mem32((volatile uint32_t *)foe_pkt_cnt, NPU_AUDIT_FOE_MAX / 4U);
	zero_mem32((volatile uint32_t *)foe_sig, NPU_AUDIT_FOE_MAX / 2U);

	hdr->core5_state = NPU_AUDIT_STATE_INIT;
	hdr->core5_error = 0;

	struct rx16_ring_ctx q0, q1;
	int ok0 = init_rx16_ctx(&q0, QDMA0_BASE, NPU_AUDIT_RX16_Q0_DESC_PHYS,
				NPU_AUDIT_RX16_Q0_BUF_PHYS, NPU_AUDIT_RX16_Q0_NDESC);
	int ok1 = init_rx16_ctx(&q1, QDMA1_BASE, NPU_AUDIT_RX16_Q1_DESC_PHYS,
				NPU_AUDIT_RX16_Q1_BUF_PHYS, NPU_AUDIT_RX16_Q1_NDESC);
	if (!ok0) {
		hdr->core5_error = 1;
		hdr->core5_state = NPU_AUDIT_STATE_ERROR;
		mem_fence();
		return 0xdead0051U;
	}

	uint32_t tb_base = rd32(PPE1_BASE + PPE_TB_BASE_OFF);
	uint32_t foe_dram_base = 0;
	if (tb_base >= 0x80000000U + NPU_AUDIT_FOE_SRAM_MAX * 80U)
		foe_dram_base = tb_base - NPU_AUDIT_FOE_SRAM_MAX * 80U;
	stats->foe_tb_base = foe_dram_base;

	/* Arm Peterson lock for kernel SRAM synchronization */
	lock->npu_want = 0;
	mem_fence();
	lock->npu_active = 1;
	mem_fence();

	uint32_t prev_cyc = rd_mcycle();
	uint32_t rem_cyc = 0;
	uint32_t ts_ms = 0;
	uint32_t polls = 0;

	hdr->core5_state = NPU_AUDIT_STATE_RUNNING;
	mem_fence();

	while (slot->cmd != NPU_AUX_CMD_STOP) {
		uint32_t now_cyc = rd_mcycle();
		uint32_t delta = now_cyc - prev_cyc;
		prev_cyc = now_cyc;
		rem_cyc += delta;
		while (rem_cyc >= NPU_CYCLES_PER_MS) {
			rem_cyc -= NPU_CYCLES_PER_MS;
			ts_ms++;
		}

		uint32_t max_pkts = hdr->max_sample_pkts;
		if (max_pkts == 0 || max_pkts > NPU_AUDIT_MAX_SAMPLE_PKTS)
			max_pkts = NPU_AUDIT_DEF_MAX_SAMPLE_PKTS;

		poll_rx16_ring(&q0, 0, ts_ms, max_pkts, foe_dram_base, lock,
			       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 0);
		if (ok1)
			poll_rx16_ring(&q1, 1, ts_ms, max_pkts, foe_dram_base, lock,
				       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 0);

		poll_prebind_ring(ts_ms, stats, rings, ev_ring);

		polls++;
		if ((polls & 0x3ffU) == 0U) {
			hdr->core5_polls = polls;
			hdr->core5_heartbeat = ts_ms;
			stats->uptime_ms = ts_ms;
			stats->rx16_q0_dma = rd32(QDMA0_BASE + RX16_RING_OFF + 12U) & 0xffffU;
			stats->rx16_q0_cpu = q0.cpu_idx;
			if (ok1) {
				stats->rx16_q1_dma = rd32(QDMA1_BASE + RX16_RING_OFF + 12U) & 0xffffU;
				stats->rx16_q1_cpu = q1.cpu_idx;
			}
			mem_fence();
		}
	}

	/* Drain any already-completed descriptors cleanly before stopping */
	poll_rx16_ring(&q0, 0, ts_ms, 1, foe_dram_base, lock,
		       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 1);
	if (ok1)
		poll_rx16_ring(&q1, 1, ts_ms, 1, foe_dram_base, lock,
			       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 1);

	lock->npu_want = 0;
	lock->npu_active = 0;
	mem_fence();

	hdr->core5_polls = polls;
	hdr->core5_heartbeat = ts_ms;
	stats->rx16_q0_dma = rd32(QDMA0_BASE + RX16_RING_OFF + 12U) & 0xffffU;
	stats->rx16_q0_cpu = q0.cpu_idx;
	hdr->core5_state = NPU_AUDIT_STATE_STOPPED;
	mem_fence();
	return stats->rx16_crsn_dpi;
}

/* ---------- Core 4: FOE L3/L4 Behavior, Anomaly & GDM MIB Engine ---------- */

struct c6_ctx {
	volatile struct npu_audit_core6_hdr *hdr;
	volatile struct npu_audit_ring_meta *rings;
	volatile struct npu_audit_client *clients;
	volatile struct npu_audit_client_traffic *traffic;
	volatile struct npu_audit_client_port *ports;
	const volatile struct npu_audit_flow_rec_hdr *acct_hdr;
	const volatile struct npu_audit_flow_rec *acct_recs;
	volatile struct npu_audit_alert *alerts;
	volatile struct npu_audit_l7_event *events;
	volatile struct npu_audit_rule *rules;
	volatile struct npu_audit_rule_hit *hits;
	volatile struct npu_audit_risk *risk;
	const volatile struct npu_oaf_db_hdr *db;
	volatile struct npu_audit_event_class *classes;
	volatile struct npu_audit_oaf_telem *telem;
	const volatile struct npu_audit_http_target *targets;
	struct npu_oaf_db_hdr layout;
	uint32_t client_ips[NPU_AUDIT_MAX_CLIENTS];
	uint32_t l7_cursor;
	uint32_t acct_seq;
	uint32_t alert_cursor;
	uint32_t oaf_cursor;
	uint32_t active_gen;
	int valid_layout;
};

static void c6_init(struct c6_ctx *ctx);
static void c6_step(struct c6_ctx *ctx, uint32_t now_ms);
static void c6_stop(struct c6_ctx *ctx);

static int find_or_alloc_client(volatile struct npu_audit_client *clients,
				volatile struct npu_audit_client_set *sets,
				volatile struct npu_audit_ring_meta *rings,
				uint32_t ip_hbo, uint32_t now_ms)
{
	uint32_t count = rings->client_count;
	int oldest = -1;
	uint32_t oldest_age = 0;

	if (count > NPU_AUDIT_MAX_CLIENTS)
		count = NPU_AUDIT_MAX_CLIENTS;

	for (uint32_t i = 0; i < count; i++) {
		if (clients[i].ip_hbo == ip_hbo)
			return (int)i;
		uint32_t age = now_ms - clients[i].last_seen_ms;
		if (oldest < 0 || age > oldest_age) {
			oldest = (int)i;
			oldest_age = age;
		}
	}

	int idx;
	if (count < NPU_AUDIT_MAX_CLIENTS) {
		idx = (int)count;
		rings->client_count = count + 1U;
	} else {
		idx = oldest >= 0 ? oldest : 0;
	}

	zero_mem32((volatile uint32_t *)&clients[idx], sizeof(clients[idx]) / 4U);
	zero_mem32((volatile uint32_t *)&sets[idx], sizeof(sets[idx]) / 4U);
	/* A reused client slot starts with fresh cumulative traffic. */
	zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENT_TRAFFIC +
					 idx * sizeof(struct npu_audit_client_traffic)),
		   sizeof(struct npu_audit_client_traffic) / 4U);
	zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENT_PORTS +
					 idx * NPU_AUDIT_PORTS_PER_CLIENT * sizeof(struct npu_audit_client_port)),
		   (NPU_AUDIT_PORTS_PER_CLIENT * sizeof(struct npu_audit_client_port)) / 4U);
	clients[idx].ip_hbo = ip_hbo;
	clients[idx].window_start_ms = now_ms;
	clients[idx].last_seen_ms = now_ms;
	return idx;
}

#endif /* !NPU_AUDIT_HOST_TEST */

static void add_unique_u16(volatile uint16_t *arr, volatile uint32_t *cnt_ptr,
			   uint16_t val)
{
	uint32_t cnt = *cnt_ptr;
	uint32_t lim = cnt < NPU_AUDIT_CLIENT_SET_CAP ? cnt : NPU_AUDIT_CLIENT_SET_CAP;

	for (uint32_t i = 0; i < lim; i++) {
		if (arr[i] == val)
			return;
	}
	if (cnt < NPU_AUDIT_CLIENT_SET_CAP)
		arr[cnt] = val;
	*cnt_ptr = cnt + 1U;
}

static void add_unique_u32(volatile uint32_t *arr, volatile uint32_t *cnt_ptr,
			   uint32_t val)
{
	uint32_t cnt = *cnt_ptr;
	uint32_t lim = cnt < NPU_AUDIT_CLIENT_SET_CAP ? cnt : NPU_AUDIT_CLIENT_SET_CAP;

	for (uint32_t i = 0; i < lim; i++) {
		if (arr[i] == val)
			return;
	}
	if (cnt < NPU_AUDIT_CLIENT_SET_CAP)
		arr[cnt] = val;
	*cnt_ptr = cnt + 1U;
}

/* ABI v4: real traffic accounting. The kernel publishes per-flow byte deltas
 * (conntrack accounting) in a record array outside SHM; Core 4 aggregates them
 * per LAN host, per (proto, dport) and per OAF port-rule category. This code
 * is host-testable (audit_selftest.c) and keeps all state in shared memory. */
struct npu_audit_acct_input {
	const volatile struct npu_audit_flow_rec_hdr *hdr;
	const volatile struct npu_audit_flow_rec *recs;
	volatile struct npu_audit_client_traffic *traffic; /* [NPU_AUDIT_MAX_CLIENTS] */
	volatile struct npu_audit_client_port *ports;       /* [NPU_AUDIT_MAX_CLIENTS][NPU_AUDIT_PORTS_PER_CLIENT] */
	volatile struct npu_audit_oaf_telem *telem;          /* optional */
	const struct npu_oaf_db_hdr *db;                     /* optional */
	const volatile uint8_t *db_base;                     /* optional */
	uint32_t *last_seq;
	uint32_t now_ms;
	/* Returns the client slot for a LAN host, allocating one when needed. */
	int (*client_index)(void *ctx, uint32_t ip_hbo, uint32_t now_ms);
	void *client_ctx;
};

struct npu_audit_acct_result {
	uint32_t processed, dropped, seq;
};

static void acct_add64(volatile uint32_t *lo, volatile uint32_t *hi, uint32_t value)
{
	uint32_t previous = *lo;
	*lo = previous + value;
	if (previous + value < previous)
		(*hi)++;
}

/* Category of a flow known only by (proto, dport): the first OAF rule that
 * matches the ports without needing a payload signature, host or URL. */
static uint16_t oaf_port_category(const struct npu_oaf_db_hdr *db, const volatile uint8_t *base,
				  uint32_t proto, uint16_t dport)
{
	const volatile struct npu_oaf_rule *rules;
	const volatile struct npu_oaf_app *apps;
	if (!db || !base || db->rule_count > NPU_OAF_MAX_RULES || db->app_count > NPU_OAF_MAX_APPS)
		return NPU_OAF_UNCLASSIFIED;
	rules = (const volatile void *)(base + db->rules_off);
	apps = (const volatile void *)(base + db->apps_off);
	for (uint32_t index = 0; index < db->rule_count; index++) {
		const volatile struct npu_oaf_rule *rule = &rules[index];
		uint16_t app_idx = rule->app_idx;
		if (app_idx >= db->app_count || rule->sig_count || rule->str_len || rule->url_len)
			continue;
		if (rule->proto && rule->proto != proto)
			continue;
		/* The source port of a flow is not published, so rules that need it cannot match. */
		if (rule->sport_min)
			continue;
		if (rule->dport_min && (dport < rule->dport_min || dport > rule->dport_max))
			continue;
		if (apps[app_idx].cat_idx < db->cat_count)
			return apps[app_idx].cat_idx;
	}
	return NPU_OAF_UNCLASSIFIED;
}

static struct npu_audit_acct_result
npu_audit_acct_records(const struct npu_audit_acct_input *in)
{
	struct npu_audit_acct_result result = { 0, 0, 0 };
	uint32_t seq, count;
	if (!in || !in->hdr || !in->recs || !in->traffic || !in->ports || !in->last_seq)
		return result;
	if (in->hdr->magic != NPU_AUDIT_FLOW_REC_MAGIC)
		return result;
	seq = in->hdr->seq;
	if (seq == *in->last_seq || (seq & 1U))
		return result;
	*in->last_seq = seq;
	result.seq = seq;
	count = in->hdr->count;
	if (count > NPU_AUDIT_FLOW_REC_CAP)
		count = NPU_AUDIT_FLOW_REC_CAP;
	for (uint32_t index = 0; index < count; index++) {
		const volatile struct npu_audit_flow_rec *rec = &in->recs[index];
		uint32_t ip = rec->client_ip, tx = rec->tx_bytes, rx = rec->rx_bytes;
		uint32_t proto = rec->key >> 24;
		uint16_t dport = (uint16_t)((rec->key >> 8) & 0xffffU);
		volatile struct npu_audit_client_port *slots;
		volatile struct npu_audit_client_port *slot;
		uint32_t smallest;
		int client;

		if (!ip || (!tx && !rx))
			continue;
		client = in->client_index ? in->client_index(in->client_ctx, ip, in->now_ms) : -1;
		if (client < 0 || client >= (int)NPU_AUDIT_MAX_CLIENTS) {
			result.dropped++;
			continue;
		}
		acct_add64(&in->traffic[client].tx_lo, &in->traffic[client].tx_hi, tx);
		acct_add64(&in->traffic[client].rx_lo, &in->traffic[client].rx_hi, rx);
		if (proto == 6U) {
			acct_add64(&in->traffic[client].tcp_lo, &in->traffic[client].tcp_hi, tx);
			acct_add64(&in->traffic[client].tcp_lo, &in->traffic[client].tcp_hi, rx);
		} else if (proto == 17U) {
			acct_add64(&in->traffic[client].udp_lo, &in->traffic[client].udp_hi, tx);
			acct_add64(&in->traffic[client].udp_lo, &in->traffic[client].udp_hi, rx);
		}

		slots = in->ports + client * NPU_AUDIT_PORTS_PER_CLIENT;
		slot = 0;
		smallest = 0xffffffffU;
		for (uint32_t i = 0; i < NPU_AUDIT_PORTS_PER_CLIENT; i++) {
			volatile struct npu_audit_client_port *entry = &slots[i];
			if (entry->dport == dport && entry->proto == proto && (entry->tx_bytes || entry->rx_bytes || dport)) {
				slot = entry;
				break;
			}
			if (!entry->dport && !entry->tx_bytes && !entry->rx_bytes) {
				slot = entry;
				break;
			}
			uint32_t total = entry->tx_bytes + entry->rx_bytes;
			if (total < smallest) {
				smallest = total;
				slot = entry;
			}
		}
		if (slot) {
			if (slot->dport != dport || slot->proto != proto) {
				slot->tx_bytes = 0;
				slot->rx_bytes = 0;
				slot->flags = 0;
				slot->reserved = 0;
			}
			slot->proto = (uint8_t)proto;
			slot->dport = dport;
			slot->tx_bytes += tx;
			slot->rx_bytes += rx;
		}

		if (in->telem) {
			uint16_t cat = oaf_port_category(in->db, in->db_base, proto, dport);
			if (cat < NPU_OAF_MAX_CATS) {
				acct_add64(&in->telem->cat_tx_lo[cat], &in->telem->cat_tx_hi[cat], tx);
				acct_add64(&in->telem->cat_rx_lo[cat], &in->telem->cat_rx_hi[cat], rx);
			}
		}
		result.processed++;
	}
	return result;
}

#ifndef NPU_AUDIT_HOST_TEST
static void emit_alert(volatile struct npu_audit_ring_meta *rings,
		       volatile struct npu_audit_alert *alert_ring,
		       volatile struct npu_audit_stats *stats,
		       uint32_t ts_ms, uint32_t alert_type, uint32_t client_ip,
		       uint32_t metric_val, uint32_t threshold,
		       uint32_t sample_dip, uint32_t sample_dport,
		       uint32_t active_flows)
{
	uint32_t widx = rings->alert_write_idx;
	uint32_t slot_idx = widx % NPU_AUDIT_ALERT_CAP;
	volatile struct npu_audit_alert *al = &alert_ring[slot_idx];

	if ((uint32_t)(widx - rings->alert_read_idx) >= NPU_AUDIT_ALERT_CAP)
		rings->alert_overflow++;

	al->seq = 0;
	mem_fence();
	al->ts_ms = ts_ms;
	al->alert_type = alert_type;
	al->proto = 0;
	al->client_ip = client_ip;
	al->metric_val = metric_val;
	al->threshold = threshold;
	al->sample_dst_ip = sample_dip;
	al->sample_dst_port = sample_dport;
	al->active_flows = active_flows;
	for (uint32_t i = 0; i < 6; i++)
		al->reserved[i] = 0;

	al->seq = widx + 1U;
	mem_fence();
	rings->alert_write_idx = widx + 1U;
	stats->alerts_total++;
	mem_fence();
}

static void sample_gdm_mib(volatile struct npu_audit_stats *stats)
{
	/* GDM1..4 RX/TX packet & byte counters (FE + 0x2400..0x2700) */
	uint32_t bases[4];
	bases[0] = FE_BASE + GDM_MIB_BASE_1;
	bases[1] = FE_BASE + GDM_MIB_BASE_2;
	bases[2] = FE_BASE + GDM_MIB_BASE_3;
	bases[3] = FE_BASE + GDM_MIB_BASE_4;

	for (uint32_t i = 0; i < 4; i++) {
		stats->gdm_tx_pkts[i] = rd32(bases[i] + 0x104U);
		stats->gdm_tx_bytes[i] = rd32(bases[i] + 0x10cU);
		stats->gdm_rx_pkts[i] = rd32(bases[i] + 0x148U);
		stats->gdm_rx_bytes[i] = rd32(bases[i] + 0x15cU);
	}
}

/* ---------- Core 4: QDMA Meter & PPE FOE SQM Rewrite Helpers ---------- */

static int qdma_rl_wait(uint32_t qdma_base)
{
	for (uint32_t i = 0; i < 4000U; i++) {
		if (rd32(qdma_base + QDMA_INGRESS_TRTCM_PAR) & 0x40000000U)
			return 1;
	}
	return 0;
}

static int qdma_rl_read(uint32_t qdma_base, uint32_t meter_id, uint32_t ptype,
			uint32_t *lo, uint32_t *hi)
{
	uint32_t cmd = ((ptype & 3U) << 28) | ((meter_id & 0xffU) << 16);
	mem_fence();
	wr32(qdma_base + QDMA_INGRESS_TRTCM_PAR, cmd);
	if (!qdma_rl_wait(qdma_base))
		return 0;
	if (lo)
		*lo = rd32(qdma_base + QDMA_INGRESS_TRTCM_LO);
	if (hi)
		*hi = rd32(qdma_base + QDMA_INGRESS_TRTCM_HI);
	return 1;
}

static int qdma_rl_write_verify(uint32_t qdma_base, uint32_t meter_id,
				uint32_t ptype, uint32_t lo, uint32_t hi,
				int verify)
{
	uint32_t cmd = 0x80000000U | ((ptype & 3U) << 28) | ((meter_id & 0xffU) << 16);
	uint32_t tries = verify ? 2U : 1U;

	for (uint32_t t = 0; t < tries; t++) {
		mem_fence();
		wr32(qdma_base + QDMA_INGRESS_TRTCM_LO, lo);
		wr32(qdma_base + QDMA_INGRESS_TRTCM_HI, hi);
		mem_fence();
		wr32(qdma_base + QDMA_INGRESS_TRTCM_PAR, cmd);
		if (!qdma_rl_wait(qdma_base))
			continue;
		if (!verify)
			return 1;
		uint32_t rlo = 0U, rhi = 0U;
		if (qdma_rl_read(qdma_base, meter_id, ptype, &rlo, &rhi) && rlo == lo)
			return 1;
	}
	return 0;
}

static int sqm_prog_meter(uint32_t qdma_base, uint32_t meter_id,
			  uint32_t rate_kbps, uint32_t bucket_kib,
			  volatile struct npu_audit_sram_lock *meter_lock,
			  volatile struct npu_sqm_stats *sqm_stats)
{
	if (!sram_lock_acquire(meter_lock)) {
		sqm_stats->meter_prog_fail++;
		return 0;
	}

	int ok = 1;
	if (rate_kbps == 0U) {
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 0U, 0U, 0U, 1);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 1U, 0U, 0U, 0);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 2U, 0U, 0U, 0);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 3U, 0U, 0U, 0);
	} else {
		uint32_t cfg = rd32(qdma_base + QDMA_INGRESS_TRTCM_CFG);
		uint32_t fast_tick = cfg & 0xffffU;
		if (!fast_tick)
			fast_tick = 125U;
		uint32_t token_rate = sqm_meter_rate_encode(rate_kbps, fast_tick);
		uint32_t exp = (meter_id == NPU_SQM_METER_WED_CH8) ?
			       sqm_meter_bucket_exp(bucket_kib) :
			       sqm_bucket_exp_for_rate(rate_kbps, bucket_kib);

		ok &= qdma_rl_write_verify(qdma_base, meter_id, 0U, 4U, 0U, 1);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 1U, token_rate, 0U, 1);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 2U, exp, 0U, 1);

		uint32_t bal_lo = 0U, bal_hi = 0U;
		if (qdma_rl_read(qdma_base, meter_id, 3U, &bal_lo, &bal_hi)) {
			int exceed = 0;
			if (exp < 16U) {
				uint32_t max_lo = 1U << (exp + 16U);
				if (bal_hi > 0U || bal_lo > max_lo)
					exceed = 1;
			} else {
				uint32_t max_hi = 1U << (exp - 16U);
				if (bal_hi > max_hi || (bal_hi == max_hi && bal_lo > 0U))
					exceed = 1;
			}
			if (exceed)
				qdma_rl_write_verify(qdma_base, meter_id, 3U, 0U, 0U, 0);
		}
	}

	sram_lock_release(meter_lock);
	if (ok)
		sqm_stats->meter_prog_ok++;
	else
		sqm_stats->meter_prog_fail++;
	return ok;
}

static void sqm_prog_client_slot(uint32_t slot_idx,
				 const struct npu_sqm_client_rule *rule,
				 uint32_t bucket_kib,
				 volatile struct npu_audit_sram_lock *meter_lock,
				 volatile struct npu_sqm_stats *sqm_stats)
{
	uint32_t ul_id = NPU_SQM_CLIENT_METER_BASE + slot_idx * 2U;
	uint32_t dl_id = ul_id + 1U;
	uint32_t en = (rule && (rule->flags & NPU_SQM_CLIENT_FLAG_EN) && rule->ip) ? 1U : 0U;
	uint32_t ul_rate = en ? rule->ul_kbps : 0U;
	uint32_t dl_rate = en ? rule->dl_kbps : 0U;

	/* Program on both QDMA0 and QDMA1 so both WAN (pon0/QDMA1) and
	 * policy-routed side-router (eth0/QDMA0) traffic use exact limits. */
	sqm_prog_meter(QDMA0_BASE, ul_id, ul_rate, bucket_kib, meter_lock, sqm_stats);
	sqm_prog_meter(QDMA1_BASE, ul_id, ul_rate, bucket_kib, meter_lock, sqm_stats);
	sqm_prog_meter(QDMA0_BASE, dl_id, dl_rate, bucket_kib, meter_lock, sqm_stats);
	sqm_prog_meter(QDMA1_BASE, dl_id, dl_rate, bucket_kib, meter_lock, sqm_stats);
}

static void sqm_disable_client_meters(uint32_t active_mask,
				      volatile struct npu_audit_sram_lock *meter_lock,
				      volatile struct npu_sqm_stats *sqm_stats)
{
	for (uint32_t i = 0; i < NPU_SQM_CLIENT_CAP; i++) {
		if (active_mask & (1U << i))
			sqm_prog_client_slot(i, (const struct npu_sqm_client_rule *)0,
					     0U, meter_lock, sqm_stats);
	}
}

static void sqm_disable_all_meters(volatile struct npu_audit_sram_lock *meter_lock,
				   volatile struct npu_sqm_stats *sqm_stats)
{
	for (uint32_t id = NPU_SQM_METER_DL_BULK; id <= NPU_SQM_METER_DL_POLICY_Q3; id++) {
		sqm_prog_meter(QDMA0_BASE, id, 0U, 0U, meter_lock, sqm_stats);
		sqm_prog_meter(QDMA1_BASE, id, 0U, 0U, meter_lock, sqm_stats);
	}
	sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_WED_CH8, 0U, 0U, meter_lock, sqm_stats);
	sqm_stats->qdma0_bulk_kbps = 0U;
	sqm_stats->qdma0_bt_kbps = 0U;
	sqm_stats->qdma1_bulk_kbps = 0U;
	sqm_stats->qdma1_bt_kbps = 0U;
	sqm_stats->ul_bulk_kbps = 0U;
	sqm_stats->ul_bt_kbps = 0U;
}

static int sqm_rewrite_foe(uint32_t foe_hash, uint32_t foe_dram_base,
			   volatile struct npu_audit_sram_lock *sram_lock,
			   const struct npu_sqm_cfg *cfg,
			   uint8_t sqm_class, int policy, int restore,
			   uint32_t meter_override, uint8_t want_mark,
			   volatile struct npu_sqm_stats *sqm_stats,
			   volatile uint8_t *foe_mark)
{
	if (foe_hash >= NPU_AUDIT_FOE_MAX)
		return 0;

	int ok = 0;
	int policy_shaped = 0;
	uint32_t wed_sk = 0U;

	if (foe_hash >= NPU_AUDIT_FOE_SRAM_MAX) {
		if (!foe_dram_base)
			return 0;
		uint32_t ea = phys_to_uncached(foe_dram_base + foe_hash * 80U);
		uint32_t ib1 = rd32(ea);
		if (((ib1 >> 28) & 3U) == 2U) {
			uint32_t ptype = (ib1 >> 25) & 7U;
			uint32_t ib2_off = (ptype == 0U || ptype == 1U || ptype == 3U) ? 16U : 44U;
			uint32_t ib2 = rd32(ea + ib2_off);
			uint32_t pse_port = (ib2 >> 5) & 0xfU;
			uint32_t old_w10 = rd32(ea + 40U);
			uint32_t new_w10 = restore ?
				sqm_restore_word10(old_w10, pse_port, cfg->wan_pse_port,
						   cfg->wan_chan_override, cfg->wan_chan_orig) :
				sqm_compute_word10_ex(old_w10, pse_port, cfg->wan_pse_port,
						      cfg->wan_chan_override, cfg->dl_kbps,
						      sqm_class, policy, cfg->policy_qos_mode,
						      meter_override, &wed_sk, &policy_shaped);
			if (new_w10 != old_w10) {
				wr32(ea + 40U, new_w10);
				mem_fence();
				if (restore) {
					sqm_stats->foe_restored++;
				} else {
					sqm_stats->foe_rewrite_ok++;
					sqm_stats->class_rewrites[sqm_class & 7U]++;
					if (wed_sk)
						sqm_stats->wed_qid_skipped += wed_sk;
					if (policy_shaped)
						sqm_stats->policy_flows_shaped++;
					if (meter_override != NPU_SQM_METER_NONE)
						sqm_stats->client_flows_limited++;
				}
			}
			foe_mark[foe_hash] = restore ? 0U : want_mark;
			ok = 1;
		}
		return ok;
	}

	if (!sram_lock_acquire(sram_lock)) {
		sqm_stats->foe_rewrite_fail++;
		return 0;
	}

	uint32_t ppe_base = foe_hash < 8192U ? PPE1_BASE : PPE2_BASE;
	uint32_t ctrl_reg = ppe_base + PPE_RAM_CTRL_OFF;
	uint32_t entry_reg = ppe_base + PPE_RAM_ENTRY_OFF;
	uint32_t words[20];

	wr32(ctrl_reg, (foe_hash << 8) | 1U);
	if (ppe_ram_wait(ctrl_reg)) {
		for (uint32_t i = 0; i < 20U; i++)
			words[i] = rd32(entry_reg + i * 4U);
		if (((words[0] >> 28) & 3U) == 2U) {
			uint32_t ptype = (words[0] >> 25) & 7U;
			uint32_t ib2 = (ptype == 0U || ptype == 1U || ptype == 3U) ? words[4] : words[11];
			uint32_t pse_port = (ib2 >> 5) & 0xfU;
			uint32_t old_w10 = words[10];
			uint32_t new_w10 = restore ?
				sqm_restore_word10(old_w10, pse_port, cfg->wan_pse_port,
						   cfg->wan_chan_override, cfg->wan_chan_orig) :
				sqm_compute_word10_ex(old_w10, pse_port, cfg->wan_pse_port,
						      cfg->wan_chan_override, cfg->dl_kbps,
						      sqm_class, policy, cfg->policy_qos_mode,
						      meter_override, &wed_sk, &policy_shaped);
			if (new_w10 != old_w10) {
				words[10] = new_w10;
				for (uint32_t i = 0; i < 20U; i++)
					wr32(entry_reg + i * 4U, words[i]);
				mem_fence();
				wr32(ctrl_reg, (foe_hash << 8) | 3U);
				if (ppe_ram_wait(ctrl_reg)) {
					if (foe_dram_base) {
						uint32_t sh = phys_to_uncached(foe_dram_base + foe_hash * 80U);
						wr32(sh + 40U, words[10]);
					}
					if (restore) {
						sqm_stats->foe_restored++;
					} else {
						sqm_stats->foe_rewrite_ok++;
						sqm_stats->class_rewrites[sqm_class & 7U]++;
						if (wed_sk)
							sqm_stats->wed_qid_skipped += wed_sk;
						if (policy_shaped)
							sqm_stats->policy_flows_shaped++;
						if (meter_override != NPU_SQM_METER_NONE)
							sqm_stats->client_flows_limited++;
					}
					ok = 1;
				} else {
					sqm_stats->foe_rewrite_fail++;
				}
			} else {
				ok = 1;
			}
			if (ok)
				foe_mark[foe_hash] = restore ? 0U : want_mark;
		}
	} else {
		sqm_stats->foe_rewrite_fail++;
	}

	sram_lock_release(sram_lock);
	return ok;
}

static void sqm_restore_all_foe(uint32_t foe_dram_base,
				volatile struct npu_audit_sram_lock *sram_lock,
				const struct npu_sqm_cfg *cfg,
				volatile struct npu_sqm_stats *sqm_stats,
				volatile uint8_t *foe_mark)
{
	for (uint32_t idx = 0; idx < NPU_AUDIT_FOE_MAX; idx++) {
		if (!foe_mark[idx])
			continue;
		sqm_rewrite_foe(idx, foe_dram_base, sram_lock, cfg,
				NPU_SQM_CLASS_BT, 0, 1, NPU_SQM_METER_NONE, 0U,
				sqm_stats, foe_mark);
	}
}

static void sqm_copy_cfg(struct npu_sqm_cfg *dst,
			 const volatile struct npu_sqm_cfg *src)
{
	volatile const uint32_t *s = (volatile const uint32_t *)src;
	uint32_t *d = (uint32_t *)dst;
	for (uint32_t i = 0; i < sizeof(*dst) / 4U; i++)
		d[i] = s[i];
}

static uint32_t run_core4(uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	volatile struct npu_audit_hdr *hdr =
		(volatile struct npu_audit_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HDR);
	volatile struct npu_audit_sram_lock *sram_lock =
		(volatile struct npu_audit_sram_lock *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SRAM_LOCK);
	volatile struct npu_audit_stats *stats =
		(volatile struct npu_audit_stats *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_STATS);
	volatile struct npu_audit_ring_meta *rings =
		(volatile struct npu_audit_ring_meta *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RINGS);
	volatile struct npu_audit_client *clients =
		(volatile struct npu_audit_client *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENTS);
	volatile struct npu_audit_alert *alert_ring =
		(volatile struct npu_audit_alert *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_ALERTS);
	volatile uint16_t *seen_sig =
		(volatile uint16_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SEEN_SIG);
	volatile struct npu_audit_client_set *sets =
		(volatile struct npu_audit_client_set *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENT_SETS);
	volatile struct npu_sqm_cfg *sqm_cfg_shm =
		(volatile struct npu_sqm_cfg *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_CFG);
	volatile struct npu_sqm_stats *sqm_stats =
		(volatile struct npu_sqm_stats *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_STATS);
	volatile struct npu_sqm_flow_pol *sqm_pol =
		(volatile struct npu_sqm_flow_pol *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FLOW_POL);
	volatile uint8_t *sqm_foe_mark =
		(volatile uint8_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FOE_MARK);
	volatile uint32_t *pol_ready =
		(volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_POL_READY);
	volatile struct npu_sqm_client_table *cl_shm =
		(volatile struct npu_sqm_client_table *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_CLIENTS);
	struct c6_ctx c6;

	if (hdr->magic != NPU_AUDIT_MAGIC) {
		zero_mem32((volatile uint32_t *)hdr, sizeof(*hdr) / 4U);
		hdr->magic = NPU_AUDIT_MAGIC;
		hdr->version = NPU_AUDIT_ABI_VERSION;
		hdr->max_sample_pkts = NPU_AUDIT_DEF_MAX_SAMPLE_PKTS;
		hdr->port_scan_thresh = NPU_AUDIT_DEF_PORT_SCAN_THRESH;
		hdr->fanout_thresh = NPU_AUDIT_DEF_FANOUT_THRESH;
		hdr->flow_flood_thresh = NPU_AUDIT_DEF_FLOW_FLOOD_THRESH;
		hdr->window_ms = NPU_AUDIT_DEF_WINDOW_MS;
		rings->l7_capacity = NPU_AUDIT_L7_CAP;
		rings->alert_capacity = NPU_AUDIT_ALERT_CAP;
		rings->client_capacity = NPU_AUDIT_MAX_CLIENTS;
	}

	/* Clear Core 4 private tables */
	zero_mem32((volatile uint32_t *)seen_sig, NPU_AUDIT_FOE_MAX / 2U);
	zero_mem32((volatile uint32_t *)clients,
		   (NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client)) / 4U);
	zero_mem32((volatile uint32_t *)sets,
		   (NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client_set)) / 4U);
	zero_mem32((volatile uint32_t *)sqm_stats, sizeof(*sqm_stats) / 4U);
	/* Clear uninitialized DRAM garbage in sqm_cfg body on fresh boot. */
	if (sqm_cfg_shm->gen > 0x10000000U || (sqm_cfg_shm->gen & 1U)) {
		zero_mem32((volatile uint32_t *)&sqm_cfg_shm->gen,
			   (sizeof(*sqm_cfg_shm) - sizeof(sqm_cfg_shm->meter_lock)) / 4U);
		sqm_cfg_shm->policy_qos_mode = NPU_SQM_POLICY_BYPASS;
	}
	if (cl_shm->gen > 0x10000000U || (cl_shm->gen & 1U) || cl_shm->count > NPU_SQM_CLIENT_CAP) {
		zero_mem32((volatile uint32_t *)cl_shm, sizeof(*cl_shm) / 4U);
	}
	zero_mem32((volatile uint32_t *)sqm_pol,
		   (NPU_SQM_FLOW_POL_CAP * sizeof(struct npu_sqm_flow_pol)) / 4U);
	zero_mem32((volatile uint32_t *)sqm_foe_mark, NPU_AUDIT_FOE_MAX / 4U);
	*pol_ready = NPU_SQM_POL_READY;
	volatile struct npu_ifc_observer *ifc_boxes[NPU_IFC_GROUPS];
	volatile struct npu_ifc_map *ifc_map =
		(volatile struct npu_ifc_map *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_IFC_MAP);
	uint32_t ifc_last_seq[NPU_IFC_GROUPS] = { 0U, 0U };
	uint32_t ifc_last_epoch[NPU_IFC_GROUPS] = { 0U, 0U };
	uint32_t ifc_prev_ms[NPU_IFC_GROUPS] = { 0U, 0U };
	uint64_t ifc_prev_bytes[NPU_IFC_GROUPS] = { 0ULL, 0ULL };
	uint64_t ifc_prev_pkts[NPU_IFC_GROUPS] = { 0ULL, 0ULL };
	uint32_t ifc_map_seq = 0U;
	zero_mem32((volatile uint32_t *)ifc_map, sizeof(*ifc_map) / 4U);
	for (uint32_t g = 0; g < NPU_IFC_GROUPS; g++) {
		ifc_boxes[g] = (volatile struct npu_ifc_observer *)(NPU_AUDIT_SHM_UNCACHED +
							NPU_AUDIT_OFF_IFC + g * NPU_IFC_STRIDE);
		zero_mem32((volatile uint32_t *)ifc_boxes[g], sizeof(*ifc_boxes[g]) / 4U);
		mem_fence();
		ifc_boxes[g]->ready = NPU_IFC_V3;
	}
	sqm_cfg_shm->meter_lock.npu_want = 0U;
	mem_fence();
	sqm_cfg_shm->meter_lock.npu_active = 1U;
	mem_fence();
	rings->client_count = 0;

	/* Optional arg overrides: bits[7:0] port_scan_thresh, bits[15:8] fanout_thresh */
	if (arg & 0xffU)
		hdr->port_scan_thresh = arg & 0xffU;
	if ((arg >> 8) & 0xffU)
		hdr->fanout_thresh = (arg >> 8) & 0xffU;

	hdr->core4_state = NPU_AUDIT_STATE_INIT;
	hdr->core4_error = 0;

	uint32_t tb_base = rd32(PPE1_BASE + PPE_TB_BASE_OFF);
	if (tb_base < 0x80000000U + NPU_AUDIT_FOE_SRAM_MAX * 80U) {
		hdr->core4_error = 1;
		hdr->core4_state = NPU_AUDIT_STATE_ERROR;
		mem_fence();
		return 0xdead0041U;
	}
	uint32_t foe_dram_base = tb_base - NPU_AUDIT_FOE_SRAM_MAX * 80U;
	uint32_t foe_uncached = phys_to_uncached(foe_dram_base);
	stats->foe_tb_base = foe_dram_base;
	c6_init(&c6);

	uint32_t prev_cyc = rd_mcycle();
	uint32_t rem_cyc = 0;
	uint32_t ts_ms = 0;
	uint32_t last_mib_ms = 0;
	uint32_t last_sqm_ms = 0;
	uint32_t cursor = 0;
	uint32_t scans = 0;
	uint32_t sqm_hold_windows = 0;
	uint32_t sqm_last_gen = 0;
	uint32_t sqm_was_active = 0;
	uint32_t sqm_game_flows = 0;
	uint32_t sqm_game_last_ms = 0;
	uint32_t sqm_class_acc[NPU_SQM_CLASS_COUNT];
	for (uint32_t i = 0; i < NPU_SQM_CLASS_COUNT; i++)
		sqm_class_acc[i] = 0U;
	uint32_t prev_wan_rx = 0, prev_wan_tx = 0;
	uint32_t wan_rx_kbps = 0, wan_tx_kbps = 0;
	struct npu_sqm_cfg sqm_cfg;
	zero_mem32((volatile uint32_t *)&sqm_cfg, sizeof(sqm_cfg) / 4U);
	struct npu_sqm_client_table cl_cfg;
	zero_mem32((volatile uint32_t *)&cl_cfg, sizeof(cl_cfg) / 4U);
	uint32_t cl_last_gen = 0U;
	uint32_t cl_active_mask = 0U;
	uint32_t cl_need_prog = 1U;

	uint32_t acc_bound = 0, acc_v4 = 0, acc_v6 = 0, acc_dpi = 0;

	hdr->core4_state = NPU_AUDIT_STATE_RUNNING;
	mem_fence();

	while (slot->cmd != NPU_AUX_CMD_STOP) {
		uint32_t now_cyc = rd_mcycle();
		uint32_t delta = now_cyc - prev_cyc;
		prev_cyc = now_cyc;
		rem_cyc += delta;
		while (rem_cyc >= NPU_CYCLES_PER_MS) {
			rem_cyc -= NPU_CYCLES_PER_MS;
			ts_ms++;
		}

		uint32_t win_ms = hdr->window_ms;
		if (win_ms < 500U || win_ms > 60000U)
			win_ms = NPU_AUDIT_DEF_WINDOW_MS;

		/* Incremental scan: 256 FOE entries per tick from coherent DRAM */
		uint32_t end = cursor + 256U;
		for (uint32_t idx = cursor; idx < end; idx++) {
			uint32_t ea = foe_uncached + idx * 80U;
			uint32_t ib1 = rd32(ea);
			uint32_t state = (ib1 >> 28) & 3U;
			if (state != 2U) {
				seen_sig[idx] = 0;
				if (sqm_foe_mark[idx])
					sqm_foe_mark[idx] = 0;
				continue;
			}
			acc_bound++;
			uint32_t ptype = (ib1 >> 25) & 7U;
			uint32_t data = rd32(ea + 40U);
			if (data & AIROHA_FOE_DPI_BIT)
				acc_dpi++;

			if (ptype == 0U || ptype == 1U || ptype == 3U) {
				acc_v4++;
				uint32_t sip = rd32(ea + 4U);
				uint32_t dip = rd32(ea + 8U);
				uint32_t ports = rd32(ea + 12U);
				uint16_t dport = (uint16_t)(ports & 0xffffU);
				uint16_t sport = (uint16_t)(ports >> 16);

				/* Dual-core SQM enforcement (no FE IFC required).
				 * Policy-route safety is enforced inside sqm_compute_word10(). */
				if (sqm_cfg.enabled) {
					uint8_t proto = (ptype == 1U || ptype == 2U) ? 17U : 6U;
					uint8_t cls = sqm_port_baseline_class(sport, dport, proto);
					uint8_t pflags = 0U;
					uint32_t retires = sqm_stats->policy_retires;
					int is_pol = sqm_pol_lookup(sqm_pol, sip, sport, dip, dport,
								    proto, ts_ms, &cls, &pflags,
								    &retires);
					sqm_stats->policy_retires = retires;
					if (cls == NPU_SQM_CLASS_GAME) {
						sqm_game_flows++;
						sqm_game_last_ms = ts_ms ? ts_ms : 1U;
					}
					sqm_class_acc[cls & 7U]++;
					uint8_t want_mark = (uint8_t)(0x08U | (cls & 7U));
					uint32_t cl_slot = 0U, cl_dir = 0U, cl_meter = NPU_SQM_METER_NONE;
					if (cl_cfg.count > 0U && ptype <= 1U) {
						uint32_t new_dip = rd32(ea + 24U);
						if (sqm_client_lookup(&cl_cfg, sip, dip, new_dip,
								      &cl_slot, &cl_dir, &cl_meter)) {
							want_mark = (uint8_t)(0x80U | ((cl_dir & 1U) << 5) | (cl_slot & 0x1fU));
						}
					}
					if (sqm_foe_mark[idx] != want_mark) {
						sqm_rewrite_foe(idx, foe_dram_base, sram_lock,
								&sqm_cfg, cls, is_pol >= 0, 0,
								cl_meter, want_mark,
								sqm_stats, sqm_foe_mark);
					}
				}

				/* Track private LAN client sources (10/8, 172.16/12, 192.168/16) */
				uint32_t b0 = sip >> 24;
				uint32_t b1 = (sip >> 16) & 0xffU;
				int is_lan = (b0 == 10U) ||
					     (b0 == 192U && b1 == 168U) ||
					     (b0 == 172U && b1 >= 16U && b1 <= 31U);
				if (!is_lan)
					continue;

				int cidx = find_or_alloc_client(clients, sets, rings,
								sip, ts_ms);
				clients[cidx].last_seen_ms = ts_ms;
				sets[cidx].active_acc++;

				/* Slide window if expired */
				if ((uint32_t)(ts_ms - clients[cidx].window_start_ms) >= win_ms) {
					clients[cidx].window_start_ms = ts_ms;
					clients[cidx].new_flows_win = 0;
					clients[cidx].uniq_dports = 0;
					clients[cidx].uniq_dips = 0;
				}

				uint16_t sig = (uint16_t)(((sip ^ dip ^
							    ((uint32_t)sport << 1) ^ dport) & 0xffffU) | 1U);
				if (seen_sig[idx] != sig) {
					seen_sig[idx] = sig;
					clients[cidx].new_flows_win++;
					if (ptype == 0U || ptype == 3U)
						add_unique_u16(sets[cidx].dports,
							       &clients[cidx].uniq_dports,
							       dport);
					add_unique_u32(sets[cidx].dips,
						       &clients[cidx].uniq_dips,
						       dip);
					sets[cidx].sample_dip = dip;
					sets[cidx].sample_dport = dport;
				}
			} else if (ptype == 4U || ptype == 5U || ptype == 7U) {
				acc_v6++;
			}
		}

		/* Core 4 owns the former Core 6 OAF/watchlist/risk workload.
		 * Run it after every 256-entry FOE scan batch.
		 */
		c6_step(&c6, ts_ms);

		cursor = end;
		if (cursor >= NPU_AUDIT_FOE_MAX) {
			cursor = 0;
			scans++;

			stats->foe_bound_total = acc_bound;
			stats->foe_v4_bound = acc_v4;
			stats->foe_v6_bound = acc_v6;
			stats->foe_dpi_marked = acc_dpi;

			uint32_t ps_th = hdr->port_scan_thresh;
			uint32_t fo_th = hdr->fanout_thresh;
			uint32_t fl_th = hdr->flow_flood_thresh;
			if (!ps_th) ps_th = NPU_AUDIT_DEF_PORT_SCAN_THRESH;
			if (!fo_th) fo_th = NPU_AUDIT_DEF_FANOUT_THRESH;
			if (!fl_th) fl_th = NPU_AUDIT_DEF_FLOW_FLOOD_THRESH;

			uint32_t ccount = rings->client_count;
			if (ccount > NPU_AUDIT_MAX_CLIENTS)
				ccount = NPU_AUDIT_MAX_CLIENTS;

			uint32_t live_clients = 0;
			for (uint32_t i = 0; i < ccount; i++) {
				uint32_t af = sets[i].active_acc;
				clients[i].active_flows = af;
				sets[i].active_acc = 0;
				if (af > 0U || (uint32_t)(ts_ms - clients[i].last_seen_ms) < win_ms)
					live_clients++;

				if (clients[i].uniq_dports >= ps_th &&
				    (clients[i].cooldown_ms[0] == 0U ||
				     (uint32_t)(ts_ms - clients[i].cooldown_ms[0]) >= NPU_AUDIT_DEF_COOLDOWN_MS)) {
					clients[i].cooldown_ms[0] = ts_ms ? ts_ms : 1U;
					clients[i].alert_mask |= (1U << NPU_AUDIT_ALERT_PORT_SCAN);
					emit_alert(rings, alert_ring, stats, ts_ms,
						   NPU_AUDIT_ALERT_PORT_SCAN,
						   clients[i].ip_hbo,
						   clients[i].uniq_dports, ps_th,
						   sets[i].sample_dip, sets[i].sample_dport, af);
				}
				if (clients[i].uniq_dips >= fo_th &&
				    (clients[i].cooldown_ms[1] == 0U ||
				     (uint32_t)(ts_ms - clients[i].cooldown_ms[1]) >= NPU_AUDIT_DEF_COOLDOWN_MS)) {
					clients[i].cooldown_ms[1] = ts_ms ? ts_ms : 1U;
					clients[i].alert_mask |= (1U << NPU_AUDIT_ALERT_HIGH_FANOUT);
					emit_alert(rings, alert_ring, stats, ts_ms,
						   NPU_AUDIT_ALERT_HIGH_FANOUT,
						   clients[i].ip_hbo,
						   clients[i].uniq_dips, fo_th,
						   sets[i].sample_dip, sets[i].sample_dport, af);
				}
				if (af >= fl_th &&
				    (clients[i].cooldown_ms[2] == 0U ||
				     (uint32_t)(ts_ms - clients[i].cooldown_ms[2]) >= NPU_AUDIT_DEF_COOLDOWN_MS)) {
					clients[i].cooldown_ms[2] = ts_ms ? ts_ms : 1U;
					clients[i].alert_mask |= (1U << NPU_AUDIT_ALERT_FLOW_FLOOD);
					emit_alert(rings, alert_ring, stats, ts_ms,
						   NPU_AUDIT_ALERT_FLOW_FLOOD,
						   clients[i].ip_hbo,
						   af, fl_th,
						   sets[i].sample_dip, sets[i].sample_dport, af);
				}
			}

			stats->active_clients = live_clients;
			rings->client_generation++;
			hdr->core4_scans = scans;
			hdr->core4_heartbeat = ts_ms;

			acc_bound = 0;
			acc_v4 = 0;
			acc_v6 = 0;
			acc_dpi = 0;
			mem_fence();
		}

		if ((uint32_t)(ts_ms - last_mib_ms) >= 200U) {
			uint32_t dt_ms = ts_ms - last_mib_ms;
			sample_gdm_mib(stats);
			if (dt_ms > 0U) {
				uint32_t wg = (sqm_cfg.wan_gdm_idx >= 1U && sqm_cfg.wan_gdm_idx <= 4U) ?
					      (sqm_cfg.wan_gdm_idx - 1U) : 0U;
				uint32_t rx_d = stats->gdm_rx_bytes[wg] - prev_wan_rx;
				uint32_t tx_d = stats->gdm_tx_bytes[wg] - prev_wan_tx;
				prev_wan_rx = stats->gdm_rx_bytes[wg];
				prev_wan_tx = stats->gdm_tx_bytes[wg];
				wan_rx_kbps = (rx_d / dt_ms) * 8U;
				wan_tx_kbps = (tx_d / dt_ms) * 8U;
			}
			last_mib_ms = ts_ms;
			mem_fence();
		}

		if ((uint32_t)(ts_ms - last_sqm_ms) >= 250U) {
			last_sqm_ms = ts_ms;
			uint32_t g = sqm_cfg_shm->gen;
			if (!(g & 1U) && g != sqm_last_gen) {
				struct npu_sqm_cfg next_cfg;
				sqm_copy_cfg(&next_cfg, sqm_cfg_shm);
				if (sqm_cfg_shm->gen == g) {
					for (uint32_t ci = 0; ci < sizeof(sqm_cfg) / 4U; ci++)
						((uint32_t *)&sqm_cfg)[ci] = ((uint32_t *)&next_cfg)[ci];
					sqm_last_gen = g;
					sqm_stats->active_gen = g;
				}
			}

			uint32_t cg = cl_shm->gen;
			if (!(cg & 1U) && cg != cl_last_gen) {
				struct npu_sqm_client_table next_cl;
				volatile const uint32_t *cs = (volatile const uint32_t *)cl_shm;
				uint32_t *cd = (uint32_t *)&next_cl;
				for (uint32_t ci = 0; ci < sizeof(next_cl) / 4U; ci++)
					cd[ci] = cs[ci];
				if (cl_shm->gen == cg && next_cl.count <= NPU_SQM_CLIENT_CAP) {
					uint32_t *dst = (uint32_t *)&cl_cfg;
					for (uint32_t ci = 0; ci < sizeof(cl_cfg) / 4U; ci++)
						dst[ci] = cd[ci];
					cl_last_gen = cg;
					cl_need_prog = 1U;
				}
			}

			if (sqm_cfg.enabled) {
				uint32_t hold_ms = sqm_cfg.game_hold_ms ? sqm_cfg.game_hold_ms : 3000U;
				uint32_t game_active = (sqm_game_flows > 0U ||
							(sqm_game_last_ms &&
							 (uint32_t)(ts_ms - sqm_game_last_ms) < hold_ms)) ? 1U : 0U;
				uint32_t dl_bulk = 0U, dl_bt = 0U, ul_bulk = 0U, ul_bt = 0U;
				uint32_t mode = 0U, reason = 0U;
				uint32_t lmgr_q0 = rd32(QDMA0_BASE + QDMA_LMGR_FREE_OFF) & 0xffffU;
				uint32_t lmgr_q1 = rd32(QDMA1_BASE + QDMA_LMGR_FREE_OFF) & 0xffffU;
				sqm_eval_dynamic_rates(&sqm_cfg, game_active,
						       wan_rx_kbps, wan_tx_kbps,
						       lmgr_q0, lmgr_q1, ts_ms,
						       &sqm_hold_windows,
						       &dl_bulk, &dl_bt, &ul_bulk, &ul_bt,
						       &mode, &reason);
				uint32_t bkt = sqm_cfg.bucket_kib ? sqm_cfg.bucket_kib : 128U;
				if (!sqm_was_active || mode != sqm_stats->mode_state ||
				    dl_bulk != sqm_stats->qdma0_bulk_kbps ||
				    ul_bulk != sqm_stats->ul_bulk_kbps) {
					sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_DL_BULK, dl_bulk, bkt,
						       &sqm_cfg_shm->meter_lock, sqm_stats);
					sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_DL_BT, dl_bt, bkt,
						       &sqm_cfg_shm->meter_lock, sqm_stats);
					sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_DL_CEIL, 0U, 0U,
						       &sqm_cfg_shm->meter_lock, sqm_stats);
					sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_DL_POLICY_Q3, 0U, 0U,
						       &sqm_cfg_shm->meter_lock, sqm_stats);
					if (sqm_cfg.wed_ch8_kbps)
						sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_WED_CH8,
							       sqm_cfg.wed_ch8_kbps, 32U,
							       &sqm_cfg_shm->meter_lock, sqm_stats);
					else
						sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_WED_CH8, 0U, 0U,
							       &sqm_cfg_shm->meter_lock, sqm_stats);
					sqm_prog_meter(QDMA1_BASE, NPU_SQM_METER_UL_BULK, ul_bulk, bkt,
						       &sqm_cfg_shm->meter_lock, sqm_stats);
					sqm_prog_meter(QDMA1_BASE, NPU_SQM_METER_UL_BT, ul_bt, bkt,
						       &sqm_cfg_shm->meter_lock, sqm_stats);
					sqm_stats->qdma0_bulk_kbps = dl_bulk;
					sqm_stats->qdma0_bt_kbps = dl_bt;
					sqm_stats->ul_bulk_kbps = ul_bulk;
					sqm_stats->ul_bt_kbps = ul_bt;
					sqm_stats->dl_bucket_kib = bkt;
					sqm_stats->ul_bucket_kib = bkt;
					sqm_stats->last_adjust_ms = ts_ms;
					sqm_stats->last_adjust_reason = reason;
					sqm_stats->adjust_count++;
				}
				if (cl_need_prog || !sqm_was_active) {
					uint32_t next_mask = 0U;
					for (uint32_t i = 0; i < NPU_SQM_CLIENT_CAP; i++) {
						int in_cnt = (i < cl_cfg.count);
						int active = (in_cnt &&
							      (cl_cfg.rules[i].flags & NPU_SQM_CLIENT_FLAG_EN) &&
							      cl_cfg.rules[i].ip &&
							      (cl_cfg.rules[i].ul_kbps > 0U || cl_cfg.rules[i].dl_kbps > 0U));
						if (active) {
							sqm_prog_client_slot(i, &cl_cfg.rules[i], bkt,
									     &sqm_cfg_shm->meter_lock, sqm_stats);
							next_mask |= (1U << i);
						} else if (cl_active_mask & (1U << i)) {
							sqm_prog_client_slot(i, (const struct npu_sqm_client_rule *)0,
									     0U, &sqm_cfg_shm->meter_lock, sqm_stats);
						}
					}
					cl_active_mask = next_mask;
					cl_shm->active_mask = cl_active_mask;
					cl_need_prog = 0U;
				}
				sqm_stats->active = 1U;
				sqm_stats->sqm_sram_active = 1U;
				sqm_stats->game_active = game_active;
				sqm_stats->game_flows = sqm_game_flows;
				sqm_stats->wifi_download_gen =
					(!game_active && !sqm_stats->meter_pending &&
					 mode == NPU_SQM_MODE_IDLE &&
					 sqm_stats->active_gen == sqm_last_gen) ?
					sqm_last_gen : 0U;
				sqm_stats->game_last_ms = sqm_game_last_ms;
				sqm_stats->mode_state = mode;
				sqm_stats->wan_rx_kbps = wan_rx_kbps;
				sqm_stats->wan_tx_kbps = wan_tx_kbps;
				sqm_stats->lmgr_free_q0 = lmgr_q0;
				sqm_stats->lmgr_free_q1 = lmgr_q1;
				for (uint32_t c = 0; c < NPU_SQM_CLASS_COUNT; c++) {
					sqm_stats->class_flows[c] = sqm_class_acc[c];
					sqm_class_acc[c] = 0U;
				}
				sqm_game_flows = 0U;
				sqm_was_active = 1U;
				if (sqm_cfg.ifc_auto && !sqm_cfg.auto_demote_en) {
					int pressure = (mode == NPU_SQM_MODE_CONGESTION ||
							mode == NPU_SQM_MODE_GAME ||
							mode == NPU_SQM_MODE_RTT);
					for (uint32_t g = 0; g < NPU_IFC_GROUPS; g++)
						ifc_step_group(ifc_boxes[g], &ifc_last_seq[g],
							       &ifc_last_epoch[g], &ifc_prev_ms[g],
							       &ifc_prev_bytes[g], &ifc_prev_pkts[g],
							       sqm_last_gen, pressure);
					ifc_map_seq += 2U;
					if (!ifc_map_seq) ifc_map_seq = 2U;
					ifc_map->seq = ifc_map_seq - 1U;
					mem_fence();
					ifc_map->magic = NPU_IFC_MAP_MAGIC;
					ifc_map->gen = sqm_last_gen;
					ifc_map->pressure = pressure ? 1U : 0U;
					mem_fence();
					ifc_map->seq = ifc_map_seq;
				} else {
					ifc_map->magic = 0U;
					ifc_map->pressure = 0U;
				}
			} else if (sqm_was_active) {
				sqm_disable_client_meters(cl_active_mask, &sqm_cfg_shm->meter_lock, sqm_stats);
				cl_active_mask = 0U;
				cl_shm->active_mask = 0U;
				sqm_disable_all_meters(&sqm_cfg_shm->meter_lock, sqm_stats);
				sqm_restore_all_foe(foe_dram_base, sram_lock, &sqm_cfg,
						    sqm_stats, sqm_foe_mark);
				sqm_stats->active = 0U;
				sqm_stats->sqm_sram_active = 0U;
				sqm_stats->game_active = 0U;
				sqm_stats->mode_state = NPU_SQM_MODE_IDLE;
				sqm_stats->last_adjust_reason = NPU_SQM_REASON_DISABLED;
				sqm_was_active = 0U;
			}
			mem_fence();
		}
	}

	if (sqm_was_active) {
		sqm_disable_client_meters(cl_active_mask, &sqm_cfg_shm->meter_lock, sqm_stats);
		cl_active_mask = 0U;
		cl_shm->active_mask = 0U;
		sqm_disable_all_meters(&sqm_cfg_shm->meter_lock, sqm_stats);
		sqm_restore_all_foe(foe_dram_base, sram_lock, &sqm_cfg,
				    sqm_stats, sqm_foe_mark);
	}
	*pol_ready = 0U;
	sqm_cfg_shm->meter_lock.npu_want = 0U;
	sqm_cfg_shm->meter_lock.npu_active = 0U;
	sqm_stats->active = 0U;
	sqm_stats->sqm_sram_active = 0U;
	sample_gdm_mib(stats);
	c6_stop(&c6);
	hdr->core4_scans = scans;
	hdr->core4_heartbeat = ts_ms;
	hdr->core4_state = NPU_AUDIT_STATE_STOPPED;
	mem_fence();
	return scans;
}

/* ---------- Core 4 merged engine: OAF/watchlist/risk helpers ---------- */

#endif

static int c6_domain_equal(const char *a, const volatile char *b, uint32_t n)
{
	for (uint32_t i = 0; i < n; i++) {
		uint8_t x = ascii_lower((uint8_t)a[i]);
		uint8_t y = ascii_lower((uint8_t)b[i]);
		if (x != y) return 0;
	}
	return 1;
}

static int c6_rule_match(const struct npu_audit_rule *r,
			 const struct npu_audit_l7_event *ev)
{
	if (!r->enabled) return 0;
	if (r->type == NPU_AUDIT_RULE_DST_IP)
		return ev->ip_ver == 4U && ((ev->dst_ip[0] & r->mask) == (r->ip & r->mask));
	if (r->type == NPU_AUDIT_RULE_DST_PORT)
		return ev->dst_port == (uint16_t)r->port;
	uint32_t hlen = ev->host_len;
	if (hlen > sizeof(ev->host)) hlen = sizeof(ev->host);
	uint32_t plen = 0; while (plen < sizeof(r->domain) && r->domain[plen]) plen++;
	uint32_t start = 0;
	if (r->type == NPU_AUDIT_RULE_DOMAIN_SUFFIX) {
		if (plen >= 2U && r->domain[0] == '*' && r->domain[1] == '.') start = 2U;
		else if (plen && r->domain[0] == '.') start = 1U;
	}
	if (plen == start || !hlen) return 0;
	if (r->type == NPU_AUDIT_RULE_DOMAIN_EXACT)
		return plen - start == hlen && c6_domain_equal(ev->host, r->domain + start, hlen);
	if (r->type == NPU_AUDIT_RULE_DOMAIN_SUFFIX) {
		if (plen <= start || hlen < plen - start) return 0;
		uint32_t slen = plen - start;
		if (c6_domain_equal(ev->host + hlen - slen, r->domain + start, slen))
			return hlen == slen || ev->host[hlen - slen - 1U] == '.';
	}
	return 0;
}

static int oaf_wildcard(const char *host, uint32_t host_len,
			const volatile char *pattern, uint32_t pattern_len)
{
	uint32_t hpos = 0, ppos = 0, retry = 0, star = 0;
	while (hpos < host_len) {
		if (ppos < pattern_len && pattern[ppos] == '*') {
			star = ++ppos;
			retry = hpos;
		} else if (ppos < pattern_len &&
			   ascii_lower(host[hpos]) == ascii_lower(pattern[ppos])) {
			hpos++;
			ppos++;
		} else if (star) {
			hpos = ++retry;
			ppos = star;
		} else {
			return 0;
		}
	}
	while (ppos < pattern_len && pattern[ppos] == '*') ppos++;
	return ppos == pattern_len;
}

static int oaf_ports(uint16_t port, uint16_t minimum, uint16_t maximum)
{
	return !minimum || (port >= minimum && port <= maximum);
}

static int oaf_url_match(const struct npu_audit_http_target *target,
			 const volatile char *pattern, uint32_t length)
{
	if (!target || !length || target->len > sizeof(target->text) || length > target->len) return 0;
	for (uint32_t offset = 0; offset <= target->len - length; offset++) {
		uint32_t byte = 0;
		while (byte < length && target->text[offset + byte] == pattern[byte]) byte++;
		if (byte == length) return 1;
	}
	return 0;
}

static uint16_t oaf_classify(const struct npu_oaf_db_hdr *db, const volatile uint8_t *base,
			     const struct npu_audit_l7_event *event, const struct npu_audit_http_target *target)
{
	const volatile struct npu_oaf_rule *rules = (const volatile void *)(base + db->rules_off);
	uint32_t host_len = event->host_len;
	if (host_len > sizeof(event->host) || event->l7_type == NPU_AUDIT_L7_QUIC_INIT)
		host_len = 0;
	for (uint32_t index = 0; index < host_len; index++) {
		if (event->host[index] == ':') {
			host_len = index;
			break;
		}
	}
	if (host_len && event->host[host_len - 1U] == '.') host_len--;
	uint32_t payload_len = (event->flags & NPU_AUDIT_L7_FLAG_PLEN_MASK) >> NPU_AUDIT_L7_FLAG_PLEN_SHIFT;
	if (payload_len > sizeof(event->payload_head)) payload_len = 0;
	uint16_t fallback = NPU_OAF_UNCLASSIFIED, best = NPU_OAF_UNCLASSIFIED;
	uint32_t specificity = 0;
	for (uint32_t index = 0; index < db->rule_count; index++) {
		const volatile struct npu_oaf_rule *rule = &rules[index];
		uint16_t app_idx = rule->app_idx;
		uint32_t kind = rule->match_kind, proto = rule->proto;
		if (app_idx >= db->app_count) continue;
		uint16_t sport = rule->sport_min, dport = rule->dport_min;
		uint32_t sig_count = rule->sig_count;
		if (proto && proto != event->proto_l4 &&
		    !(kind != NPU_OAF_PORT_SIG && proto == 6U &&
		      event->l7_type == NPU_AUDIT_L7_QUIC_SNI && !sport && !dport && !sig_count))
			continue;
		if (!oaf_ports(event->src_port, sport, rule->sport_max) ||
		    !oaf_ports(event->dst_port, dport, rule->dport_max) || sig_count > sizeof(rule->sig_off))
			continue;
		uint32_t sig = 0;
		for (; sig < sig_count; sig++) {
			uint32_t offset = rule->sig_off[sig];
			if (offset >= payload_len || event->payload_head[offset] != rule->sig_val[sig]) break;
		}
		if (sig != sig_count) continue;
		if (kind == NPU_OAF_PORT_SIG) {
			if (fallback == NPU_OAF_UNCLASSIFIED && payload_len) {
				fallback = app_idx;
				if (!host_len && !target) break;
			}
			continue;
		}
		uint32_t len = rule->str_len, off = rule->str_off, url_len = rule->url_len;
		if (len > sizeof(event->host) || off > db->strings_size || len + url_len > db->strings_size - off)
			continue;
		const volatile char *pattern = (const volatile char *)(base + db->strings_off + off);
		uint32_t bonus = 0;
		if (kind == NPU_OAF_HTTP_URL || kind == NPU_OAF_HTTP_URL_SUFFIX || kind == NPU_OAF_HTTP_URL_WILDCARD) {
			if (event->l7_type != NPU_AUDIT_L7_HTTP_HOST || !oaf_url_match(target, pattern + len, url_len)) continue;
			if (kind == NPU_OAF_HTTP_URL) {
				if (specificity < 2U) { best = app_idx; specificity = 2U; }
				continue;
			}
			bonus = sizeof(event->host) + 2U;
			kind = kind == NPU_OAF_HTTP_URL_SUFFIX ? NPU_OAF_DOMAIN_SUFFIX : NPU_OAF_DOMAIN_WILDCARD;
		}
		if (!host_len || !len) continue;
		if (kind == NPU_OAF_DOMAIN_SUFFIX && len <= host_len && len + 2U + bonus > specificity &&
		    (len == host_len || event->host[host_len - len - 1U] == '.') &&
		    c6_domain_equal(event->host + host_len - len, pattern, len)) {
			best = app_idx;
			specificity = len + 2U + bonus;
			if (len == host_len && (!target || bonus)) break;
		} else if (kind == NPU_OAF_DOMAIN_WILDCARD && 1U + bonus > specificity &&
			   oaf_wildcard(event->host, host_len, pattern, len)) {
			best = app_idx;
			specificity = 1U + bonus;
		}
	}
	return best != NPU_OAF_UNCLASSIFIED ? best : fallback;
}

static uint32_t c6_severity_points(uint32_t sev)
{
	if (sev == NPU_AUDIT_RULE_SEV_HIGH) return 40U;
	if (sev == NPU_AUDIT_RULE_SEV_MED) return 25U;
	return 10U;
}

static void c6_decay_client(volatile struct npu_audit_risk *risk, uint32_t client, uint32_t now)
{
	uint32_t elapsed = (uint32_t)(now - risk->last_ms[client]) / 1000U;
	if (!elapsed) return;
	uint32_t score = risk->score[client];
	risk->score[client] = (uint8_t)(score > elapsed ? score - elapsed : 0U);
	risk->last_ms[client] += elapsed * 1000U;
}

static void c6_add_risk(volatile struct npu_audit_risk *risk, uint32_t c,
				uint32_t points, uint32_t kind, uint32_t now)
{
	if (c >= NPU_AUDIT_MAX_CLIENTS) return;
	c6_decay_client(risk, c, now);
	uint32_t s = risk->score[c] + points; risk->score[c] = (uint8_t)(s > 100U ? 100U : s);
	if (kind == 1U && risk->port_scan[c] != 65535U) risk->port_scan[c]++;
	if (kind == 2U && risk->high_fanout[c] != 65535U) risk->high_fanout[c]++;
	if (kind == 3U && risk->flow_flood[c] != 65535U) risk->flow_flood[c]++;
}

static void c6_decay(volatile struct npu_audit_risk *risk, uint32_t count, uint32_t now)
{
	if (count > NPU_AUDIT_MAX_CLIENTS) count = NPU_AUDIT_MAX_CLIENTS;
	for (uint32_t i = 0; i < count; i++) {
		c6_decay_client(risk, i, now);
	}
}

#ifndef NPU_AUDIT_HOST_TEST
#define OAF_COUNTS ((volatile struct npu_oaf_app_count *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_OAF_APP_COUNTS))

static void oaf_add_bytes(volatile uint32_t *low, volatile uint32_t *high, uint32_t bytes)
{
	uint32_t previous = *low;
	*low = previous + bytes;
	if (previous + bytes < previous) (*high)++;
}

static void oaf_count(volatile struct npu_audit_oaf_telem *telem,
		      const struct npu_audit_l7_event *event, uint16_t app, uint16_t cat)
{
	if (app != NPU_OAF_UNCLASSIFIED) {
		telem->classified_events++;
		telem->cat_hits[cat]++;
		oaf_add_bytes(&telem->cat_bytes_lo[cat], &telem->cat_bytes_hi[cat], event->pkt_len);
		volatile struct npu_oaf_app_count *count = &OAF_COUNTS[app];
		oaf_add_bytes(&count->bytes_lo, &count->bytes_hi, event->pkt_len);
		if (count->hits != 0xffffffffU) count->hits++;
		volatile struct npu_oaf_top_app *candidate = &telem->top_apps[0];
		for (uint32_t index = 0; index < NPU_OAF_TOP_CAP; index++) {
			volatile struct npu_oaf_top_app *top = &telem->top_apps[index];
			if (!top->hits || top->app_idx == app) {
				candidate = top;
				break;
			}
			if (top->hits < candidate->hits) candidate = top;
		}
		if (candidate->app_idx == app || candidate->hits < count->hits) {
			candidate->app_idx = app;
			candidate->cat_idx = cat;
			candidate->hits = count->hits;
			candidate->bytes_lo = count->bytes_lo;
			candidate->bytes_hi = count->bytes_hi;
		}
	} else {
		telem->unclassified_events++;
	}
	if (event->ip_ver != 4U) return;
	uint32_t ip = event->src_ip[0];
	for (uint32_t index = 0; index < NPU_OAF_EDGE_CAP; index++) {
		volatile struct npu_oaf_edge *edge = &telem->sankey_edges[index];
		if (!edge->hits || (edge->client_ip == ip && edge->app_idx == app)) {
			if (!edge->hits) telem->edge_count++;
			edge->client_ip = ip;
			edge->app_idx = app;
			edge->cat_idx = cat;
			if (edge->hits != 0xffffffffU) edge->hits++;
			uint32_t bytes = edge->bytes_lo;
			edge->bytes_lo = bytes > 0xffffffffU - event->pkt_len ? 0xffffffffU : bytes + event->pkt_len;
			break;
		}
	}
}

static void oaf_reset(volatile struct npu_audit_oaf_telem *telem,
		      volatile struct npu_audit_event_class *classes, uint32_t generation)
{
	telem->seq++;
	mem_fence();
	zero_mem32((volatile uint32_t *)telem, (sizeof(*telem) - sizeof(telem->seq)) / 4U);
	zero_mem32((volatile uint32_t *)OAF_COUNTS, NPU_OAF_MAX_APPS * sizeof(*OAF_COUNTS) / 4U);
	for (uint32_t index = 0; index < NPU_AUDIT_L7_CAP; index++) {
		classes[index].event_seq = 0;
		classes[index].app_idx = NPU_OAF_UNCLASSIFIED;
		classes[index].cat_idx = NPU_OAF_UNCLASSIFIED;
	}
	telem->active_oaf_gen = generation;
	mem_fence();
	telem->seq++;
}

static int c6_copy_event(const volatile struct npu_audit_l7_event *source,
			 struct npu_audit_l7_event *event, uint32_t cursor)
{
	for (uint32_t byte = 0; byte < sizeof(*event); byte++)
		((uint8_t *)event)[byte] = ((const volatile uint8_t *)source)[byte];
	mem_fence();
	return event->seq == cursor + 1U && source->seq == event->seq;
}

static void c6_init(struct c6_ctx *ctx)
{
	volatile struct npu_audit_hdr *hdr =
		(volatile struct npu_audit_hdr *)(NPU_AUDIT_SHM_UNCACHED +
						 NPU_AUDIT_OFF_HDR);

	ctx->hdr = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CORE6_HDR);
	ctx->rings = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RINGS);
	ctx->clients = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENTS);
	ctx->traffic = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENT_TRAFFIC);
	ctx->ports = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENT_PORTS);
	ctx->acct_hdr = (const volatile void *)NPU_AUDIT_FLOW_REC_UNCACHED;
	ctx->acct_recs = (const volatile void *)(NPU_AUDIT_FLOW_REC_UNCACHED + sizeof(struct npu_audit_flow_rec_hdr));
	ctx->acct_seq = 0;
	zero_mem32((volatile uint32_t *)ctx->traffic, NPU_AUDIT_MAX_CLIENTS * sizeof(*ctx->traffic) / 4U);
	zero_mem32((volatile uint32_t *)ctx->ports, NPU_AUDIT_MAX_CLIENTS * NPU_AUDIT_PORTS_PER_CLIENT * sizeof(*ctx->ports) / 4U);
	ctx->alerts = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_ALERTS);
	ctx->events = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_L7_EVENTS);
	ctx->rules = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RULES);
	ctx->hits = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RULE_HITS);
	ctx->risk = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RISK);
	ctx->db = (const volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_OAF_DB);
	ctx->classes = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_EVENT_CLASS);
	ctx->telem = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_OAF_TELEM);
	ctx->targets = (const volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HTTP_TARGETS);
	ctx->l7_cursor = ctx->hdr->l7_cursor;
	ctx->alert_cursor = ctx->hdr->alert_cursor;
	ctx->oaf_cursor = ctx->l7_cursor;
	ctx->active_gen = 0;
	ctx->valid_layout = 0;
	for (uint32_t client = 0; client < NPU_AUDIT_MAX_CLIENTS; client++)
		ctx->client_ips[client] = ctx->clients[client].ip_hbo;

	if (hdr->magic != NPU_AUDIT_MAGIC ||
	    hdr->version != NPU_AUDIT_ABI_VERSION) {
		ctx->hdr->core6_error = 1;
		ctx->hdr->core6_state = NPU_AUDIT_STATE_ERROR;
		mem_fence();
		return;
	}

	ctx->hdr->core6_error = 0;
	ctx->rings->rule_hit_capacity = NPU_AUDIT_RULE_HIT_CAP;
	ctx->telem->seq = (ctx->telem->seq + 1U) & ~1U;
	oaf_reset(ctx->telem, ctx->classes, 0);
	ctx->hdr->last_decay_ms = 0;
	ctx->hdr->core6_state = NPU_AUDIT_STATE_RUNNING;
	mem_fence();
}

static int c6_acct_client_index(void *ctx_ptr, uint32_t ip_hbo, uint32_t now_ms)
{
	struct c6_ctx *ctx = ctx_ptr;
	volatile struct npu_audit_client_set *sets =
		(volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENT_SETS);

	return find_or_alloc_client(ctx->clients, sets, ctx->rings, ip_hbo, now_ms);
}

static void c6_acct_step(struct c6_ctx *ctx, uint32_t now_ms)
{
	struct npu_audit_acct_input input = { 0 };
	const volatile uint8_t *base = (const volatile uint8_t *)ctx->db;

	if (ctx->acct_hdr->magic != NPU_AUDIT_FLOW_REC_MAGIC)
		return;
	mem_fence();
	input.hdr = ctx->acct_hdr;
	input.recs = ctx->acct_recs;
	input.traffic = ctx->traffic;
	input.ports = ctx->ports;
	input.telem = ctx->telem;
	input.db = ctx->valid_layout ? &ctx->layout : 0;
	input.db_base = ctx->valid_layout ? base : 0;
	input.last_seq = &ctx->acct_seq;
	input.now_ms = now_ms;
	input.client_index = c6_acct_client_index;
	input.client_ctx = ctx;
	npu_audit_acct_records(&input);
}

static void c6_step(struct c6_ctx *ctx, uint32_t now_ms)
{
	volatile struct npu_audit_core6_hdr *c6 = ctx->hdr;
	volatile struct npu_audit_ring_meta *rings = ctx->rings;
	volatile struct npu_audit_client *clients = ctx->clients;
	volatile struct npu_audit_alert *alerts = ctx->alerts;
	volatile struct npu_audit_l7_event *events = ctx->events;
	volatile struct npu_audit_rule *rules = ctx->rules;
	volatile struct npu_audit_rule_hit *hits = ctx->hits;
	volatile struct npu_audit_risk *risk = ctx->risk;
	const volatile uint8_t *base = (const volatile uint8_t *)ctx->db;
	uint32_t l7_write, alert_write, active, rules_active, generation;

	if (c6->core6_state != NPU_AUDIT_STATE_RUNNING)
		return;

	l7_write = rings->l7_write_idx;
	if (l7_write - ctx->l7_cursor > NPU_AUDIT_L7_CAP)
		ctx->l7_cursor = l7_write - NPU_AUDIT_L7_CAP;
	alert_write = rings->alert_write_idx;
	if (alert_write - ctx->alert_cursor > NPU_AUDIT_ALERT_CAP)
		ctx->alert_cursor = alert_write - NPU_AUDIT_ALERT_CAP;
	mem_fence();

	generation = ctx->db->gen;
	if (!(generation & 1U)) {
		if (generation != ctx->active_gen) {
			mem_fence();
			for (uint32_t byte = 0; byte < sizeof(ctx->layout); byte++)
				((uint8_t *)&ctx->layout)[byte] = base[byte];
			mem_fence();
			if (generation == ctx->db->gen) {
				ctx->valid_layout = npu_oaf_layout_valid(&ctx->layout);
				oaf_reset(ctx->telem, ctx->classes, generation);
				ctx->active_gen = generation;
			}
		}
		if (l7_write - ctx->oaf_cursor > NPU_AUDIT_L7_CAP)
			ctx->oaf_cursor = l7_write - NPU_AUDIT_L7_CAP;
		for (uint32_t batch = 0; ctx->oaf_cursor != l7_write &&
		     batch < 16U && ctx->active_gen == ctx->db->gen;
		     batch++, ctx->oaf_cursor++) {
			uint32_t index = ctx->oaf_cursor % NPU_AUDIT_L7_CAP;
			struct npu_audit_l7_event event;
			uint16_t app = NPU_OAF_UNCLASSIFIED;
			uint16_t cat = NPU_OAF_UNCLASSIFIED;

			if (!c6_copy_event(&events[index], &event, ctx->oaf_cursor))
				continue;
			if (ctx->valid_layout) {
				struct npu_audit_http_target target;
				const struct npu_audit_http_target *request = 0;
				if (event.l7_type == NPU_AUDIT_L7_HTTP_HOST) {
					target.len = ctx->targets[index].len;
					if (target.len && target.len <= sizeof(target.text)) {
						for (uint32_t byte = 0; byte < target.len; byte++)
							target.text[byte] = ctx->targets[index].text[byte];
						request = &target;
					}
				}
				app = oaf_classify(&ctx->layout, base, &event, request);
				if (app != NPU_OAF_UNCLASSIFIED) {
					const volatile struct npu_oaf_app *apps =
						(const volatile void *)(base + ctx->layout.apps_off);
					cat = apps[app].cat_idx;
					if (cat >= ctx->layout.cat_count)
						app = cat = NPU_OAF_UNCLASSIFIED;
					else if (event.ip_ver == 4U &&
						 (event.proto_l4 == 6U || event.proto_l4 == 17U)) {
						uint8_t cls = sqm_class_from_app_name(apps[app].name);
						if (cls != NPU_SQM_CLASS_INHERIT) {
							volatile struct npu_sqm_flow_pol *pol =
								(volatile struct npu_sqm_flow_pol *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FLOW_POL);
							sqm_pol_upsert(pol, event.src_ip[0], event.src_port,
								       event.dst_ip[0], event.dst_port,
								       event.proto_l4, cls, 0U,
								       app, cat, now_ms);
						}
					}
				}
			}
			mem_fence();
			if (ctx->active_gen != ctx->db->gen)
				break;
			if (events[index].seq != event.seq)
				continue;
			ctx->telem->seq++;
			mem_fence();
			ctx->classes[index].app_idx = app;
			ctx->classes[index].cat_idx = cat;
			ctx->classes[index].event_seq = event.seq;
			oaf_count(ctx->telem, &event, app, cat);
			mem_fence();
			ctx->telem->seq++;
		}
	}

	active = rings->client_count;
	if (active > NPU_AUDIT_MAX_CLIENTS)
		active = NPU_AUDIT_MAX_CLIENTS;
	for (uint32_t client = 0; client < active; client++) {
		if (ctx->client_ips[client] == clients[client].ip_hbo)
			continue;
		ctx->client_ips[client] = clients[client].ip_hbo;
		risk->score[client] = 0;
		risk->port_scan[client] = 0;
		risk->high_fanout[client] = 0;
		risk->flow_flood[client] = 0;
		risk->watch_hits[client] = 0;
		risk->last_ms[client] = now_ms;
	}

	rules_active = c6->rules_active;
	if (rules_active > NPU_AUDIT_MAX_RULES)
		rules_active = NPU_AUDIT_MAX_RULES;
	for (; ctx->l7_cursor != l7_write; ctx->l7_cursor++) {
		struct npu_audit_l7_event event;

		if (!c6_copy_event(&events[ctx->l7_cursor % NPU_AUDIT_L7_CAP],
				   &event, ctx->l7_cursor))
			continue;
		for (uint32_t rule_index = 0; rule_index < rules_active;
		     rule_index++) {
			struct npu_audit_rule rule;
			uint32_t write_index;
			volatile struct npu_audit_rule_hit *hit;

			generation = c6->rules_gen;
			if (generation & 1U)
				break;
			mem_fence();
			for (uint32_t byte = 0; byte < sizeof(rule); byte++)
				((uint8_t *)&rule)[byte] =
					((volatile uint8_t *)&rules[rule_index])[byte];
			mem_fence();
			if (generation != c6->rules_gen ||
			    !c6_rule_match(&rule, &event))
				continue;

			write_index = rings->rule_hit_write_idx;
			hit = &hits[write_index % NPU_AUDIT_RULE_HIT_CAP];
			if (write_index - rings->rule_hit_read_idx >=
			    NPU_AUDIT_RULE_HIT_CAP)
				rings->rule_hit_overflow++;
			hit->seq = 0;
			mem_fence();
			hit->ts_ms = event.ts_ms;
			hit->rule_idx = rule_index;
			hit->severity = rule.severity;
			hit->client_ip = event.src_ip[0];
			hit->event_seq = event.seq;
			hit->dst_ip = event.dst_ip[0];
			hit->dst_port = event.dst_port;
			for (uint32_t byte = 0; byte < sizeof(hit->host); byte++)
				hit->host[byte] = byte < event.host_len && byte < 79U ?
					event.host[byte] : 0;
			hit->seq = write_index + 1U;
			mem_fence();
			rings->rule_hit_write_idx = write_index + 1U;
			c6->rule_hits_total++;
			rules[rule_index].match_count++;
			for (uint32_t client = 0; client < active; client++) {
				if (event.ip_ver != 4U ||
				    clients[client].ip_hbo != event.src_ip[0])
					continue;
				c6_add_risk(risk, client,
					    c6_severity_points(rule.severity), 0, now_ms);
				if (risk->watch_hits[client] != 65535U)
					risk->watch_hits[client]++;
				break;
			}
		}
	}

	for (; ctx->alert_cursor != alert_write; ctx->alert_cursor++) {
		struct npu_audit_alert alert;
		volatile struct npu_audit_alert *source =
			&alerts[ctx->alert_cursor % NPU_AUDIT_ALERT_CAP];

		for (uint32_t byte = 0; byte < sizeof(alert); byte++)
			((uint8_t *)&alert)[byte] = ((volatile uint8_t *)source)[byte];
		mem_fence();
		if (alert.seq != ctx->alert_cursor + 1U ||
		    source->seq != alert.seq || alert.alert_type < 1U ||
		    alert.alert_type > 3U)
			continue;
		for (uint32_t client = 0; client < active; client++) {
			uint32_t points;

			if (clients[client].ip_hbo != alert.client_ip)
				continue;
			points = alert.alert_type == NPU_AUDIT_ALERT_PORT_SCAN ? 30U :
				(alert.alert_type == NPU_AUDIT_ALERT_HIGH_FANOUT ? 25U : 20U);
			c6_add_risk(risk, client, points, alert.alert_type, now_ms);
			break;
		}
	}
	if ((uint32_t)(now_ms - c6->last_decay_ms) >= 1000U) {
		c6_decay(risk, active, now_ms);
		c6->last_decay_ms = now_ms;
	}
	c6_acct_step(ctx, now_ms);
	c6->core6_heartbeat = now_ms;
	c6->core6_loops++;
	c6->l7_cursor = ctx->l7_cursor;
	c6->alert_cursor = ctx->alert_cursor;
	mem_fence();
}

static void c6_stop(struct c6_ctx *ctx)
{
	ctx->hdr->core6_state = NPU_AUDIT_STATE_STOPPED;
	mem_fence();
}

__attribute__((section(".text.entry")))
uint32_t _start(uint32_t hart_id, uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	if (hart_id == 4U)
		return run_core4(arg, slot);
	if (hart_id == 5U)
		return run_core5(arg, slot);
	if (hart_id == 6U)
		return 0xdead0006U;
	if (hart_id == 7U)
		return 0xdead0007U;
	return 0xdead0004U;
}
#endif /* !NPU_AUDIT_HOST_TEST */
