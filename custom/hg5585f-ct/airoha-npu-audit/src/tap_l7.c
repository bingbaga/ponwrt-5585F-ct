/* Pure userspace L7 parser and OAF classifier (zero NPU SHM I/O).
 * Extracted from custom/hg5585f-ct/npu-fw/audit/npu_audit.c so userspace
 * tap parsing matches NPU Core 4/5 rules exactly.
 */
#include "tap_l7.h"
#define parsed_pkt tap_parsed_pkt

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

static __attribute__((unused)) void zero_mem32(volatile uint32_t *dst, uint32_t words)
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
static __attribute__((unused)) uint16_t parse_tls_client_hello(const volatile uint8_t *p, uint32_t len,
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

static int c6_domain_equal(const char *a, const volatile char *b, uint32_t n)
{
	for (uint32_t i = 0; i < n; i++) {
		uint8_t x = ascii_lower((uint8_t)a[i]);
		uint8_t y = ascii_lower((uint8_t)b[i]);
		if (x != y) return 0;
	}
	return 1;
}

static __attribute__((unused)) int c6_rule_match(const struct npu_audit_rule *r,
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

int tap_parse_packet(const uint8_t *pkt, uint32_t len, struct tap_parsed_pkt *out)
{
	return parse_packet(pkt, len, out);
}

int tap_src_is_ignored(uint8_t ip_ver, const uint32_t src_ip[4])
{
	if (ip_ver == 4U) {
		uint32_t s = src_ip[0];
		if (!s || (s >> 24) == 127U || (s >> 24) >= 224U)
			return 1;
		if ((s >> 16) == 0xa9feU)
			return 1;
		return 0;
	}
	if (ip_ver == 6U) {
		if (!src_ip[0] && !src_ip[1] && !src_ip[2] &&
		    (src_ip[3] == 0U || src_ip[3] == 1U))
			return 1;
		if ((src_ip[0] & 0xffc00000U) == 0xfe800000U)
			return 1;
		if ((src_ip[0] & 0xff000000U) == 0xff000000U)
			return 1;
		return 0;
	}
	return 1;
}

uint16_t tap_oaf_classify(const struct npu_oaf_db_hdr *db, const uint8_t *base,
			  const struct npu_audit_l7_event *event,
			  const struct npu_audit_http_target *target)
{
	return oaf_classify(db, base, event, target);
}
