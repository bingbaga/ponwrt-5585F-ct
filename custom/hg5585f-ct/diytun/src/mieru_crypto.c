#include "mieru_crypto.h"

#include <string.h>

#if defined(__aarch64__) && defined(__ARM_NEON) && !defined(MIERU_FORCE_SCALAR)
#include <arm_neon.h>
#define MIERU_USE_NEON 1
#else
#define MIERU_USE_NEON 0
#endif

static inline uint32_t load32_le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v);
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static inline uint32_t load32_be(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void store32_be(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v);
}

static inline uint64_t load64_le(const uint8_t *p)
{
	return (uint64_t)load32_le(p) | ((uint64_t)load32_le(p + 4) << 32);
}

static inline void store64_le(uint8_t *p, uint64_t v)
{
	store32_le(p, (uint32_t)v);
	store32_le(p + 4, (uint32_t)(v >> 32));
}

static inline void store64_be(uint8_t *p, uint64_t v)
{
	store32_be(p, (uint32_t)(v >> 32));
	store32_be(p + 4, (uint32_t)v);
}

static inline uint32_t rotl32(uint32_t x, int n)
{
	return (x << n) | (x >> (32 - n));
}

static inline uint32_t rotr32(uint32_t x, int n)
{
	return (x >> n) | (x << (32 - n));
}

const char *mieru_crypto_backend(void)
{
#if MIERU_USE_NEON
	return "aarch64-neon-4blk";
#else
	return "portable-c";
#endif
}

int mieru_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t n)
{
	uint8_t diff = 0;

	for (size_t i = 0; i < n; i++)
		diff |= (uint8_t)(a[i] ^ b[i]);
	return diff ? -1 : 0;
}

/* ---------- SHA-256 / HMAC-SHA256 / PBKDF2-HMAC-SHA256 ---------- */

static const uint32_t sha256_k[64] = {
	0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
	0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
	0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
	0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
	0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
	0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
	0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
	0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
	0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
	0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
	0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
	0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
	0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
	0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
	0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
	0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

struct sha256_ctx {
	uint32_t s[8];
	uint64_t bits;
	size_t used;
	uint8_t buf[64];
};

static void sha256_init(struct sha256_ctx *c)
{
	c->s[0] = 0x6a09e667U; c->s[1] = 0xbb67ae85U;
	c->s[2] = 0x3c6ef372U; c->s[3] = 0xa54ff53aU;
	c->s[4] = 0x510e527fU; c->s[5] = 0x9b05688cU;
	c->s[6] = 0x1f83d9abU; c->s[7] = 0x5be0cd19U;
	c->bits = 0;
	c->used = 0;
}

static void sha256_compress(uint32_t s[8], const uint8_t b[64])
{
	uint32_t w[64];
	uint32_t a, bb, c, d, e, f, g, h;

	for (int i = 0; i < 16; i++)
		w[i] = load32_be(b + i * 4);
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = s[0]; bb = s[1]; c = s[2]; d = s[3];
	e = s[4]; f = s[5]; g = s[6]; h = s[7];
	for (int i = 0; i < 64; i++) {
		uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = h + S1 + ch + sha256_k[i] + w[i];
		uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
		uint32_t t2 = S0 + maj;
		h = g; g = f; f = e; e = d + t1;
		d = c; c = bb; bb = a; a = t1 + t2;
	}
	s[0] += a; s[1] += bb; s[2] += c; s[3] += d;
	s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

static void sha256_update(struct sha256_ctx *c, const uint8_t *data, size_t len)
{
	c->bits += (uint64_t)len * 8U;
	while (len > 0) {
		size_t take = 64U - c->used;
		if (take > len)
			take = len;
		memcpy(c->buf + c->used, data, take);
		c->used += take;
		data += take;
		len -= take;
		if (c->used == 64U) {
			sha256_compress(c->s, c->buf);
			c->used = 0;
		}
	}
}

static void sha256_final(struct sha256_ctx *c, uint8_t out[32])
{
	c->buf[c->used++] = 0x80U;
	if (c->used > 56U) {
		memset(c->buf + c->used, 0, 64U - c->used);
		sha256_compress(c->s, c->buf);
		c->used = 0;
	}
	memset(c->buf + c->used, 0, 56U - c->used);
	store64_be(c->buf + 56U, c->bits);
	sha256_compress(c->s, c->buf);
	for (int i = 0; i < 8; i++)
		store32_be(out + i * 4, c->s[i]);
}

void mieru_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
	struct sha256_ctx c;

	sha256_init(&c);
	sha256_update(&c, data, len);
	sha256_final(&c, out);
}

void mieru_hmac_sha256(const uint8_t *key, size_t key_len,
		       const uint8_t *data, size_t data_len,
		       uint8_t out[32])
{
	uint8_t kpad[64], ipad[64], opad[64], inner[32];
	struct sha256_ctx c;

	memset(kpad, 0, sizeof(kpad));
	if (key_len > 64U)
		mieru_sha256(key, key_len, kpad);
	else
		memcpy(kpad, key, key_len);
	for (size_t i = 0; i < 64U; i++) {
		ipad[i] = kpad[i] ^ 0x36U;
		opad[i] = kpad[i] ^ 0x5cU;
	}
	sha256_init(&c);
	sha256_update(&c, ipad, 64U);
	sha256_update(&c, data, data_len);
	sha256_final(&c, inner);

	sha256_init(&c);
	sha256_update(&c, opad, 64U);
	sha256_update(&c, inner, 32U);
	sha256_final(&c, out);
}

void mieru_pbkdf2_sha256(const uint8_t *password, size_t pass_len,
			 const uint8_t *salt, size_t salt_len,
			 uint32_t iterations, uint8_t *dk, size_t dk_len)
{
	uint32_t block = 1;
	uint8_t u[32], t[32], sb[128];

	while (dk_len > 0) {
		size_t copy = dk_len < 32U ? dk_len : 32U;
		struct sha256_ctx c;
		uint8_t kpad[64], ipad[64], opad[64];

		memset(kpad, 0, sizeof(kpad));
		if (pass_len > 64U)
			mieru_sha256(password, pass_len, kpad);
		else
			memcpy(kpad, password, pass_len);
		for (size_t i = 0; i < 64U; i++) {
			ipad[i] = kpad[i] ^ 0x36U;
			opad[i] = kpad[i] ^ 0x5cU;
		}
		if (salt_len <= sizeof(sb) - 4U) {
			memcpy(sb, salt, salt_len);
			store32_be(sb + salt_len, block);
			mieru_hmac_sha256(password, pass_len, sb, salt_len + 4U, u);
		} else {
			uint8_t inner[32], blk[4];
			store32_be(blk, block);
			sha256_init(&c);
			sha256_update(&c, ipad, 64U);
			sha256_update(&c, salt, salt_len);
			sha256_update(&c, blk, 4U);
			sha256_final(&c, inner);
			sha256_init(&c);
			sha256_update(&c, opad, 64U);
			sha256_update(&c, inner, 32U);
			sha256_final(&c, u);
		}
		memcpy(t, u, 32U);
		for (uint32_t it = 1; it < iterations; it++) {
			mieru_hmac_sha256(password, pass_len, u, 32U, u);
			for (size_t j = 0; j < 32U; j++)
				t[j] ^= u[j];
		}
		memcpy(dk, t, copy);
		dk += copy;
		dk_len -= copy;
		block++;
	}
}

void mieru_derive_key(const char *username, const char *password,
		      int64_t unix_time, int window_offset,
		      uint8_t key[MIERU_KEY_LEN])
{
	/* Mieru rounds unix time to 2-minute (120s) boundaries */
	int64_t rounded = (unix_time / 120) * 120 + (int64_t)window_offset * 120;
	uint8_t tbuf[8], tsalt[32], hpass[32];
	struct sha256_ctx c;
	uint8_t zero = 0;

	store64_be(tbuf, (uint64_t)rounded);
	mieru_sha256(tbuf, sizeof(tbuf), tsalt);

	sha256_init(&c);
	sha256_update(&c, (const uint8_t *)password, strlen(password));
	sha256_update(&c, &zero, 1U);
	sha256_update(&c, (const uint8_t *)username, strlen(username));
	sha256_final(&c, hpass);

	mieru_pbkdf2_sha256(hpass, sizeof(hpass), tsalt, sizeof(tsalt), 64U,
			    key, MIERU_KEY_LEN);
}

void mieru_nonce_set_user_hint(const char *username,
			       uint8_t nonce[MIERU_NONCE_LEN])
{
	struct sha256_ctx c;
	uint8_t h[32];

	sha256_init(&c);
	sha256_update(&c, (const uint8_t *)username, strlen(username));
	sha256_update(&c, nonce, 16U);
	sha256_final(&c, h);
	memcpy(nonce + 20U, h, 4U);
}

/* ---------- ChaCha20 / HChaCha20 (Scalar + ARM64 NEON 4-block) ---------- */

#define QR(a, b, c, d) do { \
	a += b; d ^= a; d = rotl32(d, 16); \
	c += d; b ^= c; b = rotl32(b, 12); \
	a += b; d ^= a; d = rotl32(d, 8);  \
	c += d; b ^= c; b = rotl32(b, 7);  \
} while (0)

static void hchacha20(const uint8_t key[32], const uint8_t nonce16[16],
		      uint8_t out_subkey[32])
{
	uint32_t x[16];

	x[0] = 0x61707865U; x[1] = 0x3320646eU;
	x[2] = 0x79622d32U; x[3] = 0x6b206574U;
	for (int i = 0; i < 8; i++)
		x[4 + i] = load32_le(key + i * 4);
	for (int i = 0; i < 4; i++)
		x[12 + i] = load32_le(nonce16 + i * 4);
	for (int i = 0; i < 10; i++) {
		QR(x[0], x[4], x[8],  x[12]);
		QR(x[1], x[5], x[9],  x[13]);
		QR(x[2], x[6], x[10], x[14]);
		QR(x[3], x[7], x[11], x[15]);
		QR(x[0], x[5], x[10], x[15]);
		QR(x[1], x[6], x[11], x[12]);
		QR(x[2], x[7], x[8],  x[13]);
		QR(x[3], x[4], x[9],  x[14]);
	}
	for (int i = 0; i < 4; i++)
		store32_le(out_subkey + i * 4, x[i]);
	for (int i = 0; i < 4; i++)
		store32_le(out_subkey + 16 + i * 4, x[12 + i]);
}

static void chacha20_block(const uint32_t init[16], uint8_t out[64])
{
	uint32_t x[16];

	memcpy(x, init, sizeof(x));
	for (int i = 0; i < 10; i++) {
		QR(x[0], x[4], x[8],  x[12]);
		QR(x[1], x[5], x[9],  x[13]);
		QR(x[2], x[6], x[10], x[14]);
		QR(x[3], x[7], x[11], x[15]);
		QR(x[0], x[5], x[10], x[15]);
		QR(x[1], x[6], x[11], x[12]);
		QR(x[2], x[7], x[8],  x[13]);
		QR(x[3], x[4], x[9],  x[14]);
	}
	for (int i = 0; i < 16; i++)
		store32_le(out + i * 4, x[i] + init[i]);
}

void mieru_chacha20_xor_scalar(const uint8_t key[32], const uint8_t nonce12[12],
			       uint32_t counter, const uint8_t *in,
			       uint8_t *out, size_t len)
{
	uint32_t st[16];
	uint8_t ks[64];

	st[0] = 0x61707865U; st[1] = 0x3320646eU;
	st[2] = 0x79622d32U; st[3] = 0x6b206574U;
	for (int i = 0; i < 8; i++)
		st[4 + i] = load32_le(key + i * 4);
	st[12] = counter;
	st[13] = load32_le(nonce12);
	st[14] = load32_le(nonce12 + 4);
	st[15] = load32_le(nonce12 + 8);

	while (len > 0) {
		size_t take = len < 64U ? len : 64U;
		chacha20_block(st, ks);
		for (size_t i = 0; i < take; i++)
			out[i] = in[i] ^ ks[i];
		st[12]++;
		in += take;
		out += take;
		len -= take;
	}
}

#if MIERU_USE_NEON
static inline uint32x4_t neon_rotl16(uint32x4_t v)
{
	return vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v)));
}

static inline uint32x4_t neon_rotl12(uint32x4_t v)
{
	return vorrq_u32(vshlq_n_u32(v, 12), vshrq_n_u32(v, 20));
}

static inline uint32x4_t neon_rotl8(uint32x4_t v)
{
	return vorrq_u32(vshlq_n_u32(v, 8), vshrq_n_u32(v, 24));
}

static inline uint32x4_t neon_rotl7(uint32x4_t v)
{
	return vorrq_u32(vshlq_n_u32(v, 7), vshrq_n_u32(v, 25));
}

#define NEON_QR(a, b, c, d) do { \
	a = vaddq_u32(a, b); d = veorq_u32(d, a); d = neon_rotl16(d); \
	c = vaddq_u32(c, d); b = veorq_u32(b, c); b = neon_rotl12(b); \
	a = vaddq_u32(a, b); d = veorq_u32(d, a); d = neon_rotl8(d);  \
	c = vaddq_u32(c, d); b = veorq_u32(b, c); b = neon_rotl7(b);  \
} while (0)

static void chacha20_xor_neon(const uint8_t key[32], const uint8_t nonce12[12],
			      uint32_t counter, const uint8_t *in,
			      uint8_t *out, size_t len)
{
	uint32_t st[16];
	uint32x4_t init_v[16], x[16];
	const uint32_t c_inc[4] = { 0, 1, 2, 3 };
	uint32x4_t inc = vld1q_u32(c_inc);

	st[0] = 0x61707865U; st[1] = 0x3320646eU;
	st[2] = 0x79622d32U; st[3] = 0x6b206574U;
	for (int i = 0; i < 8; i++)
		st[4 + i] = load32_le(key + i * 4);
	st[12] = counter;
	st[13] = load32_le(nonce12);
	st[14] = load32_le(nonce12 + 4);
	st[15] = load32_le(nonce12 + 8);

	for (int i = 0; i < 16; i++)
		init_v[i] = vdupq_n_u32(st[i]);

	while (len >= 256U) {
		uint32x4_t base_c = vaddq_u32(vdupq_n_u32(st[12]), inc);
		for (int i = 0; i < 16; i++)
			x[i] = (i == 12) ? base_c : init_v[i];

		for (int r = 0; r < 10; r++) {
			NEON_QR(x[0], x[4], x[8],  x[12]);
			NEON_QR(x[1], x[5], x[9],  x[13]);
			NEON_QR(x[2], x[6], x[10], x[14]);
			NEON_QR(x[3], x[7], x[11], x[15]);
			NEON_QR(x[0], x[5], x[10], x[15]);
			NEON_QR(x[1], x[6], x[11], x[12]);
			NEON_QR(x[2], x[7], x[8],  x[13]);
			NEON_QR(x[3], x[4], x[9],  x[14]);
		}
		for (int i = 0; i < 16; i++)
			x[i] = vaddq_u32(x[i], (i == 12) ? base_c : init_v[i]);

		/* Transpose 4x4 word groups to emit 4 contiguous 64-byte blocks */
		for (int grp = 0; grp < 4; grp++) {
			uint32x4_t r0 = x[grp * 4 + 0];
			uint32x4_t r1 = x[grp * 4 + 1];
			uint32x4_t r2 = x[grp * 4 + 2];
			uint32x4_t r3 = x[grp * 4 + 3];
			uint32x4x2_t t0 = vtrnq_u32(r0, r1);
			uint32x4x2_t t1 = vtrnq_u32(r2, r3);
			uint32x4_t b0 = vcombine_u32(vget_low_u32(t0.val[0]), vget_low_u32(t1.val[0]));
			uint32x4_t b1 = vcombine_u32(vget_low_u32(t0.val[1]), vget_low_u32(t1.val[1]));
			uint32x4_t b2 = vcombine_u32(vget_high_u32(t0.val[0]), vget_high_u32(t1.val[0]));
			uint32x4_t b3 = vcombine_u32(vget_high_u32(t0.val[1]), vget_high_u32(t1.val[1]));

			vst1q_u8(out + 0 * 64 + grp * 16,
				 veorq_u8(vld1q_u8(in + 0 * 64 + grp * 16), vreinterpretq_u8_u32(b0)));
			vst1q_u8(out + 1 * 64 + grp * 16,
				 veorq_u8(vld1q_u8(in + 1 * 64 + grp * 16), vreinterpretq_u8_u32(b1)));
			vst1q_u8(out + 2 * 64 + grp * 16,
				 veorq_u8(vld1q_u8(in + 2 * 64 + grp * 16), vreinterpretq_u8_u32(b2)));
			vst1q_u8(out + 3 * 64 + grp * 16,
				 veorq_u8(vld1q_u8(in + 3 * 64 + grp * 16), vreinterpretq_u8_u32(b3)));
		}
		st[12] += 4U;
		in += 256U;
		out += 256U;
		len -= 256U;
	}

	if (len > 0)
		mieru_chacha20_xor_scalar(key, nonce12, st[12], in, out, len);
}
#endif

static void chacha20_xor(const uint8_t key[32], const uint8_t nonce12[12],
			 uint32_t counter, const uint8_t *in,
			 uint8_t *out, size_t len)
{
#if MIERU_USE_NEON
	if (len >= 256U) {
		chacha20_xor_neon(key, nonce12, counter, in, out, len);
		return;
	}
#endif
	mieru_chacha20_xor_scalar(key, nonce12, counter, in, out, len);
}

/* ---------- Poly1305 (Donna 64-bit / __uint128_t, portable & fast on A53) ---------- */

struct poly1305_ctx {
	uint64_t r0, r1, r2;
	uint64_t s1, s2;
	uint64_t h0, h1, h2;
	uint64_t pad0, pad1;
	size_t used;
	uint8_t buf[16];
};

static void poly1305_init(struct poly1305_ctx *st, const uint8_t key[32])
{
	uint64_t t0 = load64_le(key);
	uint64_t t1 = load64_le(key + 8);

	/* Clamp r per RFC 8439 */
	st->r0 = t0 & 0xffc0fffffffULL;
	st->r1 = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffffULL;
	st->r2 = (t1 >> 24) & 0x00ffffffc0fULL;
	st->s1 = st->r1 * 20U;
	st->s2 = st->r2 * 20U;
	st->h0 = st->h1 = st->h2 = 0;
	st->pad0 = load64_le(key + 16);
	st->pad1 = load64_le(key + 24);
	st->used = 0;
}

static void poly1305_blocks(struct poly1305_ctx *st, const uint8_t *m,
			    size_t len, uint64_t hibit)
{
	const uint64_t r0 = st->r0, r1 = st->r1, r2 = st->r2;
	const uint64_t s1 = st->s1, s2 = st->s2;
	uint64_t h0 = st->h0, h1 = st->h1, h2 = st->h2;
	uint64_t hi = hibit ? (1ULL << 40) : 0;

	while (len >= 16U) {
		uint64_t t0 = load64_le(m);
		uint64_t t1 = load64_le(m + 8);
		unsigned __int128 d0, d1, d2;
		uint64_t c;

		h0 += t0 & 0xfffffffffffULL;
		h1 += ((t0 >> 44) | (t1 << 20)) & 0xfffffffffffULL;
		h2 += (t1 >> 24) | hi;

		d0 = (unsigned __int128)h0 * r0 + (unsigned __int128)h1 * s2 +
		     (unsigned __int128)h2 * s1;
		d1 = (unsigned __int128)h0 * r1 + (unsigned __int128)h1 * r0 +
		     (unsigned __int128)h2 * s2;
		d2 = (unsigned __int128)h0 * r2 + (unsigned __int128)h1 * r1 +
		     (unsigned __int128)h2 * r0;

		c = (uint64_t)(d0 >> 44); h0 = (uint64_t)d0 & 0xfffffffffffULL;
		d1 += c; c = (uint64_t)(d1 >> 44); h1 = (uint64_t)d1 & 0xfffffffffffULL;
		d2 += c; c = (uint64_t)(d2 >> 42); h2 = (uint64_t)d2 & 0x3ffffffffffULL;
		h0 += c * 5U; c = h0 >> 44; h0 &= 0xfffffffffffULL;
		h1 += c;

		m += 16U;
		len -= 16U;
	}
	st->h0 = h0;
	st->h1 = h1;
	st->h2 = h2;
}

static void poly1305_update(struct poly1305_ctx *st, const uint8_t *m, size_t len)
{
	if (st->used) {
		size_t want = 16U - st->used;
		if (want > len)
			want = len;
		memcpy(st->buf + st->used, m, want);
		st->used += want;
		m += want;
		len -= want;
		if (st->used == 16U) {
			poly1305_blocks(st, st->buf, 16U, 1);
			st->used = 0;
		}
	}
	if (len >= 16U) {
		size_t full = len & ~(size_t)15U;
		poly1305_blocks(st, m, full, 1);
		m += full;
		len -= full;
	}
	if (len > 0) {
		memcpy(st->buf, m, len);
		st->used = len;
	}
}

static void poly1305_pad16(struct poly1305_ctx *st, size_t n)
{
	static const uint8_t zeros[16] = { 0 };
	size_t rem = n & 15U;

	if (rem)
		poly1305_update(st, zeros, 16U - rem);
}

static void poly1305_finish(struct poly1305_ctx *st, uint8_t mac[16])
{
	uint64_t h0, h1, h2, c, g0, g1, g2, mask;
	unsigned __int128 f;

	if (st->used) {
		st->buf[st->used++] = 1U;
		memset(st->buf + st->used, 0, 16U - st->used);
		poly1305_blocks(st, st->buf, 16U, 0);
	}
	h0 = st->h0; h1 = st->h1; h2 = st->h2;
	c = h1 >> 44; h1 &= 0xfffffffffffULL;
	h2 += c; c = h2 >> 42; h2 &= 0x3ffffffffffULL;
	h0 += c * 5U; c = h0 >> 44; h0 &= 0xfffffffffffULL;
	h1 += c; c = h1 >> 44; h1 &= 0xfffffffffffULL;
	h2 += c; c = h2 >> 42; h2 &= 0x3ffffffffffULL;
	h0 += c * 5U; c = h0 >> 44; h0 &= 0xfffffffffffULL;
	h1 += c;

	g0 = h0 + 5U; c = g0 >> 44; g0 &= 0xfffffffffffULL;
	g1 = h1 + c; c = g1 >> 44; g1 &= 0xfffffffffffULL;
	g2 = h2 + c - (1ULL << 42);

	mask = (g2 >> 63) - 1ULL;
	h0 = (h0 & ~mask) | (g0 & mask);
	h1 = (h1 & ~mask) | (g1 & mask);
	h2 = (h2 & ~mask) | (g2 & mask);

	/* Reassemble 128-bit integer and add s */
	f = (unsigned __int128)(h0 | (h1 << 44)) + st->pad0;
	store64_le(mac, (uint64_t)f);
	f = (unsigned __int128)((h1 >> 20) | (h2 << 24)) + st->pad1 + (f >> 64);
	store64_le(mac + 8, (uint64_t)f);
}

static void aead_mac(const uint8_t poly_key[32],
		     const uint8_t *aad, size_t aad_len,
		     const uint8_t *ct, size_t ct_len,
		     uint8_t tag[MIERU_TAG_LEN])
{
	struct poly1305_ctx p;
	uint8_t lens[16];

	poly1305_init(&p, poly_key);
	if (aad_len) {
		poly1305_update(&p, aad, aad_len);
		poly1305_pad16(&p, aad_len);
	}
	if (ct_len) {
		poly1305_update(&p, ct, ct_len);
		poly1305_pad16(&p, ct_len);
	}
	store64_le(lens, (uint64_t)aad_len);
	store64_le(lens + 8, (uint64_t)ct_len);
	poly1305_update(&p, lens, 16U);
	poly1305_finish(&p, tag);
}

static void xchacha_subkey_and_nonce12(const uint8_t key[32],
				       const uint8_t nonce[24],
				       uint8_t subkey[32],
				       uint8_t nonce12[12])
{
	hchacha20(key, nonce, subkey);
	memset(nonce12, 0, 4U);
	memcpy(nonce12 + 4U, nonce + 16U, 8U);
}

void mieru_xchacha20_poly1305_encrypt(const uint8_t key[MIERU_KEY_LEN],
				      const uint8_t nonce[MIERU_NONCE_LEN],
				      const uint8_t *aad, size_t aad_len,
				      const uint8_t *pt, size_t len,
				      uint8_t *ct, uint8_t tag[MIERU_TAG_LEN])
{
	uint8_t subkey[32], nonce12[12], poly_key[32] = { 0 };

	xchacha_subkey_and_nonce12(key, nonce, subkey, nonce12);
	mieru_chacha20_xor_scalar(subkey, nonce12, 0U, poly_key, poly_key, 32U);
	if (len)
		chacha20_xor(subkey, nonce12, 1U, pt, ct, len);
	aead_mac(poly_key, aad, aad_len, ct, len, tag);
}

int mieru_xchacha20_poly1305_decrypt(const uint8_t key[MIERU_KEY_LEN],
				     const uint8_t nonce[MIERU_NONCE_LEN],
				     const uint8_t *aad, size_t aad_len,
				     const uint8_t *ct, size_t len,
				     const uint8_t tag[MIERU_TAG_LEN],
				     uint8_t *pt)
{
	uint8_t subkey[32], nonce12[12], poly_key[32] = { 0 }, expected[16];

	xchacha_subkey_and_nonce12(key, nonce, subkey, nonce12);
	mieru_chacha20_xor_scalar(subkey, nonce12, 0U, poly_key, poly_key, 32U);
	aead_mac(poly_key, aad, aad_len, ct, len, expected);
	if (mieru_ct_memcmp(expected, tag, MIERU_TAG_LEN) != 0)
		return -1;
	if (len)
		chacha20_xor(subkey, nonce12, 1U, ct, pt, len);
	return 0;
}
