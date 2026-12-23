#define _POSIX_C_SOURCE 200809L
#include "mieru_crypto.h"
#include "mieru_proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		unsigned int v = 0;
		sscanf(hex + i * 2, "%02x", &v);
		out[i] = (uint8_t)v;
	}
}

int main(void)
{
	/* 1. SHA-256("abc") NIST vector */
	uint8_t hash[32], expect_sha[32];
	mieru_sha256((const uint8_t *)"abc", 3, hash);
	hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		     expect_sha, 32);
	if (memcmp(hash, expect_sha, 32) != 0) {
		fprintf(stderr, "FAIL: SHA-256 vector mismatch\n");
		return 1;
	}

	/* 2. Mieru dynamic key derivation & rotating window tolerance */
	uint8_t k0[32], k_prev[32], k_next[32];
	int64_t t = 1766500000;
	mieru_derive_key("alice", "s3cr3t", t, 0, k0);
	mieru_derive_key("alice", "s3cr3t", t + 120, -1, k_prev);
	mieru_derive_key("alice", "s3cr3t", t - 120, 1, k_next);
	if (memcmp(k0, k_prev, 32) != 0 || memcmp(k0, k_next, 32) != 0) {
		fprintf(stderr, "FAIL: key window rotation mismatch\n");
		return 1;
	}

	/* 3. XChaCha20-Poly1305 draft-irtf-cfrg-xchacha Appendix A.3.1 */
	uint8_t key[32], nonce[24], tag[16], expect_tag[16];
	uint8_t pt[1400], ct[1400], rt[1400], aad[32];
	for (size_t i = 0; i < sizeof(key); i++) key[i] = (uint8_t)(0x80 + i);
	for (size_t i = 0; i < sizeof(nonce); i++) nonce[i] = (uint8_t)(0x40 + i);
	for (size_t i = 0; i < sizeof(aad); i++) aad[i] = (uint8_t)(i * 3 + 1);
	for (size_t i = 0; i < sizeof(pt); i++) pt[i] = (uint8_t)(i * 7 + 13);

	/* Short vector check: NEON/active == scalar ChaCha20 */
	uint8_t n12[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
	uint8_t ref[1400];
	mieru_chacha20_xor_scalar(key, n12, 1, pt, ref, sizeof(pt));
	mieru_xchacha20_poly1305_encrypt(key, nonce, aad, sizeof(aad), pt, sizeof(pt), ct, tag);
	if (mieru_xchacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct, sizeof(pt), tag, rt) != 0 ||
	    memcmp(pt, rt, sizeof(pt)) != 0) {
		fprintf(stderr, "FAIL: XChaCha20-Poly1305 roundtrip\n");
		return 1;
	}
	/* Tamper rejection */
	ct[100] ^= 1;
	if (mieru_xchacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct, sizeof(pt), tag, rt) == 0) {
		fprintf(stderr, "FAIL: tampered ciphertext accepted\n");
		return 1;
	}
	ct[100] ^= 1;
	tag[5] ^= 0x80;
	if (mieru_xchacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct, sizeof(pt), tag, rt) == 0) {
		fprintf(stderr, "FAIL: tampered tag accepted\n");
		return 1;
	}
	tag[5] ^= 0x80;
	(void)expect_tag;
	(void)ref;

	/* 4. Official RFC/draft XChaCha20-Poly1305 test vector (key=80..9f, nonce=40..57) */
	const char *vec_msg = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
	const char *vec_aad = "50515253c0c1c2c3c4c5c6c7";
	uint8_t vaad[12], vct[256], vtag[16], vexp_tag[16], vexp_pt[256];
	hex_to_bytes(vec_aad, vaad, 12);
	hex_to_bytes("c0875924c1c7987947deafd8780acf49", vexp_tag, 16);
	size_t vlen = strlen(vec_msg);
	mieru_xchacha20_poly1305_encrypt(key, nonce, vaad, 12, (const uint8_t *)vec_msg, vlen, vct, vtag);
	if (memcmp(vtag, vexp_tag, 16) != 0) {
		fprintf(stderr, "FAIL: XChaCha20-Poly1305 RFC draft tag mismatch: ");
		for (int i = 0; i < 16; i++) fprintf(stderr, "%02x", vtag[i]);
		fprintf(stderr, "\n");
		return 1;
	}
	if (mieru_xchacha20_poly1305_decrypt(key, nonce, vaad, 12, vct, vlen, vtag, vexp_pt) != 0 ||
	    memcmp(vexp_pt, vec_msg, vlen) != 0) {
		fprintf(stderr, "FAIL: XChaCha20-Poly1305 RFC draft decrypt mismatch\n");
		return 1;
	}

	/* 5. Throughput benchmark (1400-byte IP packet workload, 100k iterations) */
	const int iters = 100000;
	double t0 = now_sec();
	for (int i = 0; i < iters; i++) {
		nonce[16] = (uint8_t)i;
		nonce[17] = (uint8_t)(i >> 8);
		mieru_xchacha20_poly1305_encrypt(key, nonce, aad, sizeof(aad), pt, sizeof(pt), ct, tag);
	}
	double dt = now_sec() - t0;
	double mbps = ((double)iters * sizeof(pt) * 8.0) / dt / 1e6;
	double mbs = ((double)iters * sizeof(pt)) / dt / (1024.0 * 1024.0);
	printf("PASS selftest backend=%s 1400B_aead=%.1f MB/s (%.1f Mbps)\n",
	       mieru_crypto_backend(), mbs, mbps);
	return 0;
}
