#ifndef DIYTUN_MIERU_CRYPTO_H
#define DIYTUN_MIERU_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MIERU_KEY_LEN    32U
#define MIERU_NONCE_LEN  24U
#define MIERU_TAG_LEN    16U
#define MIERU_HASH_LEN   32U

const char *mieru_crypto_backend(void);

/* SHA-256 / HMAC-SHA256 / PBKDF2-HMAC-SHA256 */
void mieru_sha256(const uint8_t *data, size_t len, uint8_t out[MIERU_HASH_LEN]);
void mieru_hmac_sha256(const uint8_t *key, size_t key_len,
		       const uint8_t *data, size_t data_len,
		       uint8_t out[MIERU_HASH_LEN]);
void mieru_pbkdf2_sha256(const uint8_t *password, size_t pass_len,
			 const uint8_t *salt, size_t salt_len,
			 uint32_t iterations, uint8_t *dk, size_t dk_len);

/* Mieru dynamic key derivation (2-minute rotating window, 64 PBKDF2 rounds) */
void mieru_derive_key(const char *username, const char *password,
		      int64_t unix_time, int window_offset,
		      uint8_t key[MIERU_KEY_LEN]);

/* Fill last 4 bytes of 24-byte nonce with SHA256(user || nonce[0..15])[0..3] */
void mieru_nonce_set_user_hint(const char *username,
			       uint8_t nonce[MIERU_NONCE_LEN]);

/* XChaCha20-Poly1305 AEAD */
void mieru_xchacha20_poly1305_encrypt(const uint8_t key[MIERU_KEY_LEN],
				      const uint8_t nonce[MIERU_NONCE_LEN],
				      const uint8_t *aad, size_t aad_len,
				      const uint8_t *pt, size_t len,
				      uint8_t *ct, uint8_t tag[MIERU_TAG_LEN]);

/* Returns 0 on success, -1 if authentication tag mismatch */
int mieru_xchacha20_poly1305_decrypt(const uint8_t key[MIERU_KEY_LEN],
				     const uint8_t nonce[MIERU_NONCE_LEN],
				     const uint8_t *aad, size_t aad_len,
				     const uint8_t *ct, size_t len,
				     const uint8_t tag[MIERU_TAG_LEN],
				     uint8_t *pt);

/* Scalar reference ChaCha20 xor (for self-test comparison) */
void mieru_chacha20_xor_scalar(const uint8_t key[32], const uint8_t nonce12[12],
			       uint32_t counter, const uint8_t *in,
			       uint8_t *out, size_t len);

/* Constant-time byte comparison: returns 0 if equal */
int mieru_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* DIYTUN_MIERU_CRYPTO_H */
