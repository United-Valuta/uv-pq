/*
 * United Valuta PQ (UV-PQ v1) — C ABI.  Licence: Apache-2.0.
 * Built on NIST FIPS 203/204/205 (hybrid with X25519/Ed25519). Not yet externally audited.
 *
 * Conventions
 *  - Inputs are (pointer, length); length 0 may pass NULL.
 *  - Outputs are uvpq_buf filled by the library; release with uvpq_buf_free (zeroizes).
 *  - Return: 0 = ok; uvpq_verify: 1 valid / 0 invalid; negative = UVPQ_ERR_*.
 *  - Lists are framed: repeated (uint32 big-endian length || object bytes).
 *  - Keys are UV-PQ objects (SPEC.md §4). Store secret objects only via uvpq_protect_*.
 *  - Thread-safe: no global state.
 */
#ifndef UVPQ_H
#define UVPQ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct uvpq_buf {
  uint8_t *ptr;
  size_t len;
} uvpq_buf;

#define UVPQ_OK                  0
#define UVPQ_ERR_ENCODE         -1
#define UVPQ_ERR_DECODE         -2
#define UVPQ_ERR_VERSION        -3
#define UVPQ_ERR_SUITE          -4
#define UVPQ_ERR_POLICY         -5
#define UVPQ_ERR_CONTEXT        -6
#define UVPQ_ERR_NO_KEY         -7
#define UVPQ_ERR_AUTH           -8
#define UVPQ_ERR_TRUNCATED      -9
#define UVPQ_ERR_UNSIGNED      -10
#define UVPQ_ERR_SIGNER_UNKNOWN -11
#define UVPQ_ERR_BAD_SIGNATURE -12
#define UVPQ_ERR_KEY           -13
#define UVPQ_ERR_KEM           -14
#define UVPQ_ERR_BACKEND       -15
#define UVPQ_ERR_NULL          -20
#define UVPQ_ERR_PANIC         -99

#define UVPQ_KEM_XWING              0x0001
#define UVPQ_KEM_MLKEM1024_P384     0x0002
#define UVPQ_SIG_MLDSA65_ED25519    0x0101
#define UVPQ_SIG_MLDSA87_ED25519    0x0102
#define UVPQ_SIG_SLHDSA128S_ED25519 0x0103

const char *uvpq_version(void);
void uvpq_buf_free(uvpq_buf *buf);

int32_t uvpq_kem_generate(uvpq_buf *out_secret, uvpq_buf *out_public); /* X-Wing (0x0001) */
/* KEM suite 0x0001 X-Wing or 0x0002 MLKEM1024-P384 (long-lived data); other ids: UVPQ_ERR_SUITE. */
int32_t uvpq_kem_generate_suite(uint16_t suite, uvpq_buf *out_secret, uvpq_buf *out_public);
int32_t uvpq_sig_generate(uint16_t suite, uvpq_buf *out_secret, uvpq_buf *out_public);

/* Raw KEM (protocol building block, e.g. a messaging handshake), suites 0x0001 / 0x0002 only.
 * Keys here are RAW, not UV-PQ objects: secret = 32-byte seed, public = raw encapsulation key
 * (X-Wing 1216 B, MLKEM1024-P384 1665 B). Ciphertext: 1120 B / 1665 B. out_ss32: 32 writable
 * bytes; wipe after use. Decapsulation uses implicit rejection: a wrong ciphertext of the right
 * length gives a pseudorandom secret, not an error, so authenticate derived keys. */
int32_t uvpq_kem_generate_raw(uint16_t suite, uvpq_buf *out_seed, uvpq_buf *out_public);
int32_t uvpq_kem_generate_derand(uint16_t suite, const uint8_t *seed, size_t seed_len, uvpq_buf *out_public);
int32_t uvpq_kem_encapsulate(uint16_t suite, const uint8_t *pk, size_t pk_len, uvpq_buf *out_ct, uint8_t out_ss32[32]);
int32_t uvpq_kem_decapsulate(uint16_t suite, const uint8_t *seed, size_t seed_len, const uint8_t *ct, size_t ct_len, uint8_t out_ss32[32]);
int32_t uvpq_public_key(const uint8_t *secret, size_t secret_len, uvpq_buf *out);
int32_t uvpq_key_id(const uint8_t *pub, size_t pub_len, uint8_t out16[16]);

int32_t uvpq_seal(const uint8_t *plaintext, size_t plaintext_len,
                  const uint8_t *context, size_t context_len,
                  const uint8_t *recipients, size_t recipients_len,  /* framed KEM public keys */
                  const uint8_t *signer, size_t signer_len,          /* optional signature secret key */
                  uvpq_buf *out);

int32_t uvpq_open(const uint8_t *envelope, size_t envelope_len,
                  const uint8_t *context, size_t context_len,
                  const uint8_t *keys, size_t keys_len,              /* framed KEM secret keys */
                  const uint8_t *signers, size_t signers_len,        /* framed signature public keys */
                  int32_t require_signature,                         /* 0 = default: signers given => signature required; 1 = always; 2 = allow unsigned */
                  uvpq_buf *out,
                  uint8_t *out_signer_kid16);                        /* optional; zeros if unsigned */

int32_t uvpq_rewrap(const uint8_t *envelope, size_t envelope_len,
                    const uint8_t *keys, size_t keys_len,
                    const uint8_t *add, size_t add_len,
                    const uint8_t *remove_kids, size_t remove_kids_len, /* n * 16 bytes */
                    uvpq_buf *out);

int32_t uvpq_sign(const uint8_t *secret, size_t secret_len,
                  const uint8_t *context, size_t context_len,
                  const uint8_t *message, size_t message_len,
                  uvpq_buf *out);

int32_t uvpq_verify(const uint8_t *pub, size_t pub_len,
                    const uint8_t *context, size_t context_len,
                    const uint8_t *message, size_t message_len,
                    const uint8_t *signature, size_t signature_len);

int32_t uvpq_protect_kek(const uint8_t *secret, size_t secret_len, const uint8_t kek32[32],
                         const uint8_t *label, size_t label_len, uvpq_buf *out);
int32_t uvpq_protect_passphrase(const uint8_t *secret, size_t secret_len,
                                const uint8_t *passphrase, size_t passphrase_len,
                                uint32_t memory_kib, uint32_t passes, uint32_t parallelism, /* all 0 = defaults */
                                const uint8_t *label, size_t label_len, uvpq_buf *out);
int32_t uvpq_unprotect_kek(const uint8_t *blob, size_t blob_len, const uint8_t kek32[32], uvpq_buf *out);
int32_t uvpq_unprotect_passphrase(const uint8_t *blob, size_t blob_len,
                                  const uint8_t *passphrase, size_t passphrase_len, uvpq_buf *out);

#ifdef __cplusplus
}
#endif
#endif /* UVPQ_H */
