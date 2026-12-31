/*
 * United Valuta PQ (UV-PQ v1) — C ABI.  Licence: Apache-2.0 OR MIT.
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

/* Power-on self-tests (FIPS 140-3 readiness, SELF_TESTS.md): every call below runs known-answer tests for
 * SHA3-256, SHA-512, SHAKE256, HKDF-SHA-512, AES-256-GCM, ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA-SHA2-128s/256s,
 * Ed25519, X25519 and P-384 once per process before doing anything; if one fails, every call returns
 * UVPQ_ERR_BACKEND from then on. uvpq_selftest() repeats them on demand. Not a FIPS 140-3 validated module. */
int32_t uvpq_selftest(void);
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

#define UVPQ_OPEN_ALLOW_V1 4  /* uvpq_open: accept legacy v1 envelopes, which are not key-committing */
#define UVPQ_OPEN_EU_STRICT 8 /* uvpq_open: use the opt-in EU strict policy (refuses 0x0103 etc. with UVPQ_ERR_POLICY) */
int32_t uvpq_open(const uint8_t *envelope, size_t envelope_len,
                  const uint8_t *context, size_t context_len,
                  const uint8_t *keys, size_t keys_len,              /* framed KEM secret keys */
                  const uint8_t *signers, size_t signers_len,        /* framed signature public keys */
                  int32_t require_signature,                         /* low bits: 0 = default: signers given => signature required; 1 = always; 2 = allow unsigned; | UVPQ_OPEN_ALLOW_V1 to accept legacy v1 (refused otherwise); | UVPQ_OPEN_EU_STRICT for the EU strict policy */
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

/* HSS/LMS signature verification (RFC 8554), only in builds with the Rust feature `lms`. public = HSS public key
 * (u32 L || LMS public key). Supported: LM_SHA256_M32_H5 and H10 with every LM-OTS W. Returns 1 valid, 0 not valid,
 * -2 (DECODE) malformed, -4 (SUITE) unsupported LMS/LM-OTS type. Verification only. */
int32_t uvpq_lms_verify_hss(const uint8_t *pub, size_t pub_len,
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

/* Release and update verification (preview.9), identical to `release-sign.ts verify`:
 * pinned k-of-n root set -> optional root-set updates (framed list, oldest first) -> release-key statement
 * signed by >= k distinct roots -> manifest signature -> product/channel -> freshness -> state file
 * (anti-rollback) -> file sizes and hashes -> state update.
 * revocation / revocation_len (Lab R8-1, preview.10): the suite-revocation statement this verifier accepted earlier
 * with uvpq_revocation_verify, as stored. NULL with length 0 (none accepted) refuses every release with
 * UVPQ_RELEASE_CHAIN (Lab R8-13: a fresh install first accepts the current signed statement, a "baseline" before any
 * revocation); a non-NULL pointer with length 0 is refused with UVPQ_RELEASE_USAGE (Lab R8-10). A revocation of the
 * root suite 0x0104 refuses every release (UVPQ_RELEASE_CHAIN); of 0x0102 leaves the reserve 0x0104; bytes that are not a canonical statement return
 * UVPQ_RELEASE_USAGE. Required argument, so a caller cannot forget it.
 * Returns one of UVPQ_RELEASE_* (0..12), or a negative UVPQ_ERR_* for a bad call (NULL, non-UTF-8 text, bad framing).
 * dir / state_path / product / channel are UTF-8. max_age_days < 0: no limit (NaN: UVPQ_RELEASE_USAGE).
 * now_ms <= 0: system clock (WebAssembly hosts must pass it). out_message may be NULL; otherwise it receives
 * the verdict text (UTF-8, not NUL-terminated); free it with uvpq_buf_free. */
#define UVPQ_RELEASE_OK            0
#define UVPQ_RELEASE_USAGE         1  /* bad arguments, unreadable input, corrupt/unwritable state file */
#define UVPQ_RELEASE_MALFORMED     2  /* manifest not canonical or invalid */
#define UVPQ_RELEASE_CHAIN         3  /* root set / update / release-key statement malformed, no proof of possession */
#define UVPQ_RELEASE_SIGNATURE     4  /* manifest signature invalid */
#define UVPQ_RELEASE_FILE          5  /* listed file missing, not regular, or size/hash differs */
#define UVPQ_RELEASE_ROLLBACK      6  /* lower sequence than already seen */
#define UVPQ_RELEASE_REPLAY        7  /* same sequence, different manifest */
#define UVPQ_RELEASE_NOT_NEWER     8  /* this manifest was already accepted */
#define UVPQ_RELEASE_MISMATCH      9  /* product or channel differs */
#define UVPQ_RELEASE_STALE        10  /* older than max_age_days, or dated > 1 day in the future */
#define UVPQ_RELEASE_KEY_ROLLBACK 11  /* older release-key statement or older root set than already seen */
#define UVPQ_RELEASE_QUORUM       12  /* fewer than k distinct pinned roots signed */
int32_t uvpq_release_verify(const uint8_t *root_set, size_t root_set_len,
                            const uint8_t *root_updates, size_t root_updates_len,
                            const uint8_t *cert, size_t cert_len,
                            const uint8_t *manifest, size_t manifest_len,
                            const uint8_t *signature, size_t signature_len,
                            const uint8_t *dir, size_t dir_len,
                            const uint8_t *state_path, size_t state_path_len,
                            const uint8_t *product, size_t product_len,
                            const uint8_t *channel, size_t channel_len,
                            const uint8_t *revocation, size_t revocation_len,
                            double max_age_days, int64_t now_ms,
                            uvpq_buf *out_message);

/* Signed suite revocation (Lab R8-8, preview.10), identical to Rust verify_revocation_chain / TS
 * verifyRevocationChain: k distinct roots of the effective root set = the INSTALLED root_set plus root_updates
 * (framed list (u32 BE length || root-set bundle)*, oldest first, may be empty, each signed by k roots of the set
 * before it; Lab R8-14: a newer root set is reached only through signed updates, never handed in directly);
 * sequence monotonic; cumulative within a root set; a suite comes back only through a reason "restore" statement
 * signed under a NEWER root set (Lab R8-9). accepted / accepted_len: the statement accepted before, NULL with
 * length 0 = none yet (a fresh install; its first statement may have any reason, Lab R8-13; non-NULL with length 0:
 * UVPQ_RELEASE_USAGE). signatures:
 * framed list (u32 BE length || signature)*. Returns UVPQ_RELEASE_OK when accepted: store `statement` as the new
 * accepted revocation and pass it to uvpq_release_verify. Otherwise UVPQ_RELEASE_USAGE (stored bytes unreadable),
 * _CHAIN (malformed, wrong root-set version, un-revoke, restore rule, update out of order), _ROLLBACK, _REPLAY
 * (equivocation), _QUORUM (statement or root-set update);
 * or a negative UVPQ_ERR_* for a bad call. out_message may be NULL; free it with uvpq_buf_free. */
int32_t uvpq_revocation_verify(const uint8_t *root_set, size_t root_set_len,
                               const uint8_t *root_updates, size_t root_updates_len,
                               const uint8_t *statement, size_t statement_len,
                               const uint8_t *signatures, size_t signatures_len,
                               const uint8_t *accepted, size_t accepted_len,
                               uvpq_buf *out_message);

/* RFC 10073 composite export, id-MLDSA65-Ed25519-SHA512 (SPEC.md §5.3). Raw keys, not UV-PQ objects:
 * secret = ML-DSA seed || Ed25519 seed (64 B), public = mldsaPK || edPK (1984 B), signature 3373 B.
 * ctx = RFC 10073 application context, 0..255 bytes (may be empty). verify: 1 valid / 0 invalid. */
int32_t uvpq_composite_generate(uvpq_buf *out_secret, uvpq_buf *out_public);
int32_t uvpq_composite_sign(const uint8_t *secret, size_t secret_len,
                            const uint8_t *ctx, size_t ctx_len,
                            const uint8_t *message, size_t message_len,
                            uvpq_buf *out);
int32_t uvpq_composite_verify(const uint8_t *pub, size_t pub_len,
                              const uint8_t *ctx, size_t ctx_len,
                              const uint8_t *message, size_t message_len,
                              const uint8_t *signature, size_t signature_len);

/* As uvpq_verify, under the category-5 policy (SPEC.md §3): only suites 0x0102 / 0x0104;
 * other suites return UVPQ_ERR_POLICY. */
int32_t uvpq_verify_cat5(const uint8_t *pub, size_t pub_len,
                         const uint8_t *context, size_t context_len,
                         const uint8_t *message, size_t message_len,
                         const uint8_t *signature, size_t signature_len);

/* As uvpq_verify, under the opt-in EU strict policy (docs/EU_PROFILE.md): suites 0x0101, 0x0102, 0x0104
 * only; 0x0103 (SLH-DSA-128s) and 0x0105 return UVPQ_ERR_POLICY. For envelopes pass UVPQ_OPEN_EU_STRICT
 * to uvpq_open. The default policy is unchanged. */
int32_t uvpq_verify_eu_strict(const uint8_t *pub, size_t pub_len,
                              const uint8_t *context, size_t context_len,
                              const uint8_t *message, size_t message_len,
                              const uint8_t *signature, size_t signature_len);

/* As uvpq_verify, under the CNSA 2.0 pure-PQ policy (SPEC.md §3.2): only suite 0x0105 (pure ML-DSA-87);
 * hybrid signatures return UVPQ_ERR_POLICY. Pure keys (KEM 0x0003, SIG 0x0105) are generated with
 * uvpq_kem_generate_suite / uvpq_sig_generate and sealed to / signed with like any other key; opening a
 * pure-KEM envelope through the C ABI is not available yet (default policy refuses 0x0003). */
int32_t uvpq_verify_cnsa2(const uint8_t *pub, size_t pub_len,
                          const uint8_t *context, size_t context_len,
                          const uint8_t *message, size_t message_len,
                          const uint8_t *signature, size_t signature_len);

/* ---- Provenance statements (SPEC.md §7.4, draft 2026-12-09) ---------------------------------
 * Tool call: prev64 = uvpq_provenance_link(previous signed statement), or 64 zero bytes for seq 0.
 * Verify functions return UVPQ_OK when valid; UVPQ_ERR_AUTH when input/output/content differ;
 * UVPQ_ERR_BAD_SIGNATURE for a wrong signer. */
int32_t uvpq_provenance_sign_tool_call(const uint8_t *secret, size_t secret_len,
                                       const uint8_t *agent, size_t agent_len,
                                       const uint8_t *session, size_t session_len,
                                       uint64_t seq,
                                       const uint8_t *tool, size_t tool_len,
                                       const uint8_t *tool_input, size_t tool_input_len,
                                       const uint8_t *tool_output, size_t tool_output_len,
                                       uint64_t time_ms, const uint8_t *prev64, uvpq_buf *out);
int32_t uvpq_provenance_verify_tool_call(const uint8_t *pub, size_t pub_len,
                                         const uint8_t *signed_stmt, size_t signed_len,
                                         const uint8_t *tool_input, size_t tool_input_len,
                                         const uint8_t *tool_output, size_t tool_output_len);
int32_t uvpq_provenance_link(const uint8_t *signed_stmt, size_t signed_len, uvpq_buf *out64);
int32_t uvpq_provenance_sign_media(const uint8_t *secret, size_t secret_len,
                                   const uint8_t *media_type, size_t media_type_len,
                                   const uint8_t *content, size_t content_len,
                                   const uint8_t *publisher, size_t publisher_len,
                                   uint64_t issued_ms,
                                   const uint8_t *assertions, size_t assertions_len, uvpq_buf *out);
int32_t uvpq_provenance_verify_media(const uint8_t *pub, size_t pub_len,
                                     const uint8_t *signed_stmt, size_t signed_len,
                                     const uint8_t *content, size_t content_len);

/* ---- Hardware-wrapped secret keys (SPEC.md §8 method 3) -------------------------------------
 * The host (Android Keystore/StrongBox via JNI, Apple Secure Enclave via Swift) supplies wrap/unwrap.
 * Callbacks return 0 on success, anything else on failure; the library then fails closed (UVPQ_ERR_KEY).
 * wrap writes at most out_cap (UVPQ_HW_WRAPPED_MAX = 4096) bytes; unwrap writes 32 bytes. */
typedef struct {
  void *ctx;
  uint8_t platform; /* 1 StrongBox, 2 TEE, 3 Secure Enclave, 0xF0 test double */
  const uint8_t *alias;
  size_t alias_len;
  int32_t (*wrap)(void *ctx, const uint8_t *dek32, const uint8_t *aad, size_t aad_len,
                  uint8_t *out, size_t out_cap, size_t *out_len);
  int32_t (*unwrap)(void *ctx, const uint8_t *wrapped, size_t wrapped_len,
                    const uint8_t *aad, size_t aad_len, uint8_t *dek_out32);
} uvpq_hw_callbacks;
int32_t uvpq_protect_hw(const uint8_t *secret, size_t secret_len, const uvpq_hw_callbacks *cb,
                        const uint8_t *label, size_t label_len, uvpq_buf *out);
int32_t uvpq_unprotect_hw(const uint8_t *blob, size_t blob_len, const uvpq_hw_callbacks *cb, uvpq_buf *out);

/* Verify one (context, message) against many signers. publics and signatures are framed lists
 * (u32 big-endian length || object) of equal length, at most 1024 entries. out = one byte per item
 * (1 valid, 0 not valid; malformed entries are 0). Errors only for a reserved context, unequal lengths
 * or bad framing. Quorum rules (distinct signers, threshold) stay with the caller. */
int32_t uvpq_verify_many(const uint8_t *context, size_t context_len,
                         const uint8_t *message, size_t message_len,
                         const uint8_t *publics, size_t publics_len,
                         const uint8_t *signatures, size_t signatures_len, uvpq_buf *out);

#ifdef __cplusplus
}
#endif
#endif /* UVPQ_H */
