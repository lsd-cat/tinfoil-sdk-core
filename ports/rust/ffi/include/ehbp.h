/* C ABI over the verified cores (ehbp/events.dfy, sigstore/core.dfy, verifier/core.dfy).
 * Hand-written; the value encoding is documented in docs/swift-ffi.md.
 * Every buffer returned through an out pointer is allocated by Rust and
 * released with ehbp_free_buf. The state is opaque. */
#ifndef EHBP_H
#define EHBP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct EhbpState EhbpState;

/* A core State from an encoded constructor (0 Initial, 1 ResponseOnly); NULL on malformed input. */
EhbpState *ehbp_state_new(const uint8_t *in, size_t in_len);
void ehbp_state_free(EhbpState *state);

/* The native object and the Http and Session objects as one callback (one tag table, docs/swift-ffi.md):
 * `method` is the trait method (0 X25519, 1 HmacSha256, 2 AeadSeal, 3 AeadOpen, 4 RandomBytes, 5 Send,
 * 6 ReadHead, 7 Write, 8 Read, 9 Close, 10 EmitPlaintext, 11 BeginSession, 12 PublishToken, 13 ClearToken,
 * 14 Sha256, 15 Sha384, 16 VerifyEcdsa, 17 VerifyEd25519, 18 VerifyEcdsaSha256, 19 VerifyEcdsaSha384,
 * 20 VerifyRsaPssSha384), `in` its encoded arguments; the encoded result goes to `out` malloc'd (released by
 * Rust with free), or nothing. Return 0; anything else fails the run (-1). */
typedef int32_t (*EhbpCallback)(void *ctx, uint8_t method, const uint8_t *in, size_t in_len, uint8_t **out, size_t *out_len);

/* Run(state, event) over the callback: replaces the state and returns the encoded Option<Action> outcome.
 * Blocks for as long as the callback does. 0 ok; 1 malformed input; -1 the core or the callback failed. */
int32_t ehbp_run(EhbpState *state, const uint8_t *event, size_t event_len, EhbpCallback callback, void *ctx, uint8_t **out, size_t *out_len);

/* SelfCheck over the Crypto behind the callback (ctx may be NULL: no other method is called): the encoded
 * seq<string> of failed checks, empty on pass. */
int32_t ehbp_self_check(EhbpCallback callback, void *ctx, uint8_t **out, size_t *out_len);

/* KeysOf(state): encoded Option<(bytes, bytes)>. */
int32_t ehbp_keys_of(const EhbpState *state, uint8_t **out, size_t *out_len);

/* One pure core function by op number (swift-ffi.md), encoded arguments in, encoded result out.
 * 0 ok; 1 malformed input; 2 unknown op; -1 the core panicked. */
int32_t ehbp_call(uint32_t op, const uint8_t *in, size_t in_len, uint8_t **out, size_t *out_len);

void ehbp_free_buf(uint8_t *buf, size_t len);

/* The Sigstore and verifier cores over the same callback, tags 14 to 20 (ctx may be NULL). */

/* One trait-taking core method by op number (0 Sigstore.VerifyJson, 1 Verifier.VerifyJson, 2 Verifier.RunStage;
 * METHODS in gen/ffi.py), encoded arguments in, encoded result out. 0 ok; 1 malformed input; 2 unknown op;
 * -1 the core or the callback failed. */
int32_t ehbp_method(uint32_t op, const uint8_t *in, size_t in_len, EhbpCallback callback, void *ctx, uint8_t **out, size_t *out_len);

typedef struct EhbpRoot EhbpRoot;

/* Sigstore.LoadRoot over the trusted root bytes: on success *root is the handle and out is the byte 0; on a bad root
 * out is 1 then the encoded SigFault and *root is NULL. */
int32_t ehbp_sigstore_load_root(const uint8_t *in, size_t in_len, EhbpCallback callback, void *ctx, EhbpRoot **root, uint8_t **out, size_t *out_len);
void ehbp_sigstore_root_free(EhbpRoot *root);

/* Sigstore.VerifyJsonWithRoot(root, bundle, policyJson, artifact): in is bytes bundle, bytes policyJson, ArtifactInput;
 * out is the encoded Result<Verified, SigFault>, as op 0 of ehbp_method. */
int32_t ehbp_sigstore_verify_with_root(const EhbpRoot *root, const uint8_t *in, size_t in_len, EhbpCallback callback, void *ctx, uint8_t **out, size_t *out_len);

typedef struct EhbpTrust EhbpTrust;

/* Verifier.LoadTrust over the trust JSON: on success *trust is the handle and out is the byte 0; on a bad trust out is 1
 * then the encoded VerFault and *trust is NULL. */
int32_t ehbp_verifier_load_trust(const uint8_t *in, size_t in_len, EhbpCallback callback, void *ctx, EhbpTrust **trust, uint8_t **out, size_t *out_len);
void ehbp_verifier_trust_free(EhbpTrust *trust);

/* Verifier.VerifyWithTrust(trust, document, nonce, policyJson, now): in is bytes document, bytes nonce, bytes policyJson, int now;
 * out is the encoded Result<Outcome, VerFault>, as op 1 of ehbp_method. */
int32_t ehbp_verifier_verify_with_trust(const EhbpTrust *trust, const uint8_t *in, size_t in_len, EhbpCallback callback, void *ctx, uint8_t **out, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
