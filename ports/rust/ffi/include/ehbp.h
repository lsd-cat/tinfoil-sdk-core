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

/* The three trait objects of Run as one callback: `method` is the trait method (0 X25519, 1 HmacSha256,
 * 2 AeadSeal, 3 AeadOpen, 4 RandomBytes, 5 Send, 6 ReadHead, 7 Write, 8 Read, 9 Close, 10 EmitPlaintext,
 * 11 BeginSession, 12 PublishToken, 13 ClearToken), `in` its encoded arguments; the encoded result goes to
 * `out` malloc'd (released by Rust with free), or nothing. Return 0; anything else fails the run (-1). */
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

/* The Sigstore and verifier cores over the crypto trait behind the same callback shape, in its own tag space:
 * 0 Sha256, 1 Sha384, 2 VerifyEcdsa, 3 VerifyEd25519, 4 VerifyEcdsaSha256, 5 VerifyEcdsaSha384, 6 VerifyRsaPssSha384
 * (ctx may be NULL). */

/* One trait-taking core method by op number (0 Sigstore.Verify, 1 Verifier.Verify; METHODS in gen/ffi.py), encoded
 * arguments in, encoded result out. 0 ok; 1 malformed input; 2 unknown op; -1 the core or the callback failed. */
int32_t ehbp_method(uint32_t op, const uint8_t *in, size_t in_len, EhbpCallback callback, void *ctx, uint8_t **out, size_t *out_len);

typedef struct EhbpRoot EhbpRoot;

/* Sigstore.LoadRoot over the trusted root bytes: on success *root is the handle and out is the byte 0; on a bad root
 * out is 1 then the encoded SigFault and *root is NULL. */
int32_t ehbp_sigstore_load_root(const uint8_t *in, size_t in_len, EhbpCallback callback, void *ctx, EhbpRoot **root, uint8_t **out, size_t *out_len);
void ehbp_sigstore_root_free(EhbpRoot *root);

/* Sigstore.VerifyWithRoot(root, bundle, policy, artifact): in is bytes bundle, Policy, ArtifactInput; out is the
 * encoded Result<Verified, SigFault>, as op 0 of ehbp_method. */
int32_t ehbp_sigstore_verify_with_root(const EhbpRoot *root, const uint8_t *in, size_t in_len, EhbpCallback callback, void *ctx, uint8_t **out, size_t *out_len);

/* One conformance stage over the verifier core (RunStage of verifier/fixtures.dfy): in is string stage, bytes document,
 * Option<bytes> nonce, string repo, bool project, seq<string> registryIds, Trust, int now; out is the encoded
 * Result<string, VerFault>: the facts as `name=value;...`. */
int32_t ehbp_verifier_stage(const uint8_t *in, size_t in_len, EhbpCallback callback, void *ctx, uint8_t **out, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
