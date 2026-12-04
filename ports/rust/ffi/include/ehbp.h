/* C ABI over the verified EHBP event core (ehbp/events.dfy).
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

#ifdef __cplusplus
}
#endif

#endif
