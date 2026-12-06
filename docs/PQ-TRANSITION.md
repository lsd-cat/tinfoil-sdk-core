# Transition to a hybrid post-quantum KEM

One new KEM beside DHKEM(X25519): MLKEM768-X25519, the X-Wing hybrid of
draft-connolly-cfrg-xwing-kem, registered for HPKE as `kem_id` 0x647a by
draft-ietf-hpke-pq. KDF, AEAD, framing, the response derivation and the
session token are unchanged. The public key grows from 32 to 1216 bytes,
the encapsulated key from 32 to 1120. `ehbp/SPEC.md` sections 3.1, 3.2,
4.1, 4.4.1, 5.2, 5.4.2, 6.1 and 7.3 are the rules; `docs/core.md`
section 3 maps each to its lemma or fixture.

## What changes

| | X25519 | MLKEM768-X25519 |
| --- | --- | --- |
| `kem_id` | 0x0020 | 0x647a |
| `Npk` | 32 | 1216 (ML-KEM-768 key, then pk_X) |
| `Nenc` | 32 | 1120 (ML-KEM-768 ciphertext, then ct_X) |
| shared secret | DHKEM's `ExtractAndExpand` | `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\.//^\")`, used as is |

No new wire format. The keys endpoint has always served a bare `key_config`
and every client ignored trailing bytes, so a server serves the X25519
config followed by the hybrid one. Old clients read the first config and
stay on X25519. New clients parse every config, stop at an unknown KEM,
select the first hybrid config and refuse a body without one
(`UNSUPPORTED_SUITE`): an on-path attacker who strips the hybrid config
cannot downgrade them. A broken config anywhere refuses the whole body.
The server picks its private key by the encapsulated key's length; the two
`Nenc` differ, and the KEM is bound into the key schedule through
`suite_id`.

## Where it lives

The change is written once, in Dafny, and verified:

| Piece | Where |
| --- | --- |
| the KEM table and lengths | `EHBP.Kem`, `KemId`, `Npk`, `Nenc` (`ehbp/core.dfy`) |
| the config loop and the selection | `EHBP.ParseConfig`, `ParseConfigsFrom`, `ParseOne` |
| the ML-KEM-768 key check (FIPS 203 7.2) | `EHBP.MlKemKeyValid`, `MlKemCoeff`; `CheckPublicKey` |
| the X-Wing combiner and the HPKE binding | `EHBPEvents.HpkeStep` (`HEncaps`, `HDecaps`, `HCombine`), `XWingCombinerInput`, `HpkeSuiteId` |
| the server's dual key and dispatch | `EHBPServer.KeyPair`, `KeyFor`, `Phase.DecapHybrid` |
| the token's `enc` length | `EHBP.ValidToken`, `IsEncLength` |

The ports add two primitives each (`MlKem768Encaps`, `Sha3`) and the Go
server a third (`MlKem768Decaps`). Nothing else per port decides anything.

| Port | ML-KEM-768 and SHA3-256 |
| --- | --- |
| Go | `crypto/mlkem`, `crypto/sha3` (stdlib) |
| JavaScript | `@noble/post-quantum`, `@noble/hashes` |
| Python | `cryptography` 48+ (`MLKEM768PublicKey`), `hashlib` |
| Rust | `ml-kem`, `sha3` |
| Kotlin | BouncyCastle (`MLKEMGenerator`, `SHA3Digest`), 1.79 to 1.87 for the test server's X-Wing recipient |
| Swift | the `ml-kem` and `sha3` crates behind the C ABI (`ehbp_mlkem768_encaps`, `ehbp_sha3_256`), so every Apple OS the package supports |

## What is verified

- The combiner equals the draft's definition over the native primitives:
  `Spec_4_4_1_XWingEncapsulation` walks the sender's five steps in the
  draft's order, `Spec_4_4_1_XWingDecapsulation` the recipient's.
  `XWingMatchesDraftVector` (`ehbp/tests.dfy`) runs them on the draft's
  first vector; `residue-selfcheck` checks every port's SHA3-256 on that
  vector's combiner input against its `ss`.
- The key check: `Spec_3_2_MlKemKeyCheck`. Two libraries (noble, ml-kem)
  accept a key with a coefficient at or above q; the core refuses it before
  they see it.
- The config loop and the preference: `Spec_3_2_ParsingStopsAtUnknownKem`,
  `Spec_3_2_HybridKeySelected`, `Spec_3_2_ExactlyOneSupportedSuite`,
  `Spec_3_1_DiscoveryBodyBounded`.
- The binding: `Spec_4_4_1_KemBoundIntoSchedule`, and the server's choice
  of key `Spec_5_2_PrivateKeyByEncapsulatedLength`.
- The ten properties of `docs/core.md` section 3 hold unchanged over the
  extended machines (`dafny verify ehbp/*.dfy`).

## Rollout

1. This change: spec, core, fixtures, oracle, six clients. The harness is
   green on every adapter with the hybrid in use (`e2e-hybrid-kem-used`).
2. Servers advertise both configs, X25519 first (`identity.NewIdentity`
   does), and the attestation binds the hybrid key (SPEC 7.3).
3. Release the clients: they refuse a server that serves X25519 only.
4. Drop the X25519 config once no supported client lacks the hybrid.

Risks: 0x647a is a draft registration; `cryptography>=48` raises the Python
floor; the JavaScript bundle carries ML-KEM; a proxy with a per-header cap
below 2.3 KB breaks hybrid requests (the header is 2240 hex characters).
