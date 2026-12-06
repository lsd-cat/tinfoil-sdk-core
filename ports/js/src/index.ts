/**
 * JavaScript client for Encrypted HTTP Body Protocol (EHBP) using HPKE
 *
 * This library provides secure HTTP communication using Hybrid Public Key Encryption (HPKE)
 * as specified in RFC 9180. It automatically encrypts request bodies and decrypts response
 * bodies while preserving HTTP headers for routing.
 *
 * The public surface is docs/ports.md section 3: Client
 * (create, request, sessionRecoveryToken), discover, selfCheck, the error
 * classes and the protocol constants. `core` is for conformance and tests only.
 * The Sigstore verifier of sigstore/SPEC.md is `verifyBundle` (sigstore.ts);
 * the attestation verifier of verifier/SPEC.md is `verifyAttestation`
 * (verifier.ts) with `loadTrust` and `verifyWithTrust` over a trust loaded once, and
 * `verifierStage` runs one conformance stage for the harness.
 */

export { Client, discover, selfCheck } from './client.js';
export type { ClientOptions, KeySource, ResolvedKeys } from './client.js';
export { core } from './core.js';
export type { SessionRecoveryToken } from './core.js';
export { PROTOCOL, HPKE_CONFIG } from './protocol.js';
export { verifyBundle, loadTrustedRoot, verifyWithRoot, TrustedRoot, SigstoreError } from './sigstore.js';
export type { SigstorePolicy, SigstoreArtifact, SigstoreResult } from './sigstore.js';
export { verifyAttestation, loadTrust, verifyWithTrust, Trust, verifierStage, VerifierError } from './verifier.js';
export type { VerifierTrust, VerifierPolicy, VerifierResult, VerifierConfig } from './verifier.js';
export {
  Code,
  codeOf,
  EhbpError,
  InvalidKeyConfigError,
  UnsupportedSuiteError,
  InvalidEncapsulatedKeyError,
  HpkeSetupFailedError,
  MissingResponseNonceError,
  UnexpectedRedirectError,
  InvalidResponseNonceError,
  DuplicateResponseNonceError,
  KeyConfigMismatchError,
  FramingTruncatedError,
  ChunkTooLargeError,
  AeadDecryptFailedError,
  SequenceOverflowError,
  InvalidTokenError,
  InvalidInputError,
} from './errors.js';
