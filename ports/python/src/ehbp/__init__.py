"""Python client for the encrypted HTTP body protocol (EHBP), the Sigstore bundle
verifier and the Tinfoil attestation verifier."""

from . import errors, protocol
from . import core, sigstore, verifier
from .client import Client, Config, Discover, PublicKey, Response, discover, self_check
from .core import SessionRecoveryToken
from .errors import (
    AEADDecryptFailedError,
    ChunkTooLargeError,
    Code,
    DuplicateResponseNonceError,
    EHBPError,
    FramingTruncatedError,
    HPKESetupFailedError,
    InvalidEncapsulatedKeyError,
    InvalidInputError,
    InvalidKeyConfigError,
    InvalidResponseNonceError,
    InvalidTokenError,
    KeyConfigMismatchError,
    MissingResponseNonceError,
    SequenceOverflowError,
    UnexpectedRedirectError,
    UnsupportedSuiteError,
    code_of,
)
from .sigstore import (
    SigstoreArtifact,
    SigstoreError,
    SigstoreResult,
    SigstoreSigner,
    TrustedRoot,
    load_trusted_root,
    verify_bundle,
    verify_with_root,
)
from .verifier import (
    TinfoilKeys,
    VerifierCode,
    VerifierConfig,
    VerifierError,
    VerifierItem,
    VerifierPin,
    VerifierPolicy,
    VerifierResult,
    VerifierTrust,
    verifier_stage,
    verify_attestation,
)

__version__ = "0.7.0"

__all__ = [
    "Client", "Config", "Discover", "PublicKey", "Response", "SessionRecoveryToken", "discover", "self_check",
    "core", "errors", "protocol", "sigstore", "verifier", "__version__",
    "SigstoreArtifact", "SigstoreError", "SigstoreResult", "SigstoreSigner", "TrustedRoot",
    "load_trusted_root", "verify_bundle", "verify_with_root",
    "TinfoilKeys", "VerifierCode", "VerifierConfig", "VerifierError", "VerifierItem", "VerifierPin",
    "VerifierPolicy", "VerifierResult", "VerifierTrust", "verifier_stage", "verify_attestation",
    "Code", "EHBPError", "code_of",
    "AEADDecryptFailedError", "ChunkTooLargeError", "DuplicateResponseNonceError",
    "FramingTruncatedError", "HPKESetupFailedError", "InvalidEncapsulatedKeyError",
    "InvalidInputError", "InvalidKeyConfigError", "InvalidResponseNonceError",
    "InvalidTokenError", "KeyConfigMismatchError", "MissingResponseNonceError",
    "SequenceOverflowError", "UnexpectedRedirectError", "UnsupportedSuiteError",
]
