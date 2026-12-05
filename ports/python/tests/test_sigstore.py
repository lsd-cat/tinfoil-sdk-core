"""The Sigstore shim over the Dafny core: one accepting and one rejecting
conformance fixture (conformance/vectors/sigstore/synthetic.json; the whole
family runs under the harness) and the native bindings against known vectors
(FIPS 180-4 "abc"; RFC 6979 A.2.5 P-256 over "sample"; RFC 8032 7.1 test 1)."""

import base64
import json
from pathlib import Path

import pytest

from ehbp import SigstoreArtifact, SigstoreError, load_trusted_root, verify_bundle, verify_with_root
from ehbp.native.crypto import sha256, sha384, verify_ecdsa, verify_ecdsa_sha256, verify_ed25519

VECTORS = Path(__file__).resolve().parents[3] / "conformance/vectors/sigstore"
FIXTURES = {f["id"]: f for f in json.loads((VECTORS / "synthetic.json").read_text())}


def inputs(fixture_id: str):
    i = FIXTURES[fixture_id]["inputs"]
    root = (VECTORS / "roots" / f"{i['trusted_root_ref']}.json").read_bytes()
    return base64.b64decode(i["bundle_json"]), root, i["policy"], SigstoreArtifact(digest=bytes.fromhex(i["digest_hex"]))


def test_verify_bundle_accepts_the_pinned_certificate_fixture():
    v = verify_bundle(*inputs("synthetic-pinned-certificate-accepts"))
    assert v.signer.hint and v.signer.san is None  # a key signer with the default hint
    assert (v.observer_times, v.logs, v.ctlogs) == ([], 0, 0)  # the policy waives logs and observer time
    assert v.statement and v.statement.startswith(b"{")  # the DSSE statement


def test_a_loaded_root_verifies_like_its_bytes_and_a_bad_one_fails_on_load():
    bundle, root, policy, artifact = inputs("synthetic-pinned-certificate-accepts")
    assert verify_with_root(bundle, load_trusted_root(root), policy, artifact) == verify_bundle(bundle, root, policy, artifact)
    with pytest.raises(SigstoreError) as err:
        load_trusted_root(b"{}")
    assert err.value.code == "INVALID_TRUSTED_ROOT"


def test_verify_bundle_rejects_with_the_spec_code():
    with pytest.raises(SigstoreError) as err:
        verify_bundle(*inputs("synthetic-pinned-certificate-other-cert-rejects"))
    assert err.value.code == "KEY_NOT_TRUSTED" and str(err.value).startswith("KEY_NOT_TRUSTED: ")
    bundle, root, policy, artifact = inputs("synthetic-pinned-certificate-accepts")
    with pytest.raises(SigstoreError, match="^INVALID_POLICY: policy: unknown member sct_treshold$"):  # a misspelt member is refused by name (SPEC 3.8.1)
        verify_bundle(bundle, root, {**policy, "sct_treshold": 0}, artifact)


def test_hashes_match_fips_180_4():
    assert sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha384(b"abc").hex() == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"


def test_ecdsa_p256_over_a_digest_and_over_the_message():
    spki = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d0301070342000460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
    sig = bytes.fromhex("3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
    assert verify_ecdsa(spki, sha256(b"sample"), sig)
    assert not verify_ecdsa(spki, sha256(b"samplf"), sig)
    assert not verify_ecdsa(spki[1:], sha256(b"sample"), sig)  # not an SPKI
    assert verify_ecdsa_sha256(spki, b"sample", sig)
    assert not verify_ecdsa_sha256(spki, b"sample", sig[:-1])  # truncated DER


def test_ed25519_over_the_message():
    spki = bytes.fromhex("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert verify_ed25519(spki, b"", sig)
    assert not verify_ed25519(spki, b"\x01", sig)
