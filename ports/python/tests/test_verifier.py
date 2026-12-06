"""The attestation verifier shim over the Dafny core: one accepting and one
rejecting conformance fixture (conformance/vectors/verifier/golden.json; the
whole family runs under the harness) and the RSASSA-PSS binding against a
vector made with cryptography (SHA-384, MGF1-SHA-384, salt 48, over "abc")."""

import base64
import json
from pathlib import Path

import pytest

from ehbp import VerifierError, verify_attestation
from ehbp.native.crypto import verify_rsa_pss_sha384

VECTORS = Path(__file__).resolve().parents[3] / "conformance/vectors/verifier"
FIXTURES = {f["id"]: f for f in json.loads((VECTORS / "golden.json").read_text())}


def anchor(a: dict) -> dict:
    return json.loads((VECTORS / "trust" / f"{a['ref']}.json").read_text()) if "ref" in a else a


def inputs(fixture_id: str):
    """The fixture's inputs as the shim takes them: the trust anchors inlined (SPEC 3.9.2), the pin as the policy."""
    i = FIXTURES[fixture_id]["inputs"]
    trust = {k: [anchor(a) for a in v] if isinstance(v, list) else anchor(v) for k, v in i["trust"].items()}
    return base64.b64decode(i["document_json"]), bytes.fromhex(i["nonce_hex"]), trust, {"repo": i["repo"]}, i["verification_time_unix"]


def test_verify_attestation_accepts_the_golden_document_with_its_pinned_facts():
    v = verify_attestation(*inputs("golden-happy"))
    want = FIXTURES["golden-happy"]["expect"]["outputs"]
    assert v.platform == "sev-snp"
    assert v.code_digest.hex() == want["code_digest"]
    assert [x.hex() for x in v.code_measurement] == want["code_measurement"]["registers"]
    assert [x.hex() for x in v.enclave_measurement] == want["enclave_measurement"]["registers"]
    assert v.tls_key_fingerprint.hex() == want["tls_public_key_fp"]
    assert v.hpke_key.hex() == want["hpke_public_key"]
    assert v.expiry > 0


def test_verify_attestation_rejects_with_the_spec_code():
    with pytest.raises(VerifierError) as err:
        verify_attestation(*inputs("i5-not-endorsed"))
    assert err.value.code == "POLICY_NOT_ENDORSED" and str(err.value).startswith("POLICY_NOT_ENDORSED: ")
    with pytest.raises(VerifierError, match="^INVALID_INPUT: trust: unknown member amd_chains$"):  # a misspelt member is refused by name (SPEC 3.9.2)
        verify_attestation(b"", bytes(32), {"amd_chains": []}, {"repo": "o/n"}, 0)


def test_verify_attestation_pins_registers_and_reports_the_partial_facts():
    """SPEC 3.6.3, 5.5.6, 5.8.3, 5.8.5: a pin equal to the quote's register accepts with the platform
    artifact; a conflicting one rejects with the facts of the layers before it."""
    document, nonce, trust, policy, now = inputs("golden-happy")
    want = FIXTURES["golden-happy"]["expect"]["outputs"]
    launch = want["enclave_measurement"]["registers"][0]
    v = verify_attestation(document, nonce, trust, {**policy, "pinned_launch": launch}, now)
    assert v.platform_artifact.repo == "tinfoilsh/cvmimage" and v.code.digest.hex() == want["code_digest"]
    with pytest.raises(VerifierError) as err:
        verify_attestation(document, nonce, trust, {**policy, "pinned_launch": "00" * 48}, now)
    p = err.value.partial
    assert err.value.code == "POLICY_PIN_CONFLICT" and p is not None
    assert p.cpu_format and p.code.repo == policy["repo"] and p.platform_artifact is not None and p.expected_measurement is None
    assert [x.hex() for x in p.enclave_measurement] == [launch]
    assert p.tls_key_fingerprint.hex() == want["tls_public_key_fp"] and len(p.hpke_key_fingerprint) == 32


def test_rsassa_pss_sha384_salt_48_over_the_message():
    spki = bytes.fromhex("30820122300d06092a864886f70d01010105000382010f003082010a0282010100b284684656c993bd3a22a3e2d4282da3630fee7eb09938746fba87e1304037182bd4fc04f4d9e9f707273781e766072bb8c91432434f1750a61d3e53260443120e7c1f9814cebf8619cbdf1082e991daa8751cda03a713a23b942eb11e429927022b28808f863b9a1444675675707351cef4d626879962f94ac250f547da4bc69bf094970c02c99dfb133d2b33d245076af8457df3d029a515308a54679a8d7e2b9281f151714164f874fd9b8457664f1a7114033c4ab9b2d6570c765245149562ba8b0576a346b67b7353cab19c0b15f3d46c56bcf3b1d06117891acca731ec68a9c31710dc0f76777443266cc4665dff5743f7e473c596f5f5a69ae1cc4d090203010001")
    sig = bytes.fromhex("4abe020efb1ea41acb480ec99e759566ed0061a5b6ef755ad7c5114650a61d6e91a6287ca72bcd71f264e5530faaa1dea367cb76ac842a7cc67a9a47a075d4b62c0dc8e545b954c6aef6823a72872633c33df17646f7e6312fe59dcb5037cf80034950d1cb32c00b195a26aca88c94673d9aea0f43c6fa695b9b49178885ae20b24489cfbe56231ae605e9fef08d8696e5e97681c706b9d4c41da0ffc1145d68bde939a254ffd0d2bc003e52f214e99bdab0b9a262afbcc56f35d00bc10cfc0b23f9c3f6305d57a68e15683400d55cdc162c8e886a3664144687a9247ae882dc01bcd7609354d26bc026c7716a50cc223ec7c6dad81f79f5494a76946245af62")
    flipped = bytearray(sig)
    flipped[100] ^= 1
    assert verify_rsa_pss_sha384(spki, b"abc", sig)
    assert not verify_rsa_pss_sha384(spki, b"abd", sig)
    assert not verify_rsa_pss_sha384(spki, b"abc", bytes(flipped))
    assert not verify_rsa_pss_sha384(spki[1:], b"abc", sig)  # not an SPKI
