// The attestation verifier shim over the Dafny core: one accepting and one
// rejecting conformance fixture (conformance/vectors/verifier/golden.json, the
// whole family runs under the harness) and the RSASSA-PSS binding against a
// vector made with Python's cryptography (SHA-384, MGF1-SHA-384, salt 48, over "abc").
import { readFileSync } from 'node:fs';
import { it } from 'node:test';
import assert from 'node:assert';
import { VerifierError, verifyAttestation } from '../index.js';
import { verifyRsaPssSha384 } from '../native/crypto.js';
import { hex, unhex } from './support.js';

const VECTORS = '../../conformance/vectors/verifier/'; // npm test runs in ports/js
const fixtures: any[] = JSON.parse(readFileSync(VECTORS + 'golden.json', 'utf8'));
const anchor = (a: any) => ('ref' in a ? JSON.parse(readFileSync(VECTORS + `trust/${a.ref}.json`, 'utf8')) : a);
const utf8 = (s: string) => new TextEncoder().encode(s);
/** The fixture's inputs as the shim takes them: the trust anchors inlined (SPEC 3.9.2), the pin as the policy. */
const run = (id: string, pins: Record<string, string> = {}) => {
  const { trust, ...inputs } = fixtures.find((f) => f.id === id).inputs;
  const inlined = Object.fromEntries(Object.entries(trust).map(([k, v]) => [k, Array.isArray(v) ? v.map(anchor) : anchor(v)]));
  return verifyAttestation(new Uint8Array(Buffer.from(inputs.document_json, 'base64')), unhex(inputs.nonce_hex), inlined, { repo: inputs.repo, ...pins }, inputs.verification_time_unix);
};

it('verifyAttestation accepts the golden document with its pinned facts', async () => {
  const v = await run('golden-happy');
  const want = fixtures.find((f) => f.id === 'golden-happy').expect.outputs;
  assert.strictEqual(v.platform, 'sev-snp');
  assert.strictEqual(hex(v.codeDigest), want.code_digest);
  assert.deepStrictEqual(v.codeMeasurement.map(hex), want.code_measurement.registers);
  assert.deepStrictEqual(v.enclaveMeasurement.map(hex), want.enclave_measurement.registers);
  assert.strictEqual(hex(v.tlsKeyFingerprint), want.tls_public_key_fp);
  assert.strictEqual(hex(v.hpkeKey), want.hpke_public_key);
  assert.ok(v.expiry > 0);
});

it('verifyAttestation rejects with the spec code, and a misspelt policy member is refused by name', async () => {
  await assert.rejects(run('i5-not-endorsed'), (e: unknown) => e instanceof VerifierError && e.code === 'POLICY_NOT_ENDORSED' && e.message.startsWith('POLICY_NOT_ENDORSED: '));
  await assert.rejects(verifyAttestation(new Uint8Array(), new Uint8Array(32), {}, { repo: 'o/n', max_agee: 1 } as any, 0), (e: unknown) => e instanceof VerifierError && e.message === 'INVALID_INPUT: policy: unknown member max_agee');
});

// SPEC 3.6.3, 5.5.6, 5.8.3, 5.8.5: a pin equal to the quote's register accepts with the platform artifact; a conflicting one rejects with the facts of the layers before it.
it('verifyAttestation pins registers and reports the partial facts on rejection', async () => {
  const fx = fixtures.find((f) => f.id === 'golden-happy');
  const launch: string = fx.expect.outputs.enclave_measurement.registers[0];
  const v = await run('golden-happy', { pinned_launch: launch });
  assert.strictEqual(v.platformArtifact.repo, 'tinfoilsh/cvmimage');
  assert.strictEqual(hex(v.code.digest), fx.expect.outputs.code_digest);
  await assert.rejects(run('golden-happy', { pinned_launch: '00'.repeat(48) }), (e: unknown) => {
    assert.ok(e instanceof VerifierError && e.code === 'POLICY_PIN_CONFLICT' && e.partial !== undefined);
    const p = e.partial;
    assert.ok(p.cpuFormat !== undefined && p.code?.repo === fx.inputs.repo && p.platformArtifact !== undefined && p.expectedMeasurement === undefined);
    assert.deepStrictEqual(p.enclaveMeasurement?.map(hex), [launch]);
    assert.strictEqual(hex(p.tlsKeyFingerprint!), fx.expect.outputs.tls_public_key_fp);
    assert.strictEqual(p.hpkeKeyFingerprint?.length, 32);
    return true;
  });
});

it('RSASSA-PSS SHA-384 salt 48 over the message', async () => {
  const spki = unhex('30820122300d06092a864886f70d01010105000382010f003082010a0282010100b284684656c993bd3a22a3e2d4282da3630fee7eb09938746fba87e1304037182bd4fc04f4d9e9f707273781e766072bb8c91432434f1750a61d3e53260443120e7c1f9814cebf8619cbdf1082e991daa8751cda03a713a23b942eb11e429927022b28808f863b9a1444675675707351cef4d626879962f94ac250f547da4bc69bf094970c02c99dfb133d2b33d245076af8457df3d029a515308a54679a8d7e2b9281f151714164f874fd9b8457664f1a7114033c4ab9b2d6570c765245149562ba8b0576a346b67b7353cab19c0b15f3d46c56bcf3b1d06117891acca731ec68a9c31710dc0f76777443266cc4665dff5743f7e473c596f5f5a69ae1cc4d090203010001');
  const sig = unhex('4abe020efb1ea41acb480ec99e759566ed0061a5b6ef755ad7c5114650a61d6e91a6287ca72bcd71f264e5530faaa1dea367cb76ac842a7cc67a9a47a075d4b62c0dc8e545b954c6aef6823a72872633c33df17646f7e6312fe59dcb5037cf80034950d1cb32c00b195a26aca88c94673d9aea0f43c6fa695b9b49178885ae20b24489cfbe56231ae605e9fef08d8696e5e97681c706b9d4c41da0ffc1145d68bde939a254ffd0d2bc003e52f214e99bdab0b9a262afbcc56f35d00bc10cfc0b23f9c3f6305d57a68e15683400d55cdc162c8e886a3664144687a9247ae882dc01bcd7609354d26bc026c7716a50cc223ec7c6dad81f79f5494a76946245af62');
  const flipped = sig.slice(); flipped[100] ^= 1;
  assert.strictEqual(await verifyRsaPssSha384(spki, utf8('abc'), sig), true);
  assert.strictEqual(await verifyRsaPssSha384(spki, utf8('abd'), sig), false);
  assert.strictEqual(await verifyRsaPssSha384(spki, utf8('abc'), flipped), false);
  assert.strictEqual(await verifyRsaPssSha384(spki.subarray(1), utf8('abc'), sig), false); // not an SPKI
});
