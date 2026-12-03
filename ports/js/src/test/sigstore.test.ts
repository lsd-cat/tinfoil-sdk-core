// The Sigstore shim over the Dafny core: one accepting and one rejecting
// conformance fixture (conformance/vectors/sigstore/synthetic.json, the whole
// family runs under the harness), and the native bindings against known
// vectors (FIPS 180-4 "abc"; RFC 6979 A.2.5 P-256 over "sample", digest and message forms; RFC 8032 7.1 test 1).
import { readFileSync } from 'node:fs';
import { it } from 'node:test';
import assert from 'node:assert';
import { SigstoreError, loadTrustedRoot, verifyBundle } from '../index.js';
import { sha256, sha384, verifyEcdsa, verifyEcdsaSha256, verifyEd25519 } from '../native/crypto.js';
import { hex, unhex } from './support.js';

const VECTORS = '../../conformance/vectors/sigstore/'; // npm test runs in ports/js
const fixtures: any[] = JSON.parse(readFileSync(VECTORS + 'synthetic.json', 'utf8'));
const run = (id: string) => {
  const { inputs } = fixtures.find((f) => f.id === id);
  const root = readFileSync(VECTORS + `roots/${inputs.trusted_root_ref}.json`);
  return verifyBundle(Buffer.from(inputs.bundle_json, 'base64'), new Uint8Array(root), inputs.policy, { digest: unhex(inputs.digest_hex) }, inputs.policy.now);
};

it('verifyBundle accepts the pinned-certificate fixture', async () => {
  const v = await run('synthetic-pinned-certificate-accepts');
  assert.ok('hint' in v.signer && v.signer.hint.length > 0, 'a key signer with the default hint');
  assert.deepStrictEqual([v.observerTimes, v.logs, v.ctlogs], [[], 0, 0]); // the policy waives logs and observer time
  assert.ok(v.statement instanceof Uint8Array && v.statement.length > 0, 'the DSSE statement');
});

it('a loaded trusted root verifies like its bytes and a bad one fails on load', async () => {
  const { inputs } = fixtures.find((f) => f.id === 'synthetic-pinned-certificate-accepts');
  const root = await loadTrustedRoot(new Uint8Array(readFileSync(VECTORS + `roots/${inputs.trusted_root_ref}.json`)));
  const v = await verifyBundle(Buffer.from(inputs.bundle_json, 'base64'), root, inputs.policy, { digest: unhex(inputs.digest_hex) }, inputs.policy.now);
  assert.deepStrictEqual(v, await run('synthetic-pinned-certificate-accepts'));
  await assert.rejects(loadTrustedRoot(new TextEncoder().encode('{}')), (e: unknown) => e instanceof SigstoreError && e.code === 'INVALID_TRUSTED_ROOT');
});

it('a 200 KB bundle passes through the core (no array spread in the runtime)', async () => {
  const { inputs } = fixtures.find((f) => f.id === 'synthetic-pinned-certificate-accepts');
  const bundle = { ...JSON.parse(Buffer.from(inputs.bundle_json, 'base64').toString()), pad: 'a'.repeat(200_000) };
  const root = readFileSync(VECTORS + `roots/${inputs.trusted_root_ref}.json`);
  const v = await verifyBundle(new TextEncoder().encode(JSON.stringify(bundle)), new Uint8Array(root), inputs.policy, { digest: unhex(inputs.digest_hex) }, inputs.policy.now);
  assert.deepStrictEqual(v, await run('synthetic-pinned-certificate-accepts'));
});

it('verifyBundle rejects with the spec code', async () => {
  await assert.rejects(run('synthetic-pinned-certificate-other-cert-rejects'), (e: unknown) => e instanceof SigstoreError && e.code === 'KEY_NOT_TRUSTED' && e.message.startsWith('KEY_NOT_TRUSTED: '));
});

it('hashes match FIPS 180-4', async () => {
  const abc = new TextEncoder().encode('abc');
  assert.strictEqual(hex(await sha256(abc)), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.strictEqual(hex(await sha384(abc)), 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7');
});

it('ECDSA P-256 over a digest and over the message (RFC 6979 A.2.5)', async () => {
  const spki = unhex('3059301306072a8648ce3d020106082a8648ce3d0301070342000460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299');
  const sig = unhex('3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8');
  const sample = new TextEncoder().encode('sample'), digest = await sha256(sample);
  assert.strictEqual(verifyEcdsa(spki, digest, sig), true);
  assert.strictEqual(verifyEcdsa(spki, await sha256(new TextEncoder().encode('samplf')), sig), false);
  assert.strictEqual(verifyEcdsa(spki.subarray(1), digest, sig), false); // not an SPKI
  assert.strictEqual(await verifyEcdsaSha256(spki, sample, sig), true);
  assert.strictEqual(await verifyEcdsaSha256(spki, new TextEncoder().encode('samplf'), sig), false);
  assert.strictEqual(await verifyEcdsaSha256(spki, sample, sig.subarray(0, sig.length - 1)), false); // truncated DER
  const padded = new Uint8Array([0x30, sig[1] + 1, 0x02, sig[3] + 1, 0x00, ...sig.subarray(4)]); // a non-minimal r
  assert.strictEqual(await verifyEcdsaSha256(spki, sample, padded), false);
});

it('Ed25519 over the message (RFC 8032 7.1)', async () => {
  const spki = unhex('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
  const sig = unhex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
  assert.strictEqual(await verifyEd25519(spki, new Uint8Array(0), sig), true);
  assert.strictEqual(await verifyEd25519(spki, new Uint8Array([1]), sig), false);
});
