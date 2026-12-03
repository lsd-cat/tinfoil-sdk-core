// Times verifyAttestation over the golden document (conformance/vectors/verifier/golden.json,
// golden-happy: SEV-SNP, two AMD RSA-PSS links and the CRL) for N rounds in one process
// and prints the median as one JSON line.
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyAttestation } from '../dist/esm/index.js';

const rounds = Number(process.argv[process.argv.indexOf('--rounds') + 1] || 5);
const dir = join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/vectors/verifier');
const anchor = (a) => ('ref' in a ? JSON.parse(readFileSync(join(dir, 'trust', `${a.ref}.json`), 'utf8')) : a);
const utf8 = (s) => new TextEncoder().encode(s);
const fx = JSON.parse(readFileSync(join(dir, 'golden.json'), 'utf8')).find((f) => f.id === 'golden-happy');
const { trust, ...ins } = fx.inputs;
const t = {
  sigstoreRoot: Buffer.from(anchor(trust.sigstore).trusted_root_json, 'base64'),
  amdChains: trust.amd.map((a) => utf8(anchor(a).ask_pem.trim() + '\n' + anchor(a).ark_pem.trim() + '\n')),
  intelRootPem: utf8(trust.intel ? anchor(trust.intel).root_pem : ''),
};
const times = [];
for (let r = 0; r < rounds; r++) {
  const t0 = performance.now();
  await verifyAttestation(Buffer.from(ins.document_json, 'base64'), Buffer.from(ins.nonce_hex, 'hex'), t, { pin: { repo: ins.repo } }, ins.verification_time_unix);
  times.push(performance.now() - t0);
}
times.sort((a, b) => a - b);
console.log(JSON.stringify({ fixture: fx.id, rounds, median_ms: +times[times.length >> 1].toFixed(1), min_ms: +times[0].toFixed(1), document_bytes: Buffer.from(ins.document_json, 'base64').length }));
