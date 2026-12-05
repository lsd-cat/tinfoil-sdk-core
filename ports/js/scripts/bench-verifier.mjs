// Times verifyAttestation over the golden document (conformance/vectors/verifier/golden.json,
// golden-happy: SEV-SNP, two AMD RSA-PSS links and the CRL) for N rounds in one process
// and prints the median as one JSON line. Two more modes need ORACLE_URL (the Go oracle):
// --mode exchange times one encrypted 1 KiB POST to /s/echo and its decrypted reply on a warm
// Transport; --mode full times the verifier then a new Transport (key discovery) and one
// exchange, the client's connection-setup cost. The first round of each is discarded.
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Transport, verifyAttestation } from '../dist/esm/index.js';

const arg = (name, dflt) => (process.argv.includes(name) ? process.argv[process.argv.indexOf(name) + 1] : dflt);
const rounds = Number(arg('--rounds', 5));
const mode = arg('--mode', 'verifier');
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
const document = Buffer.from(ins.document_json, 'base64');
const verify = () => verifyAttestation(document, Buffer.from(ins.nonce_hex, 'hex'), t, { pin: { repo: ins.repo } }, ins.verification_time_unix);
const base = process.env.ORACLE_URL;
const body = new Uint8Array(1024).fill(0x61);
const exchange = async (transport) => {
  const r = await transport.request(base + '/s/echo', { method: 'POST', body });
  if (r.status !== 200 || (await r.arrayBuffer()).byteLength !== body.length) throw new Error(`echo failed: ${r.status}`);
};
const warm = mode === 'verifier' ? null : await Transport.create(base, { discover: true });
const step = { verifier: verify, exchange: () => exchange(warm), full: async () => { await verify(); await exchange(await Transport.create(base, { discover: true })); } }[mode];
const times = [];
for (let r = 0; r < rounds + (warm ? 1 : 0); r++) {
  const t0 = performance.now();
  await step();
  times.push(performance.now() - t0);
}
if (warm) times.shift();
times.sort((a, b) => a - b);
console.log(JSON.stringify({ fixture: fx.id, mode, rounds, median_ms: +times[times.length >> 1].toFixed(1), min_ms: +times[0].toFixed(1), document_bytes: document.length }));
