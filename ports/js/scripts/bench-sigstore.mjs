// Times verifyBundle over every Sigstore fixture (conformance/vectors/sigstore/*.json)
// for N rounds in one process; conformance/tools/bench_sigstore.py drives it.
// Each fixture's time is its median over the rounds; --handle parses each
// trusted root once (loadTrustedRoot) instead of passing the bytes every call.
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as ehbp from '../dist/esm/index.js';
const { verifyBundle, loadTrustedRoot, verifyWithRoot } = ehbp;

const args = process.argv.slice(2);
const rounds = Number(args[args.indexOf('--rounds') + 1] || 3);
const handle = args.includes('--handle');
const dir = join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/vectors/sigstore');
const unhex = (h) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const roots = new Map();
const rootOf = async (ref) => {
  if (!roots.has(ref)) {
    const raw = new Uint8Array(readFileSync(join(dir, 'roots', `${ref}.json`)));
    roots.set(ref, handle ? await loadTrustedRoot(raw) : raw);
  }
  return roots.get(ref);
};
const fixtures = readdirSync(dir).filter((f) => f.endsWith('.json')).flatMap((f) => JSON.parse(readFileSync(join(dir, f), 'utf8')));
const cases = [];
for (const fx of fixtures) {
  cases.push({
    id: fx.id, expect: fx.expect.outcome,
    bundle: Buffer.from(fx.inputs.bundle_json, 'base64'), policy: fx.inputs.policy,
    root: fx.inputs.trusted_root_ref ? await rootOf(fx.inputs.trusted_root_ref) : Buffer.from(fx.inputs.trusted_root_json, 'base64'), // an inlined root is one fixture's own, bytes either way
    artifact: fx.inputs.artifact_hex != null ? { bytes: unhex(fx.inputs.artifact_hex) } : { digest: unhex(fx.inputs.digest_hex) },
  });
}

const times = cases.map(() => []);
let mismatches = 0;
for (let r = 0; r < rounds; r++) {
  for (const [i, c] of cases.entries()) {
    const t0 = performance.now();
    let outcome = 'ok';
    try { await (c.root instanceof Uint8Array ? verifyBundle : verifyWithRoot)(c.bundle, c.root, c.policy, c.artifact); } catch { outcome = 'error'; }
    times[i].push(performance.now() - t0);
    if (outcome !== c.expect) mismatches++;
  }
}
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s[s.length >> 1]; };
const per = cases.map((c, i) => ({ id: c.id, ms: median(times[i]) }));
const sorted = per.map((p) => p.ms).sort((a, b) => a - b);
const slowest = per.reduce((a, b) => (b.ms > a.ms ? b : a));
console.log(JSON.stringify({
  fixtures: cases.length, rounds, handle, mismatches,
  total_ms: +sorted.reduce((a, b) => a + b, 0).toFixed(1),
  median_ms: +median(sorted).toFixed(1), p90_ms: +sorted[Math.floor(sorted.length * 0.9)].toFixed(1),
  slowest: { id: slowest.id, ms: +slowest.ms.toFixed(1) },
  per_fixture: Object.fromEntries(per.map((p) => [p.id, +p.ms.toFixed(2)])),
}));
