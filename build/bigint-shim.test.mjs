// Checks build/bigint-shim.js against plain bigint arithmetic around the
// number/bigint boundary (2^53): `node build/bigint-shim.test.mjs`.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
const BigNumber = new Function(readFileSync(new URL('./bigint-shim.js', import.meta.url), 'utf8') + '; return BigNumber;')();
const L = 2n ** 53n;
const vals = [0n, 1n, -1n, 2n, 3n, 7n, -7n, 255n, 1000n, -1000n, L - 1n, -(L - 1n), L, -L, L + 1n, -L - 1n, 2n * L + 3n, 10n ** 30n, -(10n ** 30n)];
const euclid = (a, b) => { const m = b < 0n ? -b : b, r = a % m; return r < 0n ? r + m : r; };
const ops = { plus: (a, b) => a + b, minus: (a, b) => a - b, multipliedBy: (a, b) => a * b, dividedToIntegerBy: (a, b) => a / b, mod: euclid, modulo: euclid };
const form = (b) => (-L < b && b < L ? 'number' : 'bigint');
for (const a of vals) for (const b of vals) {
  const x = new BigNumber(a), y = new BigNumber(b.toString());
  for (const [op, f] of Object.entries(ops)) {
    if (b === 0n && op !== 'plus' && op !== 'minus' && op !== 'multipliedBy') { assert.throws(() => x[op](y), RangeError, `${a} ${op} 0`); continue; }
    const r = f(a, b), got = x[op](y);
    assert.equal(typeof got.v, form(r), `${a} ${op} ${b}: form`);
    assert.equal(BigInt(got.toFixed()), r, `${a} ${op} ${b}`);
    assert.equal(got.toString(16), r.toString(16), `${a} ${op} ${b}: hex`);
    assert.equal(Object.is(got.v, -0), false, `${a} ${op} ${b}: -0`);
  }
  assert.equal(x.comparedTo(y), a < b ? -1 : a > b ? 1 : 0);
  assert.equal(x.isEqualTo(b), a === b); assert.equal(x.isLessThan(y), a < b); assert.equal(x.isGreaterThanOrEqualTo(y), a >= b);
  assert.equal(x.isLessThanOrEqualTo(b.toString()), a <= b); assert.equal(x.isGreaterThan(y), a > b);
  assert.equal(BigInt(x.exponentiatedBy(2).toFixed()), a ** 2n);
}
for (const a of vals) {
  const x = new BigNumber(a);
  assert.equal(typeof x.v, form(a));
  assert.equal(BigInt(x.negated().toFixed()), -a); assert.equal(BigInt(x.abs().toFixed()), a < 0n ? -a : a);
  assert.equal(x.isZero(), a === 0n); assert.equal(x.isNegative(), a < 0n);
  assert.equal(x.toNumber(), Number(a)); assert.equal(x.toString(), a.toString()); assert.equal(x.toFixed(), a.toString());
  assert.equal(x.valueOf(), form(a) === 'number' ? Number(a) : a.toString());
  assert.equal(String(x), a.toString()); assert.equal(`${x}`, a.toString()); assert.equal(Number(x), Number(a)); assert.equal(x == a.toString(), true);
  assert.equal(new BigNumber(x).v, x.v); assert.equal(new BigNumber(Number(a)).v, Number.isSafeInteger(Number(a)) || form(a) === 'bigint' ? new BigNumber(BigInt(Number(a))).v : undefined);
}
const seq = [10, 20, 30];
assert.equal(seq[new BigNumber(1)], 20); assert.equal(seq[new BigNumber('2')], 30); assert.equal(Array.from({ length: new BigNumber(2) }).length, 2);
assert.equal(new BigNumber('-0x10').v, -16); assert.equal(new BigNumber('0x10').v, 16); assert.equal(new BigNumber(2 ** 60).v, 2n ** 60n);
for (const bad of [1.5, NaN, Infinity, 'x', undefined, {}]) assert.throws(() => new BigNumber(bad), `${bad}`);
assert.throws(() => new BigNumber(1).dividedBy(2));
assert.throws(() => BigNumber.config({ MODULO_MODE: 1 }));
console.log('bigint shim: ok');

// A call without `new`, as bignumber.js allows and the generated `new T[n]` of a bounded-int n makes.
assert.equal(BigNumber(7).plus(1).toNumber(), 8);
assert.ok(BigNumber(7) instanceof BigNumber && BigNumber.isBigNumber(BigNumber(7)));
