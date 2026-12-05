// BigNumber over native numbers and bigint: the integer-only subset of
// bignumber.js that the Dafny JS runtime and the generated code use.
// build/patch-runtime.py inlines this file into ports/js/generated/ehbp.js in
// place of require('bignumber.js'). A value is held as a JavaScript number
// while it is a safe integer (|v| < 2^53: every index, length, byte and
// timestamp) and as a bigint beyond that, so the common case allocates no
// bigint; the two forms never alias (a bigint in the safe range is demoted).
// Semantics follow bignumber.js with MODULO_MODE EUCLID; anything unsupported
// (a fraction, NaN, dividedBy, a method not listed here) throws.
const LIMIT = 2 ** 53;
const norm = (b) => (-LIMIT < b && b < LIMIT ? Number(b) : b);  // bigint -> number when safe
const big = (v) => (typeof v === 'number' ? BigInt(v) : v);
const parse = (x) => {
  if (x instanceof BigNumberClass) return x.v;
  if (typeof x === 'number' && Number.isSafeInteger(x)) return x;
  if (typeof x === 'bigint') return norm(x);
  if (typeof x === 'string' && x.startsWith('-0x')) return norm(-BigInt(x.slice(1)));  // BigInt() rejects signed hex
  return norm(BigInt(x));  // an integral number, or a decimal / 0x string; anything else throws
};
const RAW = Symbol();
const raw = (v) => new BigNumberClass(v, RAW);  // v already parsed
class BigNumberClass {
  constructor(v, tag) { this.v = tag === RAW ? v : parse(v); }
  static isBigNumber(x) { return x instanceof BigNumber; }
  static config(c) { if (c.MODULO_MODE !== BigNumber.EUCLID) throw new Error('bigint shim: only EUCLID modulo is implemented'); }
  plus(b) {
    const a = this.v, d = parse(b);
    if (typeof a === 'number' && typeof d === 'number') { const r = a + d; if (Number.isSafeInteger(r)) return raw(r); }
    return raw(norm(big(a) + big(d)));
  }
  minus(b) {
    const a = this.v, d = parse(b);
    if (typeof a === 'number' && typeof d === 'number') { const r = a - d; if (Number.isSafeInteger(r)) return raw(r); }
    return raw(norm(big(a) - big(d)));
  }
  multipliedBy(b) {
    const a = this.v, d = parse(b);
    if (typeof a === 'number' && typeof d === 'number') { const r = a * d + 0; if (Number.isSafeInteger(r)) return raw(r); }  // + 0 drops -0; a rounded product is never safe when the exact one is not
    return raw(norm(big(a) * big(d)));
  }
  dividedToIntegerBy(b) {  // truncates toward zero, as bignumber.js does
    const a = this.v, d = parse(b);
    if (d === 0) throw new RangeError('Division by zero');
    if (typeof a === 'number' && typeof d === 'number') return raw(Math.trunc(a / d) + 0);  // exact for safe integers; + 0 drops -0
    return raw(norm(big(a) / big(d)));
  }
  dividedBy() { throw new Error('bigint shim: dividedBy is not implemented'); }
  mod(b) {  // EUCLID: 0 <= r < |b|
    const a = this.v, d = parse(b);
    if (d === 0) throw new RangeError('Division by zero');
    if (typeof a === 'number' && typeof d === 'number') { const m = Math.abs(d), r = a % m; return raw((r < 0 ? r + m : r) + 0); }
    const m = big(d) < 0n ? -big(d) : big(d), r = big(a) % m;
    return raw(norm(r < 0n ? r + m : r));
  }
  modulo(b) { return this.mod(b); }
  exponentiatedBy(n) { return raw(norm(big(this.v) ** big(parse(n)))); }
  negated() { return raw(typeof this.v === 'number' ? -this.v + 0 : norm(-this.v)); }
  abs() { return raw(this.v < 0 ? (typeof this.v === 'number' ? -this.v : norm(-this.v)) : this.v); }
  comparedTo(b) { const d = parse(b); return this.v < d ? -1 : this.v > d ? 1 : 0; }  // number/bigint comparison is exact
  isEqualTo(b) { return this.v === parse(b); }  // equal values have the same form
  isLessThan(b) { return this.v < parse(b); }
  isLessThanOrEqualTo(b) { return this.v <= parse(b); }
  isGreaterThan(b) { return this.v > parse(b); }
  isGreaterThanOrEqualTo(b) { return this.v >= parse(b); }
  isZero() { return this.v === 0; }
  isNegative() { return this.v < 0; }
  isInteger() { return true; }
  toNumber() { return Number(this.v); }  // rounds beyond 2^53, as bignumber.js does
  toString(base) { return this.v.toString(base); }
  toFixed() { return this.v.toString(); }
  valueOf() { return typeof this.v === 'number' ? this.v : this.v.toString(); }  // a string beyond 2^53, like bignumber.js
  // seq[i], {length: n} and comparisons take a safe value as a number (no string key); beyond 2^53 a decimal string as before.
  [Symbol.toPrimitive](hint) { return typeof this.v === 'number' ? this.v : hint === 'number' ? Number(this.v) : this.v.toString(); }
}
// bignumber.js takes a call without `new`; the generated code makes one for a `new T[n]` whose n is a bounded int, and the runtime's `Default`.
function BigNumber(v) { return new BigNumberClass(v); }
BigNumber.prototype = BigNumberClass.prototype;
BigNumber.isBigNumber = BigNumberClass.isBigNumber;
BigNumber.config = BigNumberClass.config;
BigNumber.EUCLID = 9;
