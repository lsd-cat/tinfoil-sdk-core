// BigNumber over native bigint: the integer-only subset of bignumber.js that the
// Dafny JS runtime and the generated code use. build/patch-runtime.py inlines
// this file into ports/js/generated/ehbp.js in place of require('bignumber.js').
// Semantics follow bignumber.js with MODULO_MODE EUCLID; anything unsupported
// (a fraction, NaN, dividedBy, a method not listed here) throws.
const parse = (x) => {
  if (x instanceof BigNumber) return x.v;
  if (typeof x === 'bigint') return x;
  if (typeof x === 'string' && x.startsWith('-0x')) return -BigInt(x.slice(1));  // BigInt() rejects signed hex
  return BigInt(x);  // an integral number, or a decimal / 0x string; anything else throws
};
class BigNumber {
  constructor(v) { this.v = parse(v); }
  static isBigNumber(x) { return x instanceof BigNumber; }
  static config(c) { if (c.MODULO_MODE !== BigNumber.EUCLID) throw new Error('bigint shim: only EUCLID modulo is implemented'); }
  plus(b) { return new BigNumber(this.v + parse(b)); }
  minus(b) { return new BigNumber(this.v - parse(b)); }
  multipliedBy(b) { return new BigNumber(this.v * parse(b)); }
  dividedToIntegerBy(b) { return new BigNumber(this.v / parse(b)); }  // truncates toward zero, as bignumber.js does
  dividedBy() { throw new Error('bigint shim: dividedBy is not implemented'); }
  mod(b) { const m = parse(b), a = m < 0n ? -m : m, r = this.v % a; return new BigNumber(r < 0n ? r + a : r); }  // EUCLID: 0 <= r < |b|
  modulo(b) { return this.mod(b); }
  exponentiatedBy(n) { return new BigNumber(this.v ** parse(n)); }
  negated() { return new BigNumber(-this.v); }
  abs() { return new BigNumber(this.v < 0n ? -this.v : this.v); }
  comparedTo(b) { const d = parse(b); return this.v < d ? -1 : this.v > d ? 1 : 0; }
  isEqualTo(b) { return this.v === parse(b); }
  isLessThan(b) { return this.v < parse(b); }
  isLessThanOrEqualTo(b) { return this.v <= parse(b); }
  isGreaterThan(b) { return this.v > parse(b); }
  isGreaterThanOrEqualTo(b) { return this.v >= parse(b); }
  isZero() { return this.v === 0n; }
  isNegative() { return this.v < 0n; }
  isInteger() { return true; }
  toNumber() { return Number(this.v); }  // rounds beyond 2^53, as bignumber.js does
  toString(base) { return this.v.toString(base); }
  toFixed() { return this.v.toString(); }
  valueOf() { return this.v.toString(); }  // a string like bignumber.js: Number(x), {length: x} and seq[x] keep working
}
BigNumber.EUCLID = 9;
