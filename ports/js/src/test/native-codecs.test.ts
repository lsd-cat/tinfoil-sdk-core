// Cross-checks the --native-codecs substitutions of build/patch-runtime.py against the Dafny
// translations they replace (kept as <Name>__dafny): every string and byte sequence of the
// fixtures plus adversarial inputs (overlongs, surrogates, past U+10FFFF, truncation,
// non-canonical padding, whitespace, uppercase hex) must give the same value. Skipped when the
// bundle was patched without the flag.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { it } from 'node:test';
import assert from 'node:assert';
import { int } from '../bundle.js';

/* eslint-disable @typescript-eslint/no-explicit-any */
const gen = createRequire(import.meta.url)('../gen/ehbp.cjs') as any;
const { _dafny, Kit_Utf8Strict, Kit_Base64, Kit_Hex, Kit_Json, Sigstore } = gen;
const ROOT = join(import.meta.dirname, '../../../../../');  // dist/esm/test -> the repository
const BAD_UTF8 = ['c080', 'e08080', 'eda080', 'edbfbf', 'f4908080', 'f5808080', 'e282', '80', 'c3', 'f0808080', 'f08fbfbf', 'ff', 'c1bf', '61c2', 'efbbbf78', 'f48fbfbf', '', '00'].map((h) => Buffer.from(h, 'hex'));
const BAD_TEXT = ['Zg', 'Zg===', 'Zg=', 'Zh==', 'Zm9=', 'Zm8=\n', 'Zm 8=', '-_8=', ' Zm8=', 'Zm8=Zm8=', 'QQ==QQ==', '====', 'Zm8é', 'ab', 'AB', 'aB0F', '0x10', 'a b', 'ab\n', 'é', '\u{1f600}', 'a"b', 'a\\b', '\t \n\rx', '   ', ' x', 'line\nline\n', '\n', 'a\u0000b', '{"a": "\u{1f600}", "b": "x\\"y"}'];

function corpus(): { strings: string[]; blobs: Uint8Array[] } {
  const strings = new Set<string>();
  const walk = (v: unknown): void => {
    if (typeof v === 'string') strings.add(v);
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === 'object') Object.values(v).forEach(walk);
  };
  const files = (dir: string): string[] => readdirSync(dir).flatMap((f) => (statSync(join(dir, f)).isDirectory() ? files(join(dir, f)) : f.endsWith('.json') ? [join(dir, f)] : []));
  for (const path of files(join(ROOT, 'conformance/vectors'))) {
    walk(JSON.parse(readFileSync(path, 'utf8')));
  }
  const blobs = new Map<string, Uint8Array>();
  const add = (b: Uint8Array) => blobs.set(Buffer.from(b).toString('hex'), b);
  BAD_UTF8.forEach(add);
  for (const s of strings) {
    add(new TextEncoder().encode(s));
    if (/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)) add(Buffer.from(s, 'base64'));
    if (/^(?:[0-9a-fA-F]{2})*$/.test(s)) add(Buffer.from(s, 'hex'));
  }
  return { strings: [...strings, ...BAD_TEXT], blobs: [...blobs.values()] };
}

const same = (name: string, mod: any, input: unknown, ...args: unknown[]) => {
  const a = mod.__default[name](input, ...args);
  const b = mod.__default[`${name}__dafny`](input, ...args);
  assert(_dafny.areEqual(a, b), `${name}(${String(input).slice(0, 80)}): native ${String(a).slice(0, 120)} differs from Dafny ${String(b).slice(0, 120)}`);
};

it('the native codecs agree with the Dafny ones on the fixtures and the adversarial cases', { skip: Kit_Utf8Strict === undefined || Kit_Utf8Strict.__default.DecodeStrict__dafny === undefined }, () => {
  const { strings, blobs } = corpus();
  for (const blob of blobs) {
    for (const form of blob.length < 64 ? [new _dafny.Bytes(blob), _dafny.Seq.from(blob)] : [new _dafny.Bytes(blob)]) {
      same('DecodeStrict', Kit_Utf8Strict, form);
      same('Encode', Kit_Base64, form);
      same('EncodeHex', Kit_Hex, form);
    }
  }
  for (const text of strings) {
    const s = _dafny.Seq.UnicodeFromString(text);
    same('Encode', Kit_Utf8Strict, s);
    same('DecodeStrict', Kit_Base64, s);
    same('DecodeHex', Kit_Hex, s);
    same('AsciiBytes', Sigstore, s);
    same('Lines', Sigstore, s);
    for (const i of new Set([0, 1, s.length >> 1, s.length].filter((k) => k <= s.length))) {
      same('LiteralEnd', Kit_Json, s, int(i));
      same('SkipWs', Kit_Json, s, int(i));
    }
  }
});
