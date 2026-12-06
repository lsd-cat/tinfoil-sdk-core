#!/usr/bin/env python3
"""Patches the Dafny runtimes in the generated bundles (generated/) so the SDKs
can import them as-is (run by build/generate.sh for Go and build/generate-events.sh for
the rest; the Go runtime lives in ports/go/generated so importers of this module get
the patched copy, which a vendor/ directory or a replace directive would not
give them).
Each patch replaces one verbatim
anchor of the runtime; an anchor that is neither in its original nor in its
patched form fails the run, so a Dafny upgrade cannot drop a patch silently.
Running it twice is a no-op.

  js: bignumber.js is replaced by build/bigint-shim.js, the same BigNumber API
      over native bigint (no dependency, ~90x less arithmetic cost).
      Seq.Concat and Seq.UnicodeFromString spread whole sequences into
      argument lists (RangeError above ~64K elements: a response frame or a
      request chunk reaches it) and Array#slice on the subclass takes the
      generic species path (~27x slower than a loop for 64 KiB). The
      generated array-to-seq conversion `Seq.of(...a.slice(..))` spreads too
      (RangeError above ~120K elements: a 200 KB base64 decode reaches it);
      it becomes `Seq.from(a.slice(..))`, the same Seq without a spread.
      Seq holds bytes as boxed array elements; _dafny.Bytes (a Uint8Array) is
      the seq<uint8> the port builds from native bytes: a slice is a view, a
      concatenation of two Bytes is one typed array, and the boundary copy is
      a memcpy. Seq.update copies a Bytes before writing (a view aliases).
      toBytes is the port's way out: a view of a Bytes (the core never writes
      a sequence, so a caller must not mutate it while the core may hold it),
      a copy of a boxed Seq.
      asyncify: the Sigstore and Verifier cores reach their Crypto trait
      (WebCrypto, asynchronous) and EHBPEvents its three traits (fetch and
      WebCrypto) only through Dafny methods, so every static member of those
      modules that calls a trait method, directly or through another member
      (Run, Perform*), becomes `static async` and each of its call sites gets
      `await`. Dafny emits a method call as the statement `_outN = X(...)`
      (`X(...);` alone when it returns nothing), so those are the lines
      rewritten; a call of an async member anywhere
      else (an expression, a function, another module) fails the run. Step,
      EHBP and the kit stay synchronous.
  py: Seq holds every sequence as a list, so bytes cross the boundary as boxed
      ints and every slice or concat is a list<->bytes conversion (~300x per
      frame). For byte input the backing store stays `bytes`; indexing and
      iteration yield the same ints and equality with a list-backed byte
      sequence compares element-wise. `bytes(seq)` and `SeqOfStr` are the
      port's conversions the runtime lacked (Seq(bytes) and VerbatimString
      are its own). An int index on a list- or bytes-backed Seq returns the
      element before the isinstance chain (the cores' s[i]: half the
      verifier's time was that chain), a slice of a list-backed Seq is the
      list's own slice (a C copy, where the lazy Slice is a generator per
      element when read), and a one-dimensional Array is the list itself,
      so a[i] and a[i] := v are list operations.
  go: every sequence element is an interface{} (16 bytes per byte, scanned by
      the GC), so a 128 KiB chunk costs 2 MiB of pointerful heap and the
      collector throttles the server. SeqOfBytes builds a []byte-backed
      ImmutableArray (GoByteArray) instead; slices share it, a concatenation
      of byte arrays flattens to bytes, ToByteArray copies leaf by leaf, and
      the places that assumed the boxed array accept any ImmutableArray.
  all: the generated printer (Go String, JS toString, Python __dafnystr__ and
      __repr__, Rust DafnyPrint and Debug, Java toString) of every constructor
      in SECRET_TYPES is replaced by "<Module>.<Datatype>.<Ctor>(<redacted>)",
      so a logged value cannot expose key material. Containers (State,
      Response.Body, SessionStore, HpkeOut...) print those fields through the
      constructor's own printer, so they are safe without a patch. Equality
      and hashing are untouched."""
import re
import sys
from pathlib import Path

# Constructors whose fields hold key material: the X25519 private scalar or
# shared secret, HKDF inputs and outputs, AEAD keys, the exporter secret and the
# Token. Declared in shared/kit/Hkdf.dfy (Kit.Hkdf), ehbp/core.dfy (EHBP),
# ehbp/events.dfy (EHBPEvents) and ehbp/server.dfy (EHBPServer, in
# the Go bundle only); a new secret-bearing constructor must be added here.
SECRET_TYPES = {
    "Kit.Hkdf.Job.JExtract",  # salt and ikm (shared secret)
    "Kit.Hkdf.Job.JExpand",  # prk, acc, prev
    "Kit.Hkdf.JobOut.Output",  # the HKDF output (secret, key, nonce, exporter secret)
    "EHBP.Token.Token",  # exportedSecret
    "EHBPEvents.Event.RandomResult",  # the client's ephemeral scalar skE
    "EHBPEvents.Event.X25519Result",  # the DH shared secret
    "EHBPEvents.Event.HmacResult",  # HKDF prk and key blocks
    "EHBPEvents.Action.PublishToken",  # exportedSecret
    "EHBPEvents.Action.X25519",  # scalar
    "EHBPEvents.Action.HmacSha256",  # key (salt or prk), data (ikm, previous block)
    "EHBPEvents.Action.AeadSeal",  # key
    "EHBPEvents.Action.AeadOpen",  # key
    "EHBPEvents.Ctx.Ctx",  # key, baseNonce, exporterSecret
    "EHBPEvents.Hpke.HEnc",  # skE
    "EHBPEvents.Hpke.HSchedule",  # shared, secret, key, baseNonce, job
    "EHBPEvents.RespKdf.RespKdf",  # prk, key, job (the response key derivation, client and server)
    "EHBPServer.SEvent.X25519Result",  # the DH shared secret
    "EHBPServer.SEvent.HmacResult",  # HKDF prk and key blocks
    "EHBPServer.SAction.X25519",  # the server's private key
    "EHBPServer.SAction.HmacSha256",  # key, data
    "EHBPServer.SAction.AeadSeal",  # key
    "EHBPServer.SAction.AeadOpen",  # key
    "EHBPServer.Phase.AwaitNonce",  # the exported response secret
    "EHBPServer.SState.SState",  # sk, ctx
}

# One rule per backend: (printer regex, redacted form), with {q} the escaped
# constructor name and {n} the plain one; the regex spans from the opening
# "<name>(" to the closing ")" of the generated printer.
REDACT = {
    # `data` is the type switch's binding; Go rejects it unused once every case is redacted.
    "go": (r'return "{q}" \+ "\(" \+ .*\)"', '_ = data\n\t\t\treturn "{n}(<redacted>)"'),
    "js": (r'"{q}" \+ "\(" \+ .*\)"', '"{n}(<redacted>)"'),
    "py": (r"return f'{q}\(.*\)'", "return '{n}(<redacted>)'\n    __repr__ = __dafnystr__"),
    "rs": (r'write!\(_formatter, "{q}\("\)\?;\n(?:.*\n)*?\s*write!\(_formatter, "\)"\)\?;\n',
           'write!(_formatter, "{n}(<redacted>)")?;\n'),
    "java": (r's\.append\("{q}"\);\n    s\.append\("\("\);\n(?:.*\n)*?    s\.append\("\)"\);\n',
             's.append("{n}(<redacted>)");\n'),
}

JS = [
    (
        """const BigNumber = require('bignumber.js');
BigNumber.config({ MODULO_MODE: BigNumber.EUCLID })
""",
        Path(__file__).with_name("bigint-shim.js").read_text(),
    ),
    (
        """    static UnicodeFromString(s) {
      return new Seq(...([...s].map(c => new _dafny.CodePoint(c.codePointAt(0)))))
    }""",
        """    static UnicodeFromString(s) {
      const r = new Seq();
      for (const c of s) r.push(new _dafny.CodePoint(c.codePointAt(0)));
      return r;
    }""",
    ),
    (
        """        // ordinary concatenation
        let r = Seq.of(...a);
        r.push(...b);
        return r;""",
        """        // ordinary concatenation
        if (a.length === 0) return b;
        if (b.length === 0) return a;
        if (a instanceof Uint8Array && b instanceof Uint8Array) {
          const r = new _dafny.Bytes(a.length + b.length);
          r.set(a);
          r.set(b, a.length);
          return r;
        }
        const r = new Seq(a.length + b.length);
        for (let i = 0; i < a.length; i++) r[i] = a[i];
        for (let i = 0; i < b.length; i++) r[a.length + i] = b[i];
        return r;""",
    ),
    (
        """        let t = s.slice();
        t[i] = v;""",
        """        let t = s instanceof Uint8Array ? new _dafny.Bytes(s) : s.slice();
        t[i] = v;""",
    ),
    (
        """    get UniqueElements() {
      return _dafny.Set.fromElements(...this);
    }""",
        """    get UniqueElements() {
      return _dafny.Set.fromElements(...this);
    }
    slice(start = 0, end = this.length) {
      const s = Number(start), r = new Seq(Number(end) - s);
      for (let i = 0; i < r.length; i++) r[i] = this[s + i];
      return r;
    }
    toBytes() {
      const b = new Uint8Array(this.length);
      for (let i = 0; i < b.length; i++) b[i] = this[i];
      return b;
    }""",
    ),
    (
        """  $module.Map = class Map extends Array {""",
        """  // A seq<uint8> built from native bytes (the port's seq()): one byte per
  // element, slices are views, a concatenation of two stays bytes; everything
  // else (an element, |s|, equality with any Seq) behaves as Seq does.
  $module.Bytes = class Bytes extends Uint8Array {
    equals(other) {
      if (this === other) return true;
      if (this.length !== other.length) return false;
      for (let i = 0; i < this.length; i++) if (this[i] !== other[i]) return false;
      return true;
    }
    slice(start = 0, end = this.length) {
      return this.subarray(Number(start), Number(end));
    }
    toBytes() {
      return new Uint8Array(this.buffer, this.byteOffset, this.length);
    }
    toString() {
      return "[" + arrayElementsToString(this) + "]";
    }
    get Elements() {
      return this;
    }
    get UniqueElements() {
      return _dafny.Set.fromElements(...this);
    }
  }
  $module.Map = class Map extends Array {""",
    ),
]

PY = [
    (
        """    @property
    def UniqueElements(self):
        return frozenset(self.Elements)

    def VerbatimString(self, asliteral):""",
        """    @property
    def UniqueElements(self):
        return frozenset(self.Elements)

    def __bytes__(self):
        # The port's way out of a seq<uint8>: one copy, or none of a bytes-backed one.
        return bytes(self.Elements)

    def VerbatimString(self, asliteral):""",
    ),
    (
        """def SeqWithoutIsStrInference(__iterable = None):
    return Seq(__iterable, isStr = None)""",
        """def SeqWithoutIsStrInference(__iterable = None):
    return Seq(__iterable, isStr = None)

# A Python str as the core's seq<char>, the way the translated literals are built.
def SeqOfStr(s):
    return Seq(map(CodePoint, s), isStr = None)""",
    ),
    (
        """    def flatten(self):
        l = []
        q = deque([self])
        while q:
            e = q.pop()
            if isinstance(e, list) or isinstance(e, Slice):
                l += e
            elif isinstance(e, Concat):
                q.append(e.r)
                q.append(e.l)
        return l""",
        """    def flatten(self):
        parts = []
        q = deque([self])
        while q:
            e = q.pop()
            if isinstance(e, Concat):
                q.append(e.r)
                q.append(e.l)
            else:
                parts.append(e)
        if any(isinstance(p, bytes) for p in parts):
            return b"".join(p if isinstance(p, bytes) else bytes(p) for p in parts)
        l = []
        for p in parts:
            l += p
        return l""",
    ),
    (
        """            self.elems = iterable if isinstance(iterable, Concat) else (list(iterable) if iterable is not None else [])""",
        """            self.elems = iterable if isinstance(iterable, Concat) else bytes(iterable) if isinstance(iterable, (bytes, bytearray)) else (list(iterable) if iterable is not None else [])""",
    ),
    (
        """    def __getitem__(self, key):
        if isinstance(key, slice):
            start, stop, step = key.indices(len(self))
            elements = self.elems if isinstance(self.elems, Slice) else self.Elements""",
        """    def __getitem__(self, key):
        # An int index on a flat store (the hot path: every s[i] of the cores) skips the isinstance chain.
        e = self.elems
        if type(key) is int and (type(e) is list or type(e) is bytes):
            return e[key]
        if isinstance(key, slice):
            if isinstance(e, (bytes, list)):
                # A slice of a flat store is the store's own slice (a C copy for a list; a lazy Slice is a Python
                # generator per element when it is read, dearer than the copy).
                return Seq(e[key], isStr=self.isStr)
            start, stop, step = key.indices(len(self))
            elements = self.elems if isinstance(self.elems, Slice) else self.Elements""",
    ),
    (
        """class Array:
    def __init__(self, initValue, *dims):
        def create_structure(initValue, *dims):
            return [initValue if len(dims) <= 1 else create_structure(initValue, *dims[1:]) for _ in range(dims[0])]
        self.dims = list(dims)
        self.arr = create_structure(initValue, *dims)

    def __dafnystr__(self) -> str:
        return f'array{self.dims}'

    def __str__(self):
        return self.__dafnystr__()

    def length(self, i):
        return self.dims[i] if i < len(self.dims) else None

    def __len__(self):
        return self.length(0)
""",
        """class Array(list):
    # A one-dimensional array is the list itself, so a[i] and a[i] := v stay in C (every array of the cores);
    # a multi-dimensional one is ArrayN, the runtime's nested lists. Arrays compare by reference, as in Dafny.
    def __new__(cls, initValue, *dims):
        return list.__new__(ArrayN if len(dims) > 1 else cls)

    def __init__(self, initValue, *dims):
        self.dims = list(dims)
        list.__init__(self, [initValue] * dims[0])

    def __eq__(self, other):
        return self is other

    __hash__ = object.__hash__

    def __dafnystr__(self) -> str:
        return f'array{self.dims}'

    def __str__(self):
        return self.__dafnystr__()

    def length(self, i):
        return self.dims[i] if i < len(self.dims) else None

class ArrayN(Array):
    def __init__(self, initValue, *dims):
        def create_structure(initValue, *dims):
            return [initValue if len(dims) <= 1 else create_structure(initValue, *dims[1:]) for _ in range(dims[0])]
        self.dims = list(dims)
        self.arr = create_structure(initValue, *dims)

    def __len__(self):
        return self.length(0)
""",
    ),
    (
        """    def __eq__(self, other: object) -> bool:
        return self.Elements == other.Elements""",
        """    def __eq__(self, other: object) -> bool:
        a, b = self.Elements, other.Elements
        return a == b if type(a) is type(b) else list(a) == list(b)""",
    ),
]

GO = [
    (
        """	l := left.ToArray().(GoNativeArray).contents
	r := right.ToArray().(GoNativeArray).contents
	if IsEqualityComparable(l[0]) {""",
        """	lb, lok := left.ToArray().(GoByteArray)
	rb, rok := right.ToArray().(GoByteArray)
	if lok && rok {
		return slices.Equal(lb.contents[:index], rb.contents[:index])
	}
	if lok || rok {
		for i := uint32(0); i < index; i++ {
			if !AreEqual(left.Select(i), right.Select(i)) {
				return false
			}
		}
		return true
	}
	l := left.ToArray().(GoNativeArray).contents
	r := right.ToArray().(GoNativeArray).contents
	if IsEqualityComparable(l[0]) {""",
    ),
    (
        """func SeqOfBytes(values []byte) Sequence {
	arr := make([]interface{}, len(values))
	for i, v := range values {
		arr[i] = v
	}
	return SeqFromArray(arr, false)
}""",
        """func SeqOfBytes(values []byte) Sequence {
	result := New_ArraySequence_()
	result.Ctor__(GoByteArray{contents: slices.Clone(values)}, false)
	return result
}

// A GoByteArray is an ImmutableArray over a Go byte slice: a byte sequence
// built from native bytes stays unboxed (one byte per element, nothing for
// the GC to scan) and its slices share the storage.
type GoByteArray struct {
	contents []byte
}

func (array GoByteArray) Length() uint32 {
	return uint32(len(array.contents))
}

func (array GoByteArray) Select(i uint32) interface{} {
	return array.contents[i]
}

func (array GoByteArray) Subarray(lo uint32, hi uint32) ImmutableArray {
	return GoByteArray{contents: array.contents[lo:hi]}
}

// Bytes is the backing slice; the sequence is immutable, so do not write to it.
func (array GoByteArray) Bytes() []byte {
	return array.contents
}

func (array GoByteArray) String() string {
	return "dafny.GoByteArray"
}

// ConcatBytes flattens a sequence whose leaves are all byte arrays into one
// byte slice; false when some leaf is boxed.
func ConcatBytes(seq Sequence) ([]byte, bool) {
	return appendByteLeaves(make([]byte, 0, seq.Cardinality()), seq)
}

func appendByteLeaves(out []byte, seq Sequence) ([]byte, bool) {
	switch v := seq.(type) {
	case *LazySequence:
		return appendByteLeaves(out, v.Box().Get().(Sequence))
	case *ConcatSequence:
		if out, ok := appendByteLeaves(out, v.Left()); ok {
			return appendByteLeaves(out, v.Right())
		}
	case *ArraySequence:
		if arr, ok := v.Values().(GoByteArray); ok {
			return append(out, arr.contents...), true
		}
	}
	return nil, false
}""",
    ),
    (
        """func ToByteArray(x Sequence) []byte {
	nativeArray := x.ToArray().(GoNativeArray)
	arr := make([]byte, len(nativeArray.contents))
	for i, v := range nativeArray.contents {
		arr[i] = v.(byte)
	}
	return arr
}""",
        """func ToByteArray(x Sequence) []byte {
	return appendBytes(make([]byte, 0, x.Cardinality()), x)
}

// appendBytes copies a sequence leaf by leaf: flattening a lazy concatenation
// of a boxed leaf (a frame header) and a byte-backed one (ciphertext) through
// ToArray would box every byte (16 bytes each). A byte-backed leaf is one append.
func appendBytes(out []byte, s Sequence) []byte {
	switch v := s.(type) {
	case *LazySequence:
		return appendBytes(out, v.Box().Get().(Sequence))
	case *ConcatSequence:
		return appendBytes(appendBytes(out, v.Left()), v.Right())
	}
	arr := s.ToArray()
	if b, ok := arr.(GoByteArray); ok {
		return append(out, b.contents...)
	}
	for i, n := uint32(0), arr.Length(); i < n; i++ {
		out = append(out, arr.Select(i).(byte))
	}
	return out
}""",
    ),
    (
        """func (array GoNativeArray) UpdateSubarray(i uint32, other ImmutableArray) {
	otherArray := other.(GoNativeArray)
	copy(array.contents[i:(i+otherArray.Length())], otherArray.contents)
}""",
        """func (array GoNativeArray) UpdateSubarray(i uint32, other ImmutableArray) {
	otherArray, ok := other.(GoNativeArray)
	if !ok {
		for j, n := uint32(0), other.Length(); j < n; j++ {
			array.contents[i+j] = other.Select(j)
		}
		return
	}
	copy(array.contents[i:(i+otherArray.Length())], otherArray.contents)
}""",
    ),
    (
        """func (CompanionStruct_NativeArray_) Copy(other ImmutableArray) NativeArray {
	otherArray := other.(GoNativeArray)
	contents := make([]interface{}, otherArray.Length())
	copy(contents, otherArray.contents)
	return GoNativeArray{
		contents: contents,
	}
}""",
        """func (CompanionStruct_NativeArray_) Copy(other ImmutableArray) NativeArray {
	array := GoNativeArray{contents: make([]interface{}, other.Length())}
	array.UpdateSubarray(0, other)
	return array
}""",
    ),
]

GO_FROM_DAFNY = [
    (
        """func (_this *ConcatSequence) ToArray() ImmutableArray {
	{
		var ret ImmutableArray = (ImmutableArray)(nil)
		_ = ret
		var _0_builder *Vector""",
        """func (_this *ConcatSequence) ToArray() ImmutableArray {
	{
		var ret ImmutableArray = (ImmutableArray)(nil)
		_ = ret
		if bytes, ok := ConcatBytes(_this); ok {
			ret = GoByteArray{contents: bytes}
			return ret
		}
		var _0_builder *Vector""",
    ),
]


def patch(path: Path, patches) -> None:
    if not path.exists():  # generate.sh runs before the other bundles exist
        return
    text = path.read_text()
    for i, (old, new) in enumerate(patches):
        if text.count(new) == 1:
            continue
        if text.count(old) != 1:
            sys.exit(f"{path}: patch {i} anchor not found exactly once; the Dafny runtime changed, update build/patch-runtime.py")
        text = text.replace(old, new)
    path.write_text(text)


SPREAD, UNSPREAD = "_dafny.Seq.of(...(", "_dafny.Seq.from(("


def unspread(path: Path) -> None:
    if not path.exists():  # generate.sh runs before the JS bundle exists
        return
    text = path.read_text()
    if SPREAD not in text and UNSPREAD not in text:
        sys.exit(f"{path}: no array-to-seq conversion found; the Dafny backend changed, update build/patch-runtime.py")
    text = text.replace(SPREAD, UNSPREAD)
    if "Seq.of(..." in text:
        sys.exit(f"{path}: a spread into Seq.of remains; update build/patch-runtime.py")
    path.write_text(text)


# The modules whose static members may await, and the trait methods they reach
# (Sigstore.Crypto and Verifier.Crypto in sigstore/core.dfy and verifier/core.dfy;
# EHBPEvents' Crypto, Http and Session in ehbp/events.dfy).
ASYNC_MODULES = ("Sigstore", "Verifier", "EHBPEvents")
TRAIT_METHODS = ("Sha256", "Sha384", "VerifyEcdsa", "VerifyEcdsaSha256", "VerifyEcdsaSha384", "VerifyEd25519", "VerifyRsaPssSha384",
                 "X25519", "HmacSha256", "AeadSeal", "AeadOpen", "RandomBytes", "Send", "ReadHead", "Write", "Read", "Close", "EmitPlaintext",
                 "BeginSession", "PublishToken", "ClearToken")
HEADER = re.compile(r"^    static (?:async )?(\w+)\(")
# A method call is the statement `_outN = X(...)`, or `X(...);` alone when it returns nothing.
CALL_LINE = re.compile(r"^(\s*(?:(?:_out\d+|let _outcollector\d+) = )?)(?:await )?((\w+)\.__default\.(\w+)\(|\(\w+\)\.(\w+)\()")
TRAIT_CALL = re.compile(r"\(\w+\)\.(" + "|".join(TRAIT_METHODS) + r")\(")


def asyncify(path: Path) -> None:
    if not path.exists():  # generate.sh runs before the JS bundle exists
        return
    lines = path.read_text().split("\n")
    # The __default class of each async module: (module, name) -> [first line, last line).
    members, module, start = {}, None, None
    for i, line in enumerate(lines):
        m = re.match(r"^let (\w+) = \(function\(\) \{$", line)
        if m:
            module = m.group(1) if m.group(1) in ASYNC_MODULES else None
        if module and line == "  $module.__default = class __default {":
            start = i
        if start is not None and line == "  };":
            start = None
        if start is not None and (m := HEADER.match(line)):
            end = next(j for j in range(i + 1, len(lines)) if lines[j] in ("    }", "    };"))
            members[(module, m.group(1))] = (i, end)
    if len(members) < 100:
        sys.exit(f"{path}: {len(members)} members found in {ASYNC_MODULES}; the Dafny backend changed, update build/patch-runtime.py")
    # Backward reachability from the trait calls.
    calls = {k: re.findall(r"(\w+)\.__default\.(\w+)\(", "\n".join(lines[a:b])) for k, (a, b) in members.items()}
    is_async = {k for k, (a, b) in members.items() if any(TRAIT_CALL.search(l) for l in lines[a:b])}
    while True:
        more = {k for k in members if k not in is_async and any(c in is_async for c in calls[k])}
        if not more:
            break
        is_async |= more
    # Rewrite the headers and the statement-form call sites.
    for k, (a, _) in members.items():
        if k in is_async:
            lines[a] = lines[a].replace("static ", "static async ", 1) if "static async " not in lines[a] else lines[a]
    sites = 0
    for i, line in enumerate(lines):
        m = CALL_LINE.match(line)
        if not m:
            continue
        callee = (m.group(3), m.group(4)) if m.group(3) else None
        if (callee in is_async) or (m.group(5) in TRAIT_METHODS and any(a <= i < b for (mod, _), (a, b) in members.items())):
            lines[i] = m.group(1) + "await " + line[m.end(1):].removeprefix("await ")
            sites += 1
    # Every call of an async member and every trait call is awaited; every await lies in an async member.
    for i, line in enumerate(lines):
        for m in re.finditer(r"(await )?(\w+)\.__default\.(\w+)\(", line):
            if (m.group(2), m.group(3)) in is_async and not m.group(1):
                sys.exit(f"{path}:{i + 1}: a call of the asynchronous {m.group(2)}.{m.group(3)} is not awaited; update build/patch-runtime.py")
        for m in TRAIT_CALL.finditer(line):
            if not line[:m.start()].endswith("await "):
                sys.exit(f"{path}:{i + 1}: a Crypto trait call is not awaited; update build/patch-runtime.py")
        if "await " in line and not any(a <= i < b and k in is_async for k, (a, b) in members.items()):
            sys.exit(f"{path}:{i + 1}: await outside an asynchronous member; update build/patch-runtime.py")
    path.write_text("\n".join(lines))
    print(f"asyncify: {len(is_async)} of {len(members)} members of {'/'.join(ASYNC_MODULES)} are async, {sites} call sites awaited")


def redact(path: Path, backend: str, names) -> None:
    if not path.exists():
        return
    text = path.read_text()
    pattern, redacted = REDACT[backend]
    for full in names:
        # Every backend but Rust prints a nested module by its last segment (Kit.Hkdf.Job -> Hkdf.Job).
        n = full if backend == "rs" or full.count(".") == 2 else full.split(".", 1)[1]
        new = redacted.format(n=n)
        if text.count(new) == 1:
            continue
        text, count = re.subn(pattern.format(q=re.escape(n)), lambda _: new, text)
        if count != 1 or text.count(new) != 1:
            sys.exit(f"{path}: printer of {full} not found exactly once; the Dafny backend changed, update build/patch-runtime.py")
    path.write_text(text)


def redact_all(here: Path) -> None:
    by_module = {}
    for n in SECRET_TYPES:
        by_module.setdefault(n.rsplit(".", 2)[0], []).append(n)
    client = {n for n in SECRET_TYPES if not n.startswith("EHBPServer.")}
    redact(here / "js/generated/ehbp.js", "js", client)
    redact(here / "rust/generated/src/ehbp_events.rs", "rs", client)
    for module, names in by_module.items():
        flat = module.replace(".", "_")  # a nested module (Kit.Hkdf) is Kit_Hkdf in Go and Python, Kit/Hkdf in Java
        redact(here / f"go/generated/{flat}/{flat}.go", "go", names)
        if module == "EHBPServer":
            continue  # Go only; the client bundles have no server module
        redact(here / f"python/generated/{flat}.py", "py", names)
        for n in names:
            _, datatype, ctor = n.rsplit(".", 2)
            java = here / f"kotlin/generated/{module.replace('.', '/')}/{datatype}_{ctor}.java"
            redact(java if java.exists() else java.with_name(f"{datatype}.java"), "java", [n])


# --- --native-codecs (experimental, off by default): the platform's codecs in place of the kit's compiled
# ones. Each substituted function keeps its Dafny translation under the name <Name>__dafny (the reference
# the cross-check tests run against) and gets a native body that returns the same value for every input:
# strict UTF-8 is Unicode table 3-7 in TextDecoder/WHATWG, CPython and Go alike; canonical base64 is
# checked as "the decoded bytes re-encode to the input" (exact for the alphabet, the padding and the bits
# under it, whatever the platform decoder tolerates); hex of either case; the JSON scanners run a regex over
# a native string memoized on the sequence. Rust and Java are not substituted.

JS_NATIVE_RUNTIME = [(
    "  $module.Bytes = class Bytes extends Uint8Array {",
    """  // --native-codecs (build/patch-runtime.py): the platform's codecs over the Dafny representations.
  $module.utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  $module.utf8Encoder = new TextEncoder();
  $module.literalEnd = /["\\\\\\x00-\\x1f]/g;
  $module.nonWs = /[^ \\t\\n\\r]/g;
  // The native string of a seq<char>, memoized on the sequence (a Dafny sequence is never written).
  $module.nativeStr = function(s) {
    if (typeof s === "string") return s;
    if (s.__str === undefined) {
      let r = "";
      const buf = new Uint32Array(Math.min(s.length, 8192));
      for (let i = 0; i < s.length; ) {
        const n = Math.min(buf.length, s.length - i);
        for (let k = 0; k < n; k++) buf[k] = s[i + k].value;
        r += String.fromCodePoint(...(n === buf.length ? buf : buf.subarray(0, n)));
        i += n;
      }
      s.__str = r;
    }
    return s.__str;
  };
  $module.seqOfStr = function(str) { const r = _dafny.Seq.UnicodeFromString(str); r.__str = str; return r; };
  $module.bytesOf = (b) => (b instanceof Uint8Array ? b : Uint8Array.from(b));
  $module.bytesSeq = (u8) => new _dafny.Bytes(u8.buffer, u8.byteOffset, u8.length);
  const B = typeof Buffer === "function" ? Buffer : null;  // Node; the browser takes atob/btoa and loops
  $module.b64decode = (str) => (B ? B.from(str, "base64") : Uint8Array.from(atob(str), (c) => c.charCodeAt(0)));
  $module.b64encode = (u8) => (B ? B.from(u8.buffer, u8.byteOffset, u8.length).toString("base64") : btoa(Array.from(u8, (x) => String.fromCharCode(x)).join("")));
  $module.hexdecode = (str) => (B ? B.from(str, "hex") : Uint8Array.from({ length: str.length / 2 }, (_, i) => parseInt(str.substr(2 * i, 2), 16)));
  $module.hexencode = (u8) => (B ? B.from(u8.buffer, u8.byteOffset, u8.length).toString("hex") : Array.from(u8, (x) => x.toString(16).padStart(2, "0")).join(""));
  $module.Bytes = class Bytes extends Uint8Array {""",
)]

# (module, header line, native body) per JS function; the module scopes the header (DecodeStrict and Encode
# exist in Kit_Utf8Strict and Kit_Base64, AsciiBytes in Sigstore and Verifier).
JS_NATIVE = [
    ("Kit_Utf8Strict", "    static DecodeStrict(b) {", """      let str;
      try { str = _dafny.utf8Decoder.decode(_dafny.bytesOf(b)); } catch (e) { return Std_Wrappers.Option.create_None(); }
      return Std_Wrappers.Option.create_Some(_dafny.seqOfStr(str));"""),
    ("Kit_Utf8Strict", "    static Encode(s) {", """      return _dafny.bytesSeq(_dafny.utf8Encoder.encode(_dafny.nativeStr(s)));"""),
    ("Kit_Base64", "    static Encode(b) {", """      return _dafny.seqOfStr(_dafny.b64encode(_dafny.bytesOf(b)));"""),
    ("Kit_Base64", "    static DecodeStrict(s) {", """      const str = _dafny.nativeStr(s);
      let u8 = null;
      try { if (str.length % 4 === 0) u8 = _dafny.b64decode(str); } catch (e) { u8 = null; }
      // Canonical (alphabet, padding, zero bits under it) iff the bytes re-encode to the input.
      if (u8 === null || _dafny.b64encode(u8) !== str) return Std_Wrappers.Option.create_None();
      return Std_Wrappers.Option.create_Some(_dafny.bytesSeq(u8));"""),
    ("Kit_Hex", "    static DecodeHex(s) {", """      const str = _dafny.nativeStr(s);
      if (str.length % 2 !== 0 || !/^[0-9A-Fa-f]*$/.test(str)) return Std_Wrappers.Option.create_None();
      return Std_Wrappers.Option.create_Some(_dafny.bytesSeq(_dafny.hexdecode(str)));"""),
    ("Kit_Hex", "    static EncodeHex(b) {", """      return _dafny.seqOfStr(_dafny.hexencode(_dafny.bytesOf(b)));"""),
    ("Kit_Json", "    static LiteralEnd(s, i) {", """      const str = _dafny.nativeStr(s);
      if (str.length !== s.length) return Kit_Json.__default.LiteralEnd__dafny(s, i);  // an astral character: UTF-16 indices differ
      _dafny.literalEnd.lastIndex = i.toNumber();
      const m = _dafny.literalEnd.exec(str);
      return new BigNumber(m === null ? str.length : m.index);"""),
    ("Kit_Json", "    static SkipWs(s, i) {", """      const str = _dafny.nativeStr(s);
      if (str.length !== s.length) return Kit_Json.__default.SkipWs__dafny(s, i);
      _dafny.nonWs.lastIndex = i.toNumber();
      const m = _dafny.nonWs.exec(str);
      return new BigNumber(m === null ? str.length : m.index);"""),
    ("Sigstore", "    static AsciiBytes(s) {", """      return _dafny.bytesSeq(_dafny.utf8Encoder.encode(_dafny.nativeStr(s).replace(/[^\\x00-\\x7f]/gu, "?")));"""),
    ("Sigstore", "    static Lines(s) {", """      const r = new _dafny.Seq();
      for (const line of _dafny.nativeStr(s).split("\\n")) r.push(_dafny.seqOfStr(line));
      return r;"""),
]
JS_NATIVE_EXPORTS = "\nObject.assign(module.exports, { Kit_Utf8Strict, Kit_Base64, Kit_Json });\n"

PY_NATIVE_RUNTIME = [(
    """def SeqOfStr(s):
    return Seq(map(CodePoint, s), isStr = None)""",
    """def SeqOfStr(s):
    return Seq(map(CodePoint, s), isStr = None)

# --native-codecs (build/patch-runtime.py): the platform's codecs over the Dafny representations.
import base64 as _base64
import re as _re
_LITERAL_END = _re.compile(r'["\\\\\\x00-\\x1f]')
_NON_WS = _re.compile(r'[^ \\t\\n\\r]')

def native_str(s):
    \"\"\"The str of a seq<char>, memoized on the sequence (a Dafny sequence is never written).\"\"\"
    if isinstance(s, str):
        return s
    try:
        return s._str
    except AttributeError:
        s._str = r = ''.join(s.Elements)
        return r

def seq_of_str(s):
    r = SeqOfStr(s)
    r._str = s
    return r""",
)]

PY_NATIVE = [
    ("Kit_Utf8Strict", "    def DecodeStrict(b):", """        try:
            s = bytes(b).decode('utf-8')
        except UnicodeDecodeError:
            return Std_Wrappers.Option_None()
        return Std_Wrappers.Option_Some(_dafny.seq_of_str(s))"""),
    ("Kit_Utf8Strict", "    def Encode(s):", """        return _dafny.Seq(_dafny.native_str(s).encode('utf-8'))"""),
    ("Kit_Base64", "    def Encode(b):", """        return _dafny.seq_of_str(_dafny._base64.b64encode(bytes(b)).decode('ascii'))"""),
    ("Kit_Base64", "    def DecodeStrict(s):", """        text = _dafny.native_str(s)
        try:
            out = _dafny._base64.b64decode(text, validate=True) if len(text) % 4 == 0 else None
        except ValueError:  # binascii.Error, or a non-ASCII character
            out = None
        # Canonical (alphabet, padding, zero bits under it) iff the bytes re-encode to the input.
        if out is None or _dafny._base64.b64encode(out).decode('ascii') != text:
            return Std_Wrappers.Option_None()
        return Std_Wrappers.Option_Some(_dafny.Seq(out))"""),
    ("Kit_Hex", "    def DecodeHex(s):", """        text = _dafny.native_str(s)
        try:
            out = bytes.fromhex(text)
        except ValueError:
            return Std_Wrappers.Option_None()
        if len(out) * 2 != len(text):  # fromhex skips whitespace
            return Std_Wrappers.Option_None()
        return Std_Wrappers.Option_Some(_dafny.Seq(out))"""),
    ("Kit_Hex", "    def EncodeHex(b):", """        return _dafny.seq_of_str(bytes(b).hex())"""),
    ("Kit_Json", "    def LiteralEnd(s, i):", """        m = _dafny._LITERAL_END.search(_dafny.native_str(s), i)
        return m.start() if m else len(s)"""),
    ("Kit_Json", "    def SkipWs(s, i):", """        m = _dafny._NON_WS.search(_dafny.native_str(s), i)
        return m.start() if m else len(s)"""),
    ("Sigstore", "    def AsciiBytes(s):", """        return _dafny.Seq(_dafny.native_str(s).encode('ascii', 'replace'))"""),
    ("Sigstore", "    def Lines(s):", """        return _dafny.Seq([_dafny.seq_of_str(line) for line in _dafny.native_str(s).split('\\n')])"""),
]

GO_NATIVE_RUNTIME = [(
    'import (\n\t"fmt"\n',
    'import (\n\t"fmt"\n\t"strings"\n',
), (
    "func SeqOfString(str string) Sequence {",
    """// NativeString is the Go string of a seq<char> (--native-codecs, build/patch-runtime.py).
func NativeString(s Sequence) string {
	var sb strings.Builder
	sb.Grow(int(s.Cardinality()))
	for next := Iterate(s); ; {
		c, ok := next()
		if !ok {
			return sb.String()
		}
		sb.WriteRune(rune(c.(CodePoint)))
	}
}

func SeqOfString(str string) Sequence {""",
)]

# (module, imports, header, body); the scanners and the Sigstore helpers are already uint32 loops in Go
# and a native string per call would be a copy per call, so only the codecs are substituted.
GO_NATIVE = [
    ("Kit_Utf8Strict", ["unicode/utf8"], "func (_static *CompanionStruct_Default___) DecodeStrict(b _dafny.Sequence) m_Std_Wrappers.Option {", """	bs := _dafny.ToByteArray(b)
	if !utf8.Valid(bs) {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	}
	return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.UnicodeSeqOfUtf8Bytes(string(bs)))"""),
    ("Kit_Utf8Strict", [], "func (_static *CompanionStruct_Default___) Encode(s _dafny.Sequence) _dafny.Sequence {", """	return _dafny.SeqOfBytes([]byte(_dafny.NativeString(s)))"""),
    ("Kit_Base64", ["encoding/base64"], "func (_static *CompanionStruct_Default___) Encode(b _dafny.Sequence) _dafny.Sequence {", """	return _dafny.UnicodeSeqOfUtf8Bytes(base64.StdEncoding.EncodeToString(_dafny.ToByteArray(b)))"""),
    ("Kit_Base64", [], "func (_static *CompanionStruct_Default___) DecodeStrict(s _dafny.Sequence) m_Std_Wrappers.Option {", """	str := _dafny.NativeString(s)
	out, err := base64.StdEncoding.Strict().DecodeString(str)
	// Strict still skips newlines: canonical iff the bytes re-encode to the input.
	if err != nil || base64.StdEncoding.EncodeToString(out) != str {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	}
	return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.SeqOfBytes(out))"""),
    ("Kit_Hex", ["encoding/hex"], "func (_static *CompanionStruct_Default___) DecodeHex(s _dafny.Sequence) m_Std_Wrappers.Option {", """	out, err := hex.DecodeString(_dafny.NativeString(s))
	if err != nil {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	}
	return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.SeqOfBytes(out))"""),
    ("Kit_Hex", [], "func (_static *CompanionStruct_Default___) EncodeHex(b _dafny.Sequence) _dafny.Sequence {", """	return _dafny.UnicodeSeqOfUtf8Bytes(hex.EncodeToString(_dafny.ToByteArray(b)))"""),
]


def substitute(text: str, header: str, body: str, close: str, decorator: str = "") -> str:
    """Gives the function at header the native body and keeps its translation as <Name>__dafny."""
    name = re.search(r"(\w+)\(", header.split("CompanionStruct_Default___) ")[-1]).group(1)
    renamed = decorator + header.replace(f"{name}(", f"{name}__dafny(", 1)
    new = f"{header}\n{body}\n{close}\n{renamed}"
    if text.count(new) == 1:
        return text
    if text.count(header) != 1:
        sys.exit(f"--native-codecs: {header!r} not found exactly once; the Dafny backend changed, update build/patch-runtime.py")
    return text.replace(header, new)


def native_codecs_py(gen: Path) -> None:
    """The Python substitutions on one translated bundle (the port's, or a fixture runner's copy)."""
    patch(gen / "_dafny/__init__.py", PY_NATIVE_RUNTIME)
    for module, header, body in PY_NATIVE:
        path = gen / f"{module}.py"
        if path.exists():  # a fixture runner's copy of the Sigstore core has no Verifier
            path.write_text(substitute(path.read_text(), header, body, "", "    @staticmethod\n"))


def native_codecs(here: Path) -> None:
    js = here / "js/generated/ehbp.js"
    if js.exists():
        patch(js, JS_NATIVE_RUNTIME)
        text = js.read_text()
        for module, header, body in JS_NATIVE:
            start = text.index(f"let {module} = (function() {{\n")
            end = text.index("\nlet ", start + 1)
            text = text[:start] + substitute(text[start:end], header, body, "    }") + text[end:]
        if JS_NATIVE_EXPORTS not in text:
            text += JS_NATIVE_EXPORTS
        js.write_text(text)
    if (here / "python/generated").exists():
        native_codecs_py(here / "python/generated")
    go = here / "go/generated"
    if go.exists():
        patch(go / "dafny/dafny.go", GO_NATIVE_RUNTIME)
        for module, imports, header, body in GO_NATIVE:
            path = go / module / f"{module}.go"
            text = substitute(path.read_text(), header, body, "}")
            for imp in imports:
                if f'\t"{imp}"\n' not in text:
                    text = text.replace("import (\n", f'import (\n\t"{imp}"\n', 1)
            path.write_text(text)
    print("native-codecs: substituted", len(JS_NATIVE), "JS,", len(PY_NATIVE), "Python and", len(GO_NATIVE), "Go functions")


if __name__ == "__main__":
    here = Path(__file__).resolve().parent.parent / "ports"
    patch(here / "js/generated/ehbp.js", JS)
    unspread(here / "js/generated/ehbp.js")
    asyncify(here / "js/generated/ehbp.js")
    patch(here / "python/generated/_dafny/__init__.py", PY)
    patch(here / "go/generated/dafny/dafny.go", GO)
    patch(here / "go/generated/dafny/dafnyFromDafny.go", GO_FROM_DAFNY)
    redact_all(here)
    if "--native-codecs" in sys.argv[1:]:
        native_codecs(here)
