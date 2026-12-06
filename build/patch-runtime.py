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
      ArrayRangeToSeq (the cores' `a[..n]` of a uint8 or char array: every
      decoder's output) builds a GoByteArray or a GoCodePointArray from the
      array's elements instead of boxing each one twice (the anySlice copy,
      then SeqOf's); equality of a pair that is not both native compares
      element by element.
  rs: inside a nested module (every Kit.* module) the Rust backend emits a
      newtype literal as `truncate!(int!(34), u32)`, a length taken as a
      newtype as `truncate!(s.cardinality(), u32)` and a sequence read at a
      native index as `s.get(&int!((&i).clone()))`: a heap integer (Arc<BigInt>)
      allocated and dropped per literal, per length and per read, so a uint32
      loop in the kit paid five allocations per character. They become the
      native forms (`34u32`, `s.cardinality_usize() as u32`,
      `s.get_usize(i as usize)`), the same values: the literal fits the
      newtype (verified), the length is below the newtype's range (guarded),
      and a native index converts to usize exactly as the integer did.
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
    "EHBPEvents.Event.MlKemEncapsResult",  # the ML-KEM shared secret
    "EHBPEvents.Event.Sha3Result",  # the X-Wing shared secret
    "EHBPEvents.Event.HmacResult",  # HKDF prk and key blocks
    "EHBPEvents.Action.PublishToken",  # exportedSecret
    "EHBPEvents.Action.X25519",  # scalar
    "EHBPEvents.Action.Sha3",  # the X-Wing combiner input: both shared secrets
    "EHBPEvents.Action.HmacSha256",  # key (salt or prk), data (ikm, previous block)
    "EHBPEvents.Action.AeadSeal",  # key
    "EHBPEvents.Action.AeadOpen",  # key
    "EHBPEvents.Ctx.Ctx",  # key, baseNonce, exporterSecret
    "EHBPEvents.Hpke.HEnc",  # skE
    "EHBPEvents.Hpke.HEncaps",  # ssX
    "EHBPEvents.Hpke.HDecaps",  # ssM
    "EHBPEvents.Hpke.HSchedule",  # shared, secret, key, baseNonce, job
    "EHBPEvents.RespKdf.RespKdf",  # prk, key, job (the response key derivation, client and server)
    "EHBPServer.SEvent.X25519Result",  # the DH shared secret
    "EHBPServer.SEvent.MlKemDecapsResult",  # the ML-KEM shared secret
    "EHBPServer.SEvent.Sha3Result",  # the X-Wing shared secret
    "EHBPServer.SEvent.HmacResult",  # HKDF prk and key blocks
    "EHBPServer.SAction.X25519",  # the server's private key
    "EHBPServer.SAction.MlKem768Decaps",  # the server's ML-KEM seed
    "EHBPServer.SAction.Sha3",  # both shared secrets
    "EHBPServer.SAction.HmacSha256",  # key, data
    "EHBPServer.SAction.AeadSeal",  # key
    "EHBPServer.SAction.AeadOpen",  # key
    "EHBPServer.Phase.AwaitNonce",  # the exported response secret
    "EHBPServer.Phase.DecapHybrid",  # the server's X25519 scalar
    "EHBPServer.KeyPair.KeyPair",  # sk
    "EHBPServer.SState.SState",  # keys, ctx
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
	_, lnative := left.ToArray().(GoNativeArray)
	_, rnative := right.ToArray().(GoNativeArray)
	if !lnative || !rnative {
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

// A GoCodePointArray is an ImmutableArray over code points: a string the cores
// build in a char array (every decoder's text) stays four bytes per character,
// nothing for the GC to scan; an ASCII element boxes without allocating.
type GoCodePointArray struct {
	contents []CodePoint
}

func (array GoCodePointArray) Length() uint32 {
	return uint32(len(array.contents))
}

func (array GoCodePointArray) Select(i uint32) interface{} {
	return array.contents[i]
}

func (array GoCodePointArray) Subarray(lo uint32, hi uint32) ImmutableArray {
	return GoCodePointArray{contents: array.contents[lo:hi]}
}

func (array GoCodePointArray) String() string {
	return "dafny.GoCodePointArray"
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

GO.append(
    (
        """	anySlice := array.anySlice(lo, hi)
	seq := SeqOf(anySlice...)
	seq.IsString_set_(isString)
	return seq
}""",
        """	iLo, iHi := 0, array.dimensionLength(0)
	if !lo.IsNilInt() {
		iLo = lo.Int()
	}
	if !hi.IsNilInt() {
		iHi = hi.Int()
	}
	if bytes, ok := array.(*arrayForByte); ok {
		seq := New_ArraySequence_()
		seq.Ctor__(GoByteArray{contents: slices.Clone(bytes.contents[iLo:iHi])}, false)
		return seq
	}
	if chars, ok := array.(*arrayForCodePoint); ok {
		seq := New_ArraySequence_()
		seq.Ctor__(GoCodePointArray{contents: slices.Clone(chars.contents[iLo:iHi])}, true)
		return seq
	}
	anySlice := array.anySlice(lo, hi)
	seq := SeqOf(anySlice...)
	seq.IsString_set_(isString)
	return seq
}""",
    ),
)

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


# The Rust rewrites, each (pattern, replacement); see the docstring. Applied everywhere in the bundle: the forms are
# the backend's for a native-typed operand and only ever appear with one.
RS_NATIVE = [
    (r"truncate!\(int!\((\d+)\), (u8|u16|u32|u64|usize)\)", r"\1\2"),
    (r"truncate!\(([\w.]+)\.cardinality\(\), (u8|u16|u32|u64|usize)\)", r"(\1.cardinality_usize() as \2)"),
    (r"\.get\(&int!\((\d+)\)\)", r".get_usize(\1)"),
    (r"\.get\(&int!\(\(&(\w+)\)\.clone\(\)\)\)", r".get_usize(\1 as usize)"),
    (r"\.get\(&int!\(\(&(\([^()]*\))\)\.clone\(\)\)\)", r".get_usize(\1 as usize)"),
]


def native_ints(path: Path) -> None:
    if not path.exists():  # generate.sh runs before the Rust bundle exists
        return
    text = path.read_text()
    counts = []
    for pattern, replacement in RS_NATIVE:
        text, n = re.subn(pattern, replacement, text)
        counts.append(n)
    if not any(counts) and "cardinality_usize() as" not in text:
        sys.exit(f"{path}: no bigint wrapper of a native operand found; the Dafny backend changed, update build/patch-runtime.py")
    path.write_text(text)
    print(f"native_ints: {sum(counts)} Rust bigint wrappers rewritten ({', '.join(map(str, counts))})")


# The modules whose static members may await, and the trait methods they reach
# (Sigstore.Crypto and Verifier.Crypto in sigstore/core.dfy and verifier/core.dfy;
# EHBPEvents' Crypto, Http and Session in ehbp/events.dfy).
ASYNC_MODULES = ("Sigstore", "Verifier", "EHBPEvents")
TRAIT_METHODS = ("Sha256", "Sha384", "VerifyEcdsa", "VerifyEcdsaSha256", "VerifyEcdsaSha384", "VerifyEd25519", "VerifyRsaPssSha384",
                 "X25519", "MlKem768Encaps", "Sha3", "HmacSha256", "AeadSeal", "AeadOpen", "RandomBytes", "Send", "ReadHead", "Write", "Read", "Close", "EmitPlaintext",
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


if __name__ == "__main__":
    here = Path(__file__).resolve().parent.parent / "ports"
    patch(here / "js/generated/ehbp.js", JS)
    unspread(here / "js/generated/ehbp.js")
    asyncify(here / "js/generated/ehbp.js")
    patch(here / "python/generated/_dafny/__init__.py", PY)
    patch(here / "go/generated/dafny/dafny.go", GO)
    patch(here / "go/generated/dafny/dafnyFromDafny.go", GO_FROM_DAFNY)
    native_ints(here / "rust/generated/src/ehbp_events.rs")
    redact_all(here)
