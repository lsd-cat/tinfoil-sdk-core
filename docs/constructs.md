# What a Dafny construct costs per backend

`shared/bench/constructs.dfy` is one compiled kernel per construct over one
million bytes. `conformance/tools/bench_constructs.py` translates it with the
flags of `build/generate-events.sh`, builds it, and times each kernel on the
stock runtime and on the one `build/patch-runtime.py` produces. The question
it answers: which runtime patches a Dafny-side style can replace.

## 1. How it is measured

Dafny has no clock. A cell is the wall time of the whole process minus the
`noop` process (same input, no work), divided by the repetitions and the
element count, in ns. Each cell is the median of 5 processes; the repetitions
are chosen so the kernel runs for about half a second. A kernel that fails at
n = 1,000,000 is retried at n/10 (the cell names its n); one that fails at
every size says why.

`patched` is the stock translation after `build/patch-runtime.py`: the bigint
shim, the `Bytes` sequence and the unspread conversions for JS, the
`bytes`-backed sequence for Python, the `GoByteArray` for Go. In that
configuration the input sequence is also built from native bytes, as a port
builds it (`INPUT` in the runner). Rust and Java have no runtime patch: one
column each (the Rust column predates `native_ints`, the rewrite of the
backend's heap-integer wrappers in a nested module; `docs/generated.md`). A checksum per kernel is compared across every cell, so a
patch that computed something else would show.

## 2. The table

<!-- constructs:begin -->
| Kernel | Unit | go stock | go patched | js stock | js patched | py stock | py patched | rs stock | java stock | go stock/patched | js stock/patched | py stock/patched |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| seqRead | ns/element | 5.266 | 4.063 | 122.266 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 5.971 | 146.157 | 172.323 | 10.311 | 0.705 | 1.3x | 20.5x | 0.8x |
| arrayRead | ns/element | 1.847 | 2.024 | 111.768 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 7.296 | 152.442 | 148.31 | 0.128 | 0.241 | 0.9x | 15.3x | 1.0x |
| seqToArrayRoundTrip | ns/element | 22.759 | 16.536 | 51.103 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 64.631 | 358.494 | 382.116 | 22.946 | 1.491 | 1.4x | 0.8x | 0.9x |
| stringCompare | ns/compare | 146.478 | 179.447 | 647.726 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 388.255 | 551.851 | 574.867 | 211.329 | 8.878 | 0.8x | 1.7x | 1.0x |
| stringMember | ns/lookup | 2241.44 | 2301.78 | 5925 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 6147.81 | 13880.3 | 14995 | 807.846 | 243.425 | 1.0x | 1.0x | 0.9x |
| bytesCompare | ns/compare | 187.77 | 176.828 | 272.492 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 192.562 | 237.026 | 240.968 | 211.038 | 3.823 | 1.1x | 1.4x | 1.0x |
| concatPerStep | ns/element | 310.017 | 349.402 | 276581 (n=10,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 222616 (n=100,000: timeout 120s at n=1,000,000) | 1599.84 | 1774.08 | 193.216 (n=10,000: fatal runtime error: stack overflow, aborting at n=1,000,000) | 131.354 | 0.9x | 1.2x | 0.9x |
| arrayBuild | ns/element | 12.668 | 9.955 | 54.264 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 69.276 | 226.849 | 215.921 | 3.268 | 3.221 | 1.3x | 0.8x | 1.1x |
| sliceLoop | ns/slice | 50.803 | 46.206 | 956.666 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 81.361 | 1206.56 | 788.958 | 47.063 | 11.829 | 1.1x | 11.8x | 1.5x |
| comprehension | ns/element | 40.867 | 45.132 | 238.86 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 98.209 | 136.209 | 169.307 | 30.741 | 6.954 | 0.9x | 2.4x | 0.8x |
| uintLoop | ns/step | 0.648 | 0.688 | 2.453 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 1.738 | 75.442 | 76.07 | 0.238 | 1.267 | 0.9x | 1.4x | 1.0x |
| intLoop | ns/step | 132.028 | 140.842 | 1414.92 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 29.787 | 78.107 | 82.233 | 71.846 | 48.357 | 0.9x | 47.5x | 0.9x |
| recursion | ns/call | 185.308 | 131.635 | 433.097 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 97.378 | 4935.2 | 7230.77 | 78.515 | 75.746 | 1.4x | 4.4x | 0.7x |
| loop | ns/step | 4.197 | 4.262 | 114.836 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 14.445 | 197.443 | 245.14 | 10.774 | 0.381 | 1.0x | 7.9x | 0.8x |
| optionPerStep | ns/element | 6.609 | 6.771 | 67.458 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 8.311 | 1574.41 | 1602.24 | 26.126 | 0.787 | 1.0x | 8.1x | 1.0x |
| datatypeMatch | ns/element | 9.816 | 9.663 | 113.914 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 19.835 | 2024.45 | 2039.96 | 32.99 | 7.776 | 1.0x | 5.7x | 1.0x |
| utf8Decode | ns/byte | 50.521 | 49.005 | 193.308 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 143.883 | 972.326 | 1026.73 | 55.158 | 5.976 | 1.0x | 1.3x | 0.9x |
| base64Decode | ns/char | 15.78 | 12.92 | 40.891 (n=100,000: RangeError: Maximum call stack size exceeded at n=1,000,000) | 55.891 | 513.548 | 499.4 | 102.716 | 11.388 | 1.2x | 0.7x | 1.0x |
<!-- constructs:end -->

Measured on 2026-12-05 on the Linux build server (6 cores, Go 1.26, Node 22,
Python 3.13, Rust 1.100 release, Java 21, Dafny 4.11) with another agent's
proof running beside it (load average 4 to 5): the ratios are the figures to
read, not the third digit. The JS stock cells are at n = 100,000: the stock
runtime's array-to-sequence conversion spreads the array into an argument
list (`Seq.of(...a.slice())`), which is a `RangeError: Maximum call stack
size exceeded` at one million elements, so no kernel starts at that size.
The `unspread` patch is what lets a port build a sequence of that length.
`concatPerStep` is the other failure: at one million elements it is a
quadratic copy in JS (stock: 277 µs per element at 10,000; patched: a 120 s
timeout) and a stack overflow in Rust (the lazy concatenation tree is
flattened recursively), so those cells are at smaller n. The recursion kernel
(depth 10,000) ran everywhere, Python included (the Dafny runtime raises the
recursion limit); the port's Kotlin adapter still needed an 8 MiB thread
stack for the TDX issuer chain, so the depth is the limit to watch.

## 3. Reading

Cheap everywhere: a bounded-int loop step (0.2 to 2.5 ns, Python 75 ns), an
indexed read of a sequence or an array (0.1 to 10 ns on Go, Rust, Java and
patched JS), a preallocated array built and converted once (3 to 23 ns per
element, the conversion included), an `Option` or a five-constructor
datatype built and matched per element (1 to 33 ns on the compiled
backends). Dear everywhere: an unbounded `int` or `nat` loop index (130 ns
Go, 72 ns Rust, 48 ns Java, 30 ns patched JS, 1.4 µs stock JS) against
under 1.3 ns bounded, the one lever that is 50x to 300x on every backend; a
string member lookup over ten names (2.2 µs Go, 6 µs JS, 14 µs Python, 0.8
µs Rust, 0.24 µs Java) and a 64-character string compare (150 to 650 ns)
against a few hundred ns for the same bytes; a slice per step (50 ns Go and
Rust, 80 ns patched JS, 1 µs stock JS and Python); a recursive call (30 to
50 times a loop step: 185 ns against 4 ns in Go, 97 against 14 in patched
JS, 4.9 µs against 0.2 µs in Python); a concatenation per step (130 to 350
ns on Go, Rust and Java, quadratic in JS).

Per backend:

| Backend | Reading |
| --- | --- |
| Go | The `GoByteArray` patch changes nothing in these kernels (ratios 0.8x to 1.4x, noise): the sequences here are built by Dafny code, which boxes each byte, and the patch only unboxes what the port hands in. Reads cost 5 ns per element boxed, 2 ns from an array. The two codecs run at 50 ns per byte (UTF-8) and 16 ns per character (base64); the UTF-8 loop pays the boxed read plus a `char` array write. |
| JS | Stock Dafny JS is as slow as Python: every integer is a bignumber.js object, a loop step with an `int` index is 1.4 µs, an indexed read 120 ns. The number shim and the `Bytes` sequence are 5x to 47x on indexed reads (20x), slices (12x), unbounded loops (47x), the small loop (8x), `Option` and datatype matches (8x and 6x) and recursion (4x); they do not help a string compare, a member lookup, an array build or the conversions (0.7x to 1.7x). The `unspread` patch is what makes a million-element sequence possible at all. Patched, the codecs are 144 ns per byte and 56 ns per character: still 3 to 4 times Go. |
| Python | The stock and patched columns are equal (0.7x to 1.5x, noise): the `bytes`-backed sequence helps a slice (1.5x) and nothing else, so Python's costs are intrinsic to the interpreter and only fewer operations help. An indexed read is 150 ns, a loop step 75 ns, an `Option` or a datatype per element 1.6 to 2 µs, a string member lookup 14 µs, the codecs 1 µs per byte and 0.5 µs per character. |
| Rust | No runtime patch (the column predates `native_ints`). The fastest reads (an array read vectorises to 0.13 ns, a bounded loop step 0.24 ns), but a sequence read is 10 ns and a string compare 211 ns: `Sequence` is an `Rc` tree and `get` clones. `base64Decode` at 103 ns per character against Go's 16 is the anomaly of the table: its loop reads four characters with `s.get(&int!(i))`, each a `DafnyInt` allocation and an `Rc` clone, where the UTF-8 loop reads one byte per step (55 ns). A `concatPerStep` of one million elements overflows the stack when the lazy tree is flattened. |
| Java | No patch. The JIT makes most kernels the fastest of the table (a sequence read 0.7 ns, a string compare 9 ns, the codecs 6 and 11 ns): a `seq<uint8>` is a byte array and `string` compare is `Arrays.equals`. The `int` loop step (48 ns, `BigInteger`) and recursion (76 ns) are the costs that remain. The 10,000-step kernels (`loop`, `recursion`) are the least precise cells here: the process is short and the JIT warm-up is in it. |

What this says about the patches: Go's and Python's byte-backed sequences
are boundary patches (a port's bytes in and out without boxing) and cannot
be replaced by Dafny-side style, but they buy nothing inside a kernel; the
JS number shim and `Bytes` are what make Dafny JS usable, and no style
replaces them; `unspread` is a correctness patch. The lever that style owns
is the loop index: `uint32` in every `by method` body.

## 4. Style rules for hot paths

What the table says to do in a `by method` body that runs per byte or per
character. `check.py constructs` counts the departures per file (warnings).

| Rule | Why |
| --- | --- |
| read the input sequence by index once, into locals or an array; never slice it per step | a slice per step allocates on every backend; `s[i]` is a bounds check and a load |
| write into a preallocated array, then one `a[..]` at the end | one copy; `acc + [x]` per step is a copy per step (quadratic in JS), a lazy tree elsewhere |
| index and count with `uint32`; keep `int` and `nat` for specs | an unbounded loop variable is a heap integer in Go, JS (the shim and bignumber.js alike), Rust and Java |
| compare and carry bytes, not strings, when the data is bytes | a `string` is a sequence of code points; its compare and `in` are per element with a boxed compare |
| a loop, not a recursive function, over a sequence | a call per element costs 10 to 100 times a loop step; the stack bounds the input in Python and JS |
| an `Option` or a small datatype per step is fine when the step does real work | a construction and a match is a few ns in Go, Rust and Java; keep it out of the inner loop in Python |
| the codecs (`Kit.Utf8Strict.DecodeStrict`, `Kit.Base64.DecodeStrict`) are the pattern: one array loop, `uint32` indices, the spec kept in the function body | the `utf8Decode` and `base64Decode` rows are those loops end to end |
