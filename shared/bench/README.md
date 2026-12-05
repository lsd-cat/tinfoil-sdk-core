# shared/bench

`constructs.dfy` is the construct benchmark: one compiled kernel per Dafny
construct (a sequence read, an array read, a concatenation per step, a slice
per step, a comprehension, bounded and unbounded loops, recursion, an
`Option` and a datatype match per step, the kit's UTF-8 and base64 decoders)
over one million bytes, each returning a checksum. `Main kernel reps n` runs
one kernel and prints `kernel reps n checksum`; it has no clock.

`conformance/tools/bench_constructs.py` translates it for Go, JavaScript,
Python, Rust and Java, times each kernel on the stock runtime and on the one
`build/patch-runtime.py` produces, and writes `results.json` here and the
table of `docs/constructs.md`. The program is never part of a port bundle.

Verify it with `dafny verify shared/bench/constructs.dfy`.
