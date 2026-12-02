# Vendored Dafny standard library

Five modules of the Dafny standard library at tag `v4.11.0` of
https://github.com/dafny-lang/dafny (`Source/DafnyStandardLibraries/src/Std`),
under the upstream `LICENSE.txt` (MIT), pruned to the declarations our sources
reach. `KEEP` is that list, computed by `../prune.py --keep` (the closure of
every declaration of `ehbp/*.dfy, sigstore/*.dfy` and `shared/kit/*.dfy` through the Std files, lemmas a kept proof
names included; `check.py dead` fails when it is stale). `sync.sh [tag]`
re-copies the files verbatim from the tag and runs `../prune.py --std`, which
deletes every declaration outside `KEEP` (a datatype member goes with its
datatype); nothing here is edited by hand.

| File | Module | Kept |
| --- | --- | --- |
| `Wrappers.dfy` | `Std.Wrappers` | `Option`, `Result<T, Fault>` (`Success` / `Failure`), without their members (the core never uses `:-`) |
| `BoundedInts.dfy` | `Std.BoundedInts` | `uint8` .. `uint64`, `byte`, `bytes` and the `TWO_TO_THE_*` bounds they name |
| `Math.dfy` | `Std.Math` | `Min`, `Max` |
| `Collections/Seq.dfy` | `Std.Collections.Seq` | `Repeat`, `Last` (tests), `Flatten` (named by the framing proofs) |
| `Relations.dfy` | `Std.Relations` | nothing (ghost only; imported by `Seq`) |

The core `include`s these files, so every backend compiles them into its
bundle (the Rust backend has no prebuilt standard library, which rules out
`--standard-libraries`; `--library` would skip code generation): pruning
them is what keeps `Outcome`, `int128`, `MergeSortBy` and the rest out of
the SDKs. `dafny verify` does not verify included files unless
`--verify-included-files` is passed, so the gate never re-verifies them.
Verified once:

```
dafny verify Wrappers.dfy BoundedInts.dfy Math.dfy Relations.dfy Collections/Seq.dfy
```
