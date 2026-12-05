"""The Dafny output of build/program.dfy: the EHBP, Sigstore and verifier cores
(runtime patches included).

In a checkout the bundle is read from ports/python/generated; a wheel carries a
copy next to this file (pyproject force-include). The generated modules import
each other by top-level name, so their directory joins sys.path."""

import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))
_bundle = _here if os.path.exists(os.path.join(_here, "EHBPEvents.py")) else os.path.normpath(
    os.path.join(_here, "..", "..", "..", "generated")
)
sys.path.insert(0, _bundle)
# The translated Sigstore and verifier cores recurse over their input (a TDX
# quote stage passes 1000 frames); the fixture runners set the same limit.
sys.setrecursionlimit(max(sys.getrecursionlimit(), 100000))

import _dafny  # noqa: E402
import EHBP  # noqa: E402
import EHBPEvents  # noqa: E402
import Kit_Hex  # noqa: E402
import Native  # noqa: E402
import Sigstore  # noqa: E402
import Std_Wrappers  # noqa: E402
import Verifier  # noqa: E402

__all__ = ["EHBP", "EHBPEvents", "Kit_Hex", "Native", "Sigstore", "Std_Wrappers", "Verifier", "_dafny"]
