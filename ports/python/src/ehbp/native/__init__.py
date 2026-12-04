"""The Python native glue of the event-driven core (ehbp/events.dfy),
laid out as docs/ports.md section 1: :mod:`crypto`, :mod:`http` and
:mod:`session` are the three objects the core's actions drive (one Dafny
trait each); :mod:`http` also holds ``feed``, the entry into the core's Run
(section 2). The conversions are the patched runtime's (build/patch-runtime.py).
Nothing here decides anything about the protocol; the files mirror
ports/go/internal/native declaration for declaration.
(Older text called this the residue.)"""
