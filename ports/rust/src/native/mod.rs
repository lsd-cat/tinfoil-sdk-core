//! The Rust native glue of the event-driven core (ehbp/events.dfy),
//! laid out as docs/ports.md section 1: `crypto`, `http` and `session` are
//! the three objects the core's actions drive (one Dafny trait each; `Http`
//! bridges the core's blocking thread to the reqwest task with channels and
//! holds `feed`, the entry into the core's `Run`). Nothing here decides
//! anything about the protocol; the files mirror Go's ports/go/internal/native.
//! (Older text called this the residue.)
pub(crate) mod crypto;
pub(crate) mod http;
pub(crate) mod session;
