// The program of the JavaScript, Python and Rust ports: every core they carry, translated as one
// bundle by build/generate-events.sh (ports/<lang>/generated). The other
// backends translate ehbp/events.dfy alone. Never verified here: each core is
// verified from its own directory.
include "../ehbp/events.dfy"
include "../sigstore/core.dfy"
include "../verifier/core.dfy"
