#!/usr/bin/env python3
"""Times verify_attestation over the golden document (conformance/vectors/verifier/golden.json,
golden-happy: SEV-SNP, two AMD RSA-PSS links and the CRL) for N rounds in one process
and prints the median as one JSON line.

    conformance/.venv/bin/python ports/python/scripts/bench_verifier.py [--rounds 5]
"""
import base64
import json
import sys
import time
from pathlib import Path

from ehbp import VerifierPin, VerifierPolicy, VerifierTrust, verify_attestation

rounds = int(sys.argv[sys.argv.index("--rounds") + 1]) if "--rounds" in sys.argv else 5
vectors = Path(__file__).resolve().parents[3] / "conformance/vectors/verifier"
anchor = lambda a: json.loads((vectors / "trust" / f"{a['ref']}.json").read_text()) if "ref" in a else a  # noqa: E731
fx = next(f for f in json.loads((vectors / "golden.json").read_text()) if f["id"] == "golden-happy")
ins = fx["inputs"]
trust = ins["trust"]
t = VerifierTrust(base64.b64decode(anchor(trust["sigstore"])["trusted_root_json"]),
                  [(anchor(a)["ask_pem"].strip() + "\n" + anchor(a)["ark_pem"].strip() + "\n").encode() for a in trust["amd"]],
                  anchor(trust["intel"])["root_pem"].encode() if "intel" in trust else b"")
document = base64.b64decode(ins["document_json"])
times = []
for _ in range(rounds):
    t0 = time.perf_counter()
    verify_attestation(document, bytes.fromhex(ins["nonce_hex"]), t, VerifierPolicy(VerifierPin(ins["repo"])), ins["verification_time_unix"])
    times.append((time.perf_counter() - t0) * 1000)
times.sort()
print(json.dumps({"fixture": fx["id"], "rounds": rounds, "median_ms": round(times[len(times) // 2], 1), "min_ms": round(times[0], 1), "document_bytes": len(document)}))
