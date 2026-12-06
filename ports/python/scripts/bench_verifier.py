#!/usr/bin/env python3
"""Times verify_attestation over the golden document (conformance/vectors/verifier/golden.json,
golden-happy: SEV-SNP, two AMD RSA-PSS links and the CRL) for N rounds in one process
and prints the median as one JSON line. Two more modes need ORACLE_URL (the Go oracle):
--mode exchange times one encrypted 1 KiB POST to /s/echo and its decrypted reply on a warm
Client; --mode full times the verifier then a new Client (key discovery) and one exchange,
the client's connection-setup cost. The first round of each is discarded.

--mode verifier-loaded times verify_with_trust, the trust loaded once outside the timed loop.

    conformance/.venv/bin/python ports/python/scripts/bench_verifier.py [--rounds 5] [--mode verifier|verifier-loaded|exchange|full]
"""
import base64
import json
import os
import sys
import time
from pathlib import Path

from ehbp import Client, Discover, load_trust, verify_attestation, verify_with_trust

arg = lambda name, dflt: sys.argv[sys.argv.index(name) + 1] if name in sys.argv else dflt  # noqa: E731
rounds, mode = int(arg("--rounds", 5)), arg("--mode", "verifier")
vectors = Path(__file__).resolve().parents[3] / "conformance/vectors/verifier"
anchor = lambda a: json.loads((vectors / "trust" / f"{a['ref']}.json").read_text()) if "ref" in a else a  # noqa: E731
fx = next(f for f in json.loads((vectors / "golden.json").read_text()) if f["id"] == "golden-happy")
ins = fx["inputs"]
t = {k: [anchor(a) for a in v] if isinstance(v, list) else anchor(v) for k, v in ins["trust"].items()}  # the anchors inlined (SPEC 3.9.2)
document = base64.b64decode(ins["document_json"])
verify = lambda: verify_attestation(document, bytes.fromhex(ins["nonce_hex"]), t, {"repo": ins["repo"]}, ins["verification_time_unix"])  # noqa: E731
loaded = load_trust(t) if mode == "verifier-loaded" else None
verify_loaded = lambda: verify_with_trust(document, bytes.fromhex(ins["nonce_hex"]), loaded, {"repo": ins["repo"]}, ins["verification_time_unix"])  # noqa: E731
base, body = os.environ.get("ORACLE_URL", ""), b"a" * 1024


def exchange(client: Client) -> None:
    r = client.request("POST", "/s/echo", headers={}, body=body)
    if r.status_code != 200 or b"".join(r) != body:
        raise RuntimeError(f"echo failed: {r.status_code}")


def full() -> None:
    verify()
    client = Client(base, Discover)
    try:
        exchange(client)
    finally:
        client.close()


warm = None if mode.startswith("verifier") else Client(base, Discover)
step = {"verifier": verify, "verifier-loaded": verify_loaded, "exchange": lambda: exchange(warm), "full": full}[mode]
times = []
for _ in range(rounds + (1 if warm else 0)):
    t0 = time.perf_counter()
    step()
    times.append((time.perf_counter() - t0) * 1000)
if warm:
    times.pop(0)
    warm.close()
times.sort()
print(json.dumps({"fixture": fx["id"], "mode": mode, "rounds": rounds, "median_ms": round(times[len(times) // 2], 1), "min_ms": round(times[0], 1), "document_bytes": len(document)}))
