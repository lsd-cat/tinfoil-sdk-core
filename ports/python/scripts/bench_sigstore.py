#!/usr/bin/env python3
"""Times verify_with_root over every accepting Sigstore fixture (conformance/vectors/sigstore/*.json),
the root loaded once per fixture (load_trusted_root), for N rounds in one process; prints the
per-fixture medians as one JSON line (conformance/tools/bench_ports.py reads it).

    conformance/.venv/bin/python ports/python/scripts/bench_sigstore.py [--rounds 3]
"""
import base64
import json
import sys
import time
from pathlib import Path

from ehbp import SigstoreArtifact, load_trusted_root, verify_with_root

rounds = int(sys.argv[sys.argv.index("--rounds") + 1]) if "--rounds" in sys.argv else 3
vectors = Path(__file__).resolve().parents[3] / "conformance/vectors/sigstore"
per = {}
for path in sorted(vectors.glob("*.json")):
    for fx in json.loads(path.read_text()):
        if fx["expect"]["outcome"] != "ok":
            continue
        i = fx["inputs"]
        raw = (vectors / "roots" / f"{i['trusted_root_ref']}.json").read_bytes() if "trusted_root_ref" in i else base64.b64decode(i["trusted_root_json"])
        root, bundle, artifact = load_trusted_root(raw), base64.b64decode(i["bundle_json"]), SigstoreArtifact(digest=bytes.fromhex(i["digest_hex"]))
        times = []
        for _ in range(rounds):
            t0 = time.perf_counter()
            verify_with_root(bundle, root, i["policy"], artifact, i["policy"].get("now"))
            times.append((time.perf_counter() - t0) * 1000)
        per[fx["id"]] = round(sorted(times)[rounds // 2], 2)
print(json.dumps({"rounds": rounds, "handle": True, "per_fixture": per}))
