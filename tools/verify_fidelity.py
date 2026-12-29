#!/usr/bin/env python3
"""Fidelity gate: check provenance tags, pinned original bytes, and coverage.

This gate is deliberately cheap and deterministic. It does not claim semantic
equivalence; it only proves that every reconstructed C function points at a
real function in the indexed image and that the original byte hash recorded
in the ledger still matches the retained decoded firmware image.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

try:  # imported as tools.verify_fidelity
    from . import nb_common
except ImportError:  # executed as tools/verify_fidelity.py
    import nb_common

ROOT = nb_common.ROOT
TAG_RE = re.compile(r"@provenance\s+RVA\s+(0x[0-9A-Fa-f]+)\s+(\w+)")


def run_gate(image_path, out_path):
    image_path = Path(image_path)
    out_path = Path(out_path)
    index = json.loads(nb_common.FUNCTION_INDEX_PATH.read_text())
    image = image_path.read_bytes()

    tags = []
    for path in sorted((ROOT / "src").rglob("*.c")):
        for m in TAG_RE.finditer(path.read_text()):
            tags.append({
                "address": "0x" + m.group(1)[2:].upper(),
                "name": m.group(2),
                "file": str(path.relative_to(ROOT)),
            })

    problems = []
    counts = Counter(t["address"] for t in tags)
    for addr, n in counts.items():
        if n > 1:
            problems.append(f"duplicate provenance tag for {addr} ({n} times)")

    by_address = {v["address"]: (k, v) for k, v in index["functions"].items()
                   if v.get("address")}

    recon = []
    for t in tags:
        entry = by_address.get(t["address"])
        if entry is None:
            problems.append(f"tag {t['address']} ({t['name']}) not in function index")
            continue
        name, fn = entry
        if t["name"] != name:
            problems.append(f"tag {t['address']} names {t['name']}, index says {name}")
        if not fn.get("size") or not fn.get("original_bytes_sha256"):
            problems.append(f"tag {t['address']} has no pinned byte range")
            continue
        start = int(t["address"], 16) - nb_common.FLASH_BASE
        actual = hashlib.sha256(image[start:start + fn["size"]]).hexdigest()
        if actual != fn["original_bytes_sha256"]:
            problems.append(f"byte hash mismatch for {t['address']}")
        recon.append({
            "address": t["address"],
            "decompiler_name": t["name"],
            "source": t["file"],
            "size": fn["size"],
            "original_bytes_sha256": actual,
            "body_sha256": fn["body_sha256"],
            "status": "reconstructed_c",
        })

    try:
        image_label = str(image_path.resolve().relative_to(ROOT))
    except ValueError:
        image_label = str(image_path)

    report = {
        "result": "PASS" if not problems else "FAIL",
        "image": image_label,
        "image_sha256": nb_common.sha256_bytes(image),
        "indexed_functions": index["function_count"],
        "reconstructed_functions": len(recon),
        "coverage_percent": round(100.0 * len(recon) / max(1, index["function_count"]), 3),
        "problems": problems,
        "reconstructed": recon,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"fidelity: {report['result']} — {len(recon)}/{index['function_count']} "
          f"functions tagged ({report['coverage_percent']}%)")
    for p in problems:
        print("  !", p)
    return 0 if not problems else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--image", default=str(nb_common.IMAGE_PATH),
                    help="decoded firmware image (default: %(default)s)")
    ap.add_argument("--out", default=str(nb_common.EVIDENCE_DIR / "fidelity.json"),
                    help="JSON evidence output (default: %(default)s)")
    args = ap.parse_args(argv)
    return run_gate(args.image, args.out)


if __name__ == "__main__":
    sys.exit(main())
