#!/usr/bin/env python3
"""End-to-end regression gate for the nordbuds3 firmware toolchain.

Checks that are enforced:
  1. Pinned OTA and decoded-image inputs match their SHA-256 digests.
  2. OTA repack is bit-exact against the pinned original package.
  3. OTA parse, trailer CRC, descriptor banks and all SBC frames validate.
  4. Crypto signature inventory matches the documented analysis (two AES
     S-boxes, inverse S-box, two SHA-256 K tables, two CRC32 tables, no RSA).
  5. Host C tests, Python tests and the provenance/byte-hash fidelity gate
     pass via `make check`.

Evidence is written to verification/evidence/toolchain.json.
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import crypto_hunt
import nb_common
import prompt_tool

OTA = nb_common.OTA_PATH
DEC = nb_common.IMAGE_PATH
EXPECTED_OTA_SHA = nb_common.OTA_SHA256
EXPECTED_DEC_SHA = nb_common.IMAGE_SHA256


def sha(path):
    return nb_common.sha256_file(path)


def check(name, condition, detail, results):
    results[name] = {"result": "PASS" if condition else "FAIL", "detail": detail}
    print("%-34s %s  %s" % (name, results[name]["result"], detail))
    return bool(condition)


def _make_check_detail(proc):
    """Summarise `make check` output without leaking paths or timings."""
    lines = [line.strip() for line in (proc.stdout + proc.stderr).splitlines()]
    keep = []
    for line in lines:
        if line.startswith("host tests:") or line.startswith("OK") or line.startswith("fidelity:"):
            keep.append(line.replace(str(ROOT), "."))
        elif line.startswith("Ran "):
            # "Ran 18 tests in 5.663s" -> "Ran 18 tests" (keep evidence deterministic)
            keep.append(" ".join(line.split()[:3]))
        elif line.startswith("FAILED") or line.startswith("Error"):
            keep.append(line.replace(str(ROOT), "."))
    if not keep:
        keep = [line.replace(str(ROOT), ".") for line in lines[-3:] if line]
    return " | ".join(keep)


def main():
    results = {}
    ok = True

    ok &= check("pinned_inputs", sha(OTA) == EXPECTED_OTA_SHA and sha(DEC) == EXPECTED_DEC_SHA,
                "OTA %s / image %s" % (sha(OTA)[:12], sha(DEC)[:12]), results)

    with tempfile.TemporaryDirectory(prefix="nordbuds3-selftest-") as tmpdir:
        tmp = Path(tmpdir) / "roundtrip.bin"

        # 1. Bit-exact OTA round-trip.
        with contextlib.redirect_stdout(io.StringIO()):
            rc = prompt_tool.cmd_repack(str(DEC), str(tmp))
        ok &= check("ota_bit_exact_roundtrip",
                    rc == 0 and sha(tmp) == EXPECTED_OTA_SHA,
                    "repacked sha256=%s" % sha(tmp)[:16], results)

        # 2. Container + descriptor + SBC gate.
        with contextlib.redirect_stdout(io.StringIO()) as out:
            verify_rc = prompt_tool.cmd_verify(str(OTA), str(DEC))
        ok &= check("ota_and_prompt_verify", verify_rc == 0,
                    " ".join(out.getvalue().split()), results)

    # 3. Crypto signature inventory.
    report = crypto_hunt.hunt(DEC.read_bytes(), nb_common.FLASH_BASE)
    counts = {h["signature"]: h["count"] for h in report["signatures"]}
    ok &= check("crypto_signature_inventory",
                counts.get("AES_SBOX") == 2 and
                counts.get("AES_INV_SBOX", 0) >= 1 and
                counts.get("SHA256_K_LE") == 2 and
                counts.get("CRC32_TABLE_LE") == 2 and
                not report["rsa_evidence"],
                "AES_SBOX=%d INV=%d SHA256_K=%d CRC32=%d rsa=%s"
                % (counts.get("AES_SBOX", 0), counts.get("AES_INV_SBOX", 0),
                   counts.get("SHA256_K_LE", 0), counts.get("CRC32_TABLE_LE", 0),
                   report["rsa_evidence"]), results)

    # 4. Host C tests, Python tests + provenance/byte-hash fidelity gate.
    proc = subprocess.run(["make", "check"], cwd=ROOT, capture_output=True,
                           text=True, timeout=300)
    ok &= check("make_check", proc.returncode == 0, _make_check_detail(proc), results)

    report = {
        "result": "PASS" if ok else "FAIL",
        "checks": results,
        "crypto_signatures": counts,
    }
    out_path = nb_common.EVIDENCE_DIR / "toolchain.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("\nselftest: %s" % report["result"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
