#!/usr/bin/env python3
"""Build the function index and ledger from the retained Hex-Rays dump and
the IDA database metadata.

The index is the machine-readable inventory that every later reconstruction
and verification step refers to by address. No external downloads or local
machine paths are required: the decoded image lives in firmware/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

try:  # imported as tools.build_index
    from . import nb_common
except ImportError:  # executed as tools/build_index.py
    import nb_common

ROOT = nb_common.ROOT
DEC = nb_common.DECOMPILE_PATH
META = nb_common.IDA_META_PATH
FUNCS = nb_common.IDA_FUNCTIONS_PATH
IMAGE = nb_common.IMAGE_PATH
INDEX = nb_common.FUNCTION_INDEX_PATH
LEDGER = nb_common.LEDGER_PATH

# Hex-Rays emits a function definition followed by a brace-delimited body.
FUNC_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_* \t]*?\b(sub_[0-9A-F]+|nullsub_\d+|j_nullsub_\d+)"
    r"\([^;]*?\))\n\{\n(.*?)^\}",
    re.M | re.S,
)
STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
HEXADDR_RE = re.compile(r"\b0x(2C[0-9A-F]{6})\b")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.parse_args(argv)
    meta = json.loads(META.read_text())
    ranges = json.loads(FUNCS.read_text())
    image = IMAGE.read_bytes()
    flash_base = nb_common.FLASH_BASE
    text = DEC.read_text(encoding="utf-8", errors="replace")

    def original_bytes(address_hex: str):
        r = ranges.get("0x" + address_hex[2:].upper())
        if r is None:
            return None, None
        start = int(address_hex, 16) - flash_base
        size = r["size"]
        return size, sha(image[start:start + size])

    tag_re = re.compile(r"@provenance\s+RVA\s+(0x[0-9A-Fa-f]+)\s+(\w+)")
    reconstructed = set()
    for path in sorted((ROOT / "src").rglob("*.c")):
        for tag in tag_re.finditer(path.read_text()):
            reconstructed.add("0x" + tag.group(1)[2:].upper())

    funcs = {}
    for m in FUNC_RE.finditer(text):
        decl, name, body = m.group(1), m.group(2), m.group(3)
        address = "0x" + name[4:].upper() if name.startswith("sub_") else None
        size, bytes_sha = original_bytes(address) if address else (None, None)
        funcs[name] = {
            "address": address,
            "size": size,
            "original_bytes_sha256": bytes_sha,
            "declaration": " ".join(decl.split()),
            "body_sha256": sha(body.encode()),
            "body_bytes": len(body),
            "body": body,
            "has_jumpout": "JUMPOUT(" in body,
            "has_inline_asm": "__asm" in body,
            "strings": sorted(set(STRING_RE.findall(body)))[:16],
            "callees": sorted(set(HEXADDR_RE.findall(body)))[:32],
            "status": "reconstructed_c" if address in reconstructed else "pending_c",
        }

    index = {
        "source": {
            "decompile": str(DEC.relative_to(ROOT)),
            "decompile_sha256": sha(DEC.read_bytes()),
            "ida_meta": str(META.relative_to(ROOT)),
            "ida_function_count": meta.get("function_count"),
        },
        "segments": meta.get("segments"),
        "entry_points": meta.get("entries"),
        "function_count": len(funcs),
        "functions": funcs,
    }
    INDEX.write_text(json.dumps(index, indent=2, sort_keys=True))

    reconstructed_count = sum(1 for f in funcs.values() if f["status"] == "reconstructed_c")
    ledger = {
        "objective": "reconstruct the Bestechnic TWS firmware in verifiable C",
        "status": "indexed; %d/%d functions reconstructed in C" % (reconstructed_count, len(funcs)),
        "evidence_policy": (
            "IDA addresses and original bytes override decompiler prose; "
            "finite host tests are not whole-firmware equivalence"
        ),
        "reference": {
            "encrypted_image_sha256": nb_common.OTA_SHA256,
            "decompressed_image_sha256": nb_common.IMAGE_SHA256,
            "flash_base": "0x2C010000",
            "ram_base": "0x20000000",
            "file_offset_formula": "file_offset = virtual_address - 0x2C010000",
        },
        "assumptions": [
            {
                "id": "A1",
                "text": ("the decoded image is the LZMA-unpacked payload of the OTA package; "
                         "high-entropy regions in the tail are SBC prompt audio, not remaining "
                         "encryption (see docs/decryption.md and docs/prompt-table.md)"),
                "probe": "SHA-256 of both inputs pinned in this ledger; OTA repack is bit-exact",
                "dependent_results": "all address-to-byte mappings",
            },
            {
                "id": "A2",
                "text": "IDA ROM VA = file offset + 0x2C010000",
                "probe": "ROM segment size equals decompressed image size (1821672 B)",
                "dependent_results": "byte-level fidelity checks",
            },
            {
                "id": "A3",
                "text": "Hex-Rays output is a faithful semantic rendering of the ARM/Thumb code",
                "probe": "per-function differential execution (not yet available in this checkout)",
                "dependent_results": "C reconstruction claims",
            },
        ],
        "counts": {
            "ida_functions": meta.get("function_count"),
            "indexed_decompiled_functions": len(funcs),
            "reconstructed_c": reconstructed_count,
            "pending_c": sum(1 for f in funcs.values() if f["status"] == "pending_c"),
        },
        "function_index": str(INDEX.relative_to(ROOT)),
    }
    LEDGER.write_text(json.dumps(ledger, indent=2, sort_keys=True))
    print(f"indexed {len(funcs)} functions -> {INDEX.name}, {LEDGER.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
