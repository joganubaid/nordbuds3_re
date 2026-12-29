"""Shared paths, address constants and pinned digests for the toolchain.

Every tool resolves firmware inputs relative to the repository root, so the
project works from any checkout instead of only the machine where the
analysis was originally performed.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

# Repository layout -------------------------------------------------------
ROOT = Path(__file__).resolve().parents[1]
FIRMWARE_DIR = ROOT / "firmware"
OTA_PATH = FIRMWARE_DIR / "nordbuds3_firmware.bin"
IMAGE_PATH = FIRMWARE_DIR / "nordbuds3_firmware_decompressed.bin"
VERIFICATION_DIR = ROOT / "verification"
DECOMPILE_PATH = VERIFICATION_DIR / "decompile.txt"
FUNCTION_INDEX_PATH = VERIFICATION_DIR / "function_index.json"
IDA_FUNCTIONS_PATH = VERIFICATION_DIR / "ida_functions.json"
IDA_META_PATH = VERIFICATION_DIR / "ida_meta.json"
LEDGER_PATH = VERIFICATION_DIR / "ledger.json"
EVIDENCE_DIR = VERIFICATION_DIR / "evidence"

# Address map (see docs/firmware-map.md) ---------------------------------
FLASH_BASE = 0x2C010000          # ROM segment start (file offset 0)
FLASH_END = 0x2C1CCBE8           # ROM segment end (exclusive)
RAM_BASE = 0x20000000            # RAM segment start
RAM_END = 0x20050000             # RAM segment end (exclusive)

# Pinned artifact digests ------------------------------------------------
OTA_SHA256 = "88d4cdd5ddf5f97b6b6fe9e4744823b5eaed26f1674c39406fb7ff9f4d112c53"
IMAGE_SHA256 = "31f10ce5c59fdaa16a673447860a7d55659067e202eb36670c4df5b335e3803f"
DECOMPILE_SHA256 = "7e1a8c4771f461a20175b10ec8822386ea8918761474894928814634a69742ef"


def sha256_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of *data*."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Return the hex SHA-256 digest of the file at *path*."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
