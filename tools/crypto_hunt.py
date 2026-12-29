#!/usr/bin/env python3
"""Crypto-signature hunter for raw firmware images.

This is deliberately image-agnostic: give it any flat binary and it reports
where well-known algorithm constants or protocol markers occur. It was written
to answer "is RSA used here?" for the nordbuds3 image, but works on other
Bestechnic / ARM firmware dumps too.

Only standard-library Python is required. Results are evidence, not proof:
a constant can be data, a table can be unused. Every hit is reported with its
file offset and (optionally) the virtual address under --base.

Usage:
  python3 tools/crypto_hunt.py IMAGE [--base 0x2C010000] [--json OUT.json]
  python3 tools/crypto_hunt.py --self-test
"""

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path


def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_inv(x):
    if x == 0:
        return 0
    for y in range(1, 256):
        if _gf_mul(x, y) == 1:
            return y
    raise AssertionError("no GF inverse")


def _rotl8(v, n):
    return ((v << n) | (v >> (8 - n))) & 0xFF


def aes_sboxes():
    sbox = []
    for x in range(256):
        y = _gf_inv(x)
        sbox.append(y ^ _rotl8(y, 1) ^ _rotl8(y, 2) ^ _rotl8(y, 3) ^ _rotl8(y, 4) ^ 0x63)
    assert sbox[:4] == [0x63, 0x7C, 0x77, 0x7B]
    inv = [0] * 256
    for x, s in enumerate(sbox):
        inv[s] = x
    return bytes(sbox), bytes(inv)


AES_SBOX, AES_INV_SBOX = aes_sboxes()

SHA256_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
]
SHA256_IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A]
SHA1_IV = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
MD5_IV = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
PCG_MULT = 0x5851F42D4C957F2D


def _crc32_table():
    tab = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        tab.append(c)
    return struct.pack("<256I", *tab)


CRC32_TABLE = _crc32_table()

# (name, pattern, algorithm, note). Patterns are literal byte sequences.
SIGNATURES = [
    ("AES_SBOX", AES_SBOX, "AES", "standard forward S-box"),
    ("AES_INV_SBOX", AES_INV_SBOX, "AES", "standard inverse S-box"),
    ("AES_RCON", bytes.fromhex("8d01020408102040801b36"), "AES",
     "GF(2^8) doubling table beginning with 2^-1 (also plain 010204...1b36)"),
    ("SHA256_K_LE", struct.pack("<8I", *SHA256_K), "SHA-256",
     "first eight big-endian round constants stored little-endian"),
    ("SHA256_K_BE", struct.pack(">8I", *SHA256_K), "SHA-256",
     "first eight round constants stored big-endian"),
    ("SHA256_IV_LE", struct.pack("<4I", *SHA256_IV), "SHA-256", "initial hash words"),
    ("SHA1_IV_LE", struct.pack("<4I", *SHA1_IV), "SHA-1", "initial hash words"),
    ("MD5_IV_LE", struct.pack("<4I", *MD5_IV), "MD5", "initial hash words"),
    ("CRC32_TABLE_LE", CRC32_TABLE[:16], "CRC-32", "standard reflected CRC table"),
    ("PCG_MULT_LE", struct.pack("<Q", PCG_MULT), "PCG-style PRNG", "canonical PCG multiplier"),
    ("RSA_OID_DER", bytes.fromhex("06092a864886f70d010101"), "RSA", "rsaEncryption OID 1.2.840.113549.1.1.1"),
    ("ECC_P256_OID_DER", bytes.fromhex("06082a8648ce3d030107"), "ECC", "secp256r1 / prime256v1 OID"),
    ("ECC_P192_OID_DER", bytes.fromhex("06052b81040021"), "ECC", "secp192r1 / prime192v1 OID"),
    ("PKCS1_ENC_PREFIX", bytes.fromhex("0002") + b"\xff" * 8, "RSA/PKCS#1", "possible PKCS#1 v1.5 encryption block"),
    ("PEM_BEGIN", b"-----BEGIN ", "ASN.1/PEM", "PEM-encoded key or certificate"),
]

TEXT_MARKERS = [
    ("STR_RSA", rb"rsa", "RSA", "case-insensitive ASCII substring"),
    ("STR_RSA_BIGNUM", rb"bignum|bigint|modpow|modexp|montgomery", "RSA/big-number",
     "case-insensitive ASCII substring"),
    ("STR_PKCS", rb"pkcs|asn\.?1|x\.509|-----begin", "RSA/PKCS#1", "case-insensitive ASCII substring"),
    ("STR_AES", rb"\baes\b|sbox|rcon", "AES", "case-insensitive ASCII substring"),
    ("STR_SHA256", rb"sha.?256|hmac", "SHA-256/HMAC", "case-insensitive ASCII substring"),
    ("STR_ECC", rb"\becc\b|secp256|curve25519", "ECC", "case-insensitive ASCII substring"),
]


def find_all(blob, needle):
    out = []
    start = 0
    while True:
        i = blob.find(needle, start)
        if i < 0:
            return out
        out.append(i)
        start = i + 1


def hunt(blob, base=None, max_examples=8):
    hits = []
    for name, pattern, algo, note in SIGNATURES:
        offsets = find_all(blob, pattern)
        if offsets:
            hits.append({
                "signature": name,
                "algorithm": algo,
                "count": len(offsets),
                "examples": [{"file_offset": o,
                              "va": (base + o if base is not None else None)}
                             for o in offsets[:max_examples]],
                "note": note,
            })
    for name, rx, algo, note in TEXT_MARKERS:
        offsets = [m.start() for m in re.finditer(rx, blob, re.IGNORECASE)]
        if offsets:
            hits.append({
                "signature": name,
                "algorithm": algo,
                "count": len(offsets),
                "examples": [{"file_offset": o,
                              "va": (base + o if base is not None else None)}
                             for o in offsets[:max_examples]],
                "note": note,
            })
    return {
        "image_sha256": hashlib.sha256(blob).hexdigest(),
        "image_size": len(blob),
        "base_va": base,
        "signatures": hits,
        "rsa_evidence": any(h["algorithm"] in ("RSA", "RSA/PKCS#1", "RSA/big-number")
                            for h in hits),
    }


def print_report(report):
    b = report["base_va"]
    print("image: %d B  sha256=%s" % (report["image_size"], report["image_sha256"][:16]))
    print("%-20s %-10s %7s  %s" % ("SIGNATURE", "ALGORITHM", "COUNT", "LOCATIONS"))
    print("-" * 96)
    for h in report["signatures"]:
        locs = []
        for ex in h["examples"][:4]:
            locs.append("0x%X%s" % (ex["file_offset"],
                                    (" (VA 0x%X)" % ex["va"]) if ex["va"] is not None else ""))
        if h["count"] > len(h["examples"]):
            locs.append("+%d more" % (h["count"] - len(h["examples"])))
        print("%-20s %-10s %7d  %s" % (h["signature"], h["algorithm"], h["count"], ", ".join(locs)))
    print("\nRSA evidence: %s" % ("PRESENT" if report["rsa_evidence"] else "none found"))


def self_test():
    parts = [b"\x00" * 16]
    for name, pattern, _, _ in SIGNATURES:
        parts.append(b"\xAA" * 8)
        parts.append(pattern)
    blob = b"".join(parts)
    report = hunt(blob)
    found = {h["signature"] for h in report["signatures"]}
    expected = {name for name, _, _, _ in SIGNATURES}
    missing = sorted(expected - found)
    print("self-test: %d/%d literal signatures detected" % (len(found & expected), len(expected)))
    for name in missing:
        print("  ! missed", name)
    return 0 if not missing else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", nargs="?", help="raw firmware image")
    ap.add_argument("--base", type=lambda s: int(s, 0), default=None,
                    help="virtual address of file offset 0 (e.g. 0x2C010000)")
    ap.add_argument("--json", dest="json_path", help="write full report as JSON")
    ap.add_argument("--self-test", action="store_true", help="verify signature detection")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.image:
        ap.error("IMAGE is required (or use --self-test)")
    blob = Path(args.image).read_bytes()
    report = hunt(blob, args.base)
    print_report(report)
    if args.json_path:
        Path(args.json_path).write_text(json.dumps(report, indent=2, sort_keys=True))
        print("JSON -> %s" % args.json_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
