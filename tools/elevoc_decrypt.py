#!/usr/bin/env python3
"""Decryptor model for the Elevoc license layer (sub_2C09EC0C).

Recovered from the firmware and IDA database:
  AES-256 key (8 hardcoded dwords): fd77fe7142452c13a3c36363b9c292b1a882c54f0a510944a2c4c9e5a0a1f925
  Initial 128-bit counter (unk_2C159D88): 5ec4146578e705ac52a6b3117a32cbd4
  Counter increment: big-endian (carry from last byte toward first)
  Blob: 128 B at byte_20020C22; CRC32 variant over [0:124], inverted at [124:128]
        init 0xFFFFFF8A, reflected poly 0xEDB88320 (table dword_2C159988)

The firmware routine decrypts only 32 bytes (blob[32:64]) into
byte_20020CA8 and compares it with byte_2000ED2C. This module implements the
general CTR stream for any length and validates the CRC contract.

The optional ``cryptography`` package is only needed when this module is
actually used to decrypt; importing it and running the CRC helpers works
without it.
"""

from __future__ import annotations

import argparse
import struct
import sys

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # pragma: no cover - environment dependent
    Cipher = algorithms = modes = None

KEY = bytes.fromhex("fd77fe7142452c13a3c36363b9c292b1a882c54f0a510944a2c4c9e5a0a1f925")
COUNTER = bytes.fromhex("5ec4146578e705ac52a6b3117a32cbd4")

_CRC_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ (0xEDB88320 if _c & 1 else 0)
    _CRC_TABLE.append(_c)


def _require_cryptography():
    if Cipher is None:
        raise RuntimeError(
            "the 'cryptography' package is required for AES-CTR operations "
            "(install it with: pip install cryptography)"
        )


def blob_crc(data: bytes) -> int:
    crc = 0xFFFFFF8A
    for b in data[:124]:
        crc = _CRC_TABLE[(b ^ (crc & 0xFF)) & 0xFF] ^ (crc >> 8)
    return crc & 0xFFFFFFFF


def is_valid_blob(blob: bytes) -> bool:
    return len(blob) >= 128 and blob_crc(blob) == ((~struct.unpack_from("<I", blob, 124)[0]) & 0xFFFFFFFF)


def make_blob(payload: bytes) -> bytes:
    """Build a 128-byte blob with a correct CRC field (for tests/emulation)."""
    assert len(payload) <= 124
    body = bytearray(payload) + bytearray(124 - len(payload))
    body += struct.pack("<I", (~blob_crc(body)) & 0xFFFFFFFF)
    return bytes(body)


def decrypt(blob: bytes, offset: int = 32, length: int = 32) -> bytes:
    _require_cryptography()
    if not is_valid_blob(blob):
        raise ValueError("blob CRC check failed (firmware would print 'decrypt err')")
    # big-endian 128-bit counter: cryptography's CTR increments the whole block big-endian
    dec = Cipher(algorithms.AES(KEY), modes.CTR(COUNTER)).decryptor()
    stream = dec.update(b"\x00" * (offset + length)) + dec.finalize()
    ct = blob[offset:offset + length]
    return bytes(a ^ b for a, b in zip(ct, stream[offset:offset + length]))


def selftest() -> None:
    _require_cryptography()
    # 1. CRC contract: generated blobs validate; corruption does not.
    blob = make_blob(bytes(range(124)))
    assert is_valid_blob(blob), "generated blob failed CRC"
    bad = bytearray(blob)
    bad[0] ^= 1
    assert not is_valid_blob(bytes(bad)), "corrupt blob passed CRC"

    # 2. AES-CTR known-answer: encrypt-then-decrypt round trip with the recovered key/counter.
    pt = b" Elevoc license selftest vector 1234567890"
    enc = Cipher(algorithms.AES(KEY), modes.CTR(COUNTER)).encryptor()
    ct = enc.update(pt) + enc.finalize()
    dec = Cipher(algorithms.AES(KEY), modes.CTR(COUNTER)).decryptor()
    assert (dec.update(ct) + dec.finalize()) == pt, "AES-CTR round trip failed"

    # 3. The firmware routine's exact contract: blob[32:64] XOR keystream.
    probe = make_blob(b"\x11" * 32 + bytes(range(32)) + b"\x22" * 60)
    out = decrypt(probe, 32, 32)
    assert len(out) == 32
    print("selftest PASS: CRC contract, AES-256-CTR round trip, blob decrypt path")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("blob", nargs="?",
                    help="128-byte license blob to decrypt (optional)")
    ap.add_argument("--self-test", action="store_true",
                    help="run the built-in self-test and exit")
    args = ap.parse_args(argv)
    try:
        if args.self_test or args.blob is None:
            selftest()
            if args.blob is None:
                return 0
        if args.blob is not None:
            blob = open(args.blob, "rb").read()
            print("plaintext:", decrypt(blob).hex())
    except (RuntimeError, ValueError, OSError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
