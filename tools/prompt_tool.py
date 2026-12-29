#!/usr/bin/env python3
"""OnePlus Nord Buds 3 sound-prompt and OTA repacking tool.

Subcommands:
  list     List the 42 active prompts from the two 50-slot descriptor banks
           at file offset 0x1904C0 (table A) and 0x190650 (table B).
  extract  Extract one prompt by global slot index (0..99) to .sbc or .wav.
  replace  Inject a .wav/.sbc into a prompt slot, updating every descriptor
           that shares the original payload.
  repack   Repack a modified decoded image into an OTA package with the
           original LZMA framing and CRC32 convention.
  verify   Parse an OTA package, check the trailer CRC, and validate the
           descriptor map and every SBC frame.

Ground truth: docs/prompt-table.md and docs/decryption.md.
"""

from __future__ import annotations

import argparse
import hashlib
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

try:  # imported as tools.prompt_tool
    from . import nb_common
except ImportError:  # executed as tools/prompt_tool.py
    import nb_common

MAGIC = b"\xff\xff\xff\xff"
MARKER = b"CRC32_OF_IMAGE=0x"
TABLE_A = 0x1904C0
TABLE_B = TABLE_A + 0x190
TABLE_SIZE = 0x190          # 50 x 8-byte descriptors per bank
SLOTS_PER_TABLE = 50
BASE_VA = nb_common.FLASH_BASE
ROM_END = nb_common.FLASH_END
FLASH_BASE = BASE_VA
DEFAULT_CHUNK_SIZE = 131072  # 128 KiB
DEFAULT_PRODUCT_ID = "0x069010"
_LZMA_FILTERS = [{"id": lzma.FILTER_LZMA1, "preset": 9}]


# ---------------------------------------------------------------------------
# SBC parsing
# ---------------------------------------------------------------------------

def sbc_info(data, offset, size):
    """Parse and validate an SBC stream at *offset*.

    Returns a dict with rate, bitpool, frame_len, frames and duration, or a
    dict with 'error' set. The firmware prompts are mono, 8 subbands, 16
    blocks; the observed frame length is 8 + 2*bitpool (see
    docs/prompt-table.md).
    """
    if size < 4 or offset < 0 or offset + size > len(data):
        return {"error": "size out of range"}
    h = data[offset:offset + 4]
    if h[0] != 0x9C:
        return {"error": "bad SBC syncword 0x%02x" % h[0]}
    rate_idx = (h[1] >> 6) & 3
    rates = {0: 16000, 1: 32000, 2: 44100, 3: 48000}
    rate = rates.get(rate_idx, 0)
    bitpool = h[2] & 0x3F
    frame_len = 8 + 2 * bitpool
    if rate == 0 or frame_len <= 8 or size % frame_len:
        return {"error": "invalid header/rate or size not a frame multiple"}
    frames = size // frame_len
    for i in range(frames):
        p = offset + i * frame_len
        if data[p] != 0x9C or data[p + 1] != h[1] or data[p + 2] != h[2]:
            return {"error": "frame %d header mismatch" % i}
    return {
        "rate": rate,
        "bitpool": bitpool,
        "frame_len": frame_len,
        "frames": frames,
        "duration": round(frames * 128.0 / rate, 3),
        "header": h.hex(),
    }


# ---------------------------------------------------------------------------
# Descriptor tables
# ---------------------------------------------------------------------------

def load_prompt_table(decomp_bytes, include_inactive=False):
    """Load both descriptor banks into a single list keyed by global slot 0..99."""
    entries = []
    for bank, table in (("A", TABLE_A), ("B", TABLE_B)):
        for local in range(SLOTS_PER_TABLE):
            p = table + local * 8
            va, size = struct.unpack("<II", decomp_bytes[p:p + 8])
            active = bool(size) and BASE_VA <= va <= ROM_END
            if not active and not include_inactive:
                continue
            entry = {
                "idx": (0 if bank == "A" else SLOTS_PER_TABLE) + local,
                "bank": bank,
                "local": local,
                "table_offset": p,
                "va": va,
                "offset": va - BASE_VA,
                "size": size,
                "active": active,
            }
            if active:
                info = sbc_info(decomp_bytes, entry["offset"], size)
                entry["sbc"] = info
                if "error" in info:
                    entry["error"] = info["error"]
                else:
                    entry["sha256"] = hashlib.sha256(
                        decomp_bytes[entry["offset"]:entry["offset"] + size]
                    ).hexdigest()
            entries.append(entry)
    return entries


def payload_groups(data, entries):
    """Group active descriptors that point at byte-identical payloads.

    Table A/B twins normally share one VA (patching the bytes once updates
    both), but a few pairs use two different VAs with identical audio. Those
    must all be patched or only one language bank changes.
    """
    groups = {}
    for e in entries:
        if not e.get("active") or "sha256" not in e:
            continue
        key = (e["size"], e["sha256"])
        groups.setdefault(key, []).append(e)
    return [g for g in groups.values() if len(g) > 1]


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_list(bin_path):
    data = Path(bin_path).read_bytes()
    entries = load_prompt_table(data)
    active = [e for e in entries if e.get("active")]
    print("Loaded %d active prompts from two descriptor banks (A: 0x%06X, B: 0x%06X)\n"
          % (len(active), TABLE_A, TABLE_B))
    print("%-5s %-4s %-12s %-12s %-12s %-9s %-7s %-9s %-7s %s"
          % ("Slot", "Bank", "Desc offset", "Flash VA", "File offset",
             "Size (B)", "Rate", "Bitpool", "Frames", "Duration"))
    print("-" * 104)
    for e in active:
        s = e.get("sbc", {})
        print("#%-4d %-4s 0x%06X     0x%08X   0x%06X     %-9d %-7s %-9s %-7d %.3fs%s"
              % (e["idx"], e["bank"], e["table_offset"], e["va"], e["offset"],
                 e["size"], s.get("rate", "?"), s.get("bitpool", "?"),
                 s.get("frames", 0), s.get("duration", 0),
                 "  ! " + e["error"] if "error" in e else ""))
    bad = [e for e in active if "error" in e]
    print("\n%d active, %d with SBC framing errors" % (len(active), len(bad)))
    return 1 if bad else 0


def cmd_extract(bin_path, prompt_idx, out_path):
    data = Path(bin_path).read_bytes()
    entries = {e["idx"]: e for e in load_prompt_table(data)}
    match = entries.get(prompt_idx)
    if not match or not match.get("active"):
        print("Error: Prompt #%s not found or inactive." % prompt_idx)
        return 1
    if "error" in match.get("sbc", {}):
        print("Error: Prompt #%s has invalid SBC framing: %s" % (prompt_idx, match["error"]))
        return 1
    sbc_bytes = data[match["offset"]:match["offset"] + match["size"]]
    if out_path.endswith(".sbc"):
        Path(out_path).write_bytes(sbc_bytes)
        print("Extracted %d raw SBC bytes to %s" % (len(sbc_bytes), out_path))
        return 0
    if shutil.which("ffmpeg") is None:
        print("Error: ffmpeg is required to decode to WAV (use a .sbc output path otherwise).")
        return 1
    with tempfile.NamedTemporaryFile(suffix=".sbc", delete=False) as tmp:
        tmp.write(sbc_bytes)
        tmp_sbc = tmp.name
    try:
        res = subprocess.run(["ffmpeg", "-y", "-f", "sbc", "-i", tmp_sbc, out_path],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode != 0 or not os.path.exists(out_path):
            print("Error: ffmpeg conversion failed.")
            return 1
        print("Extracted prompt #%d (%d B) -> %s (%d B)"
              % (prompt_idx, len(sbc_bytes), out_path, os.path.getsize(out_path)))
        return 0
    finally:
        os.unlink(tmp_sbc)


def transcode_wav(wav_path, rate, bitpool):
    """Encode WAV to SBC, selecting a bitrate whose frame matches *bitpool*."""
    target_len = 8 + 2 * bitpool
    candidates = [32000, 48000, 64000, 96000, 128000, 192000, 256000]
    best = None
    with tempfile.TemporaryDirectory(prefix="nb_sbc_") as tmpdir:
        tmp_sbc = os.path.join(tmpdir, "probe.sbc")
        for br in candidates:
            if os.path.exists(tmp_sbc):
                os.unlink(tmp_sbc)
            try:
                res = subprocess.run(
                    ["ffmpeg", "-y", "-loglevel", "error", "-i", wav_path,
                     "-ar", str(rate), "-ac", "1", "-b:a", str(br),
                     "-f", "sbc", tmp_sbc],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError:
                return None, None
            if res.returncode == 0 and os.path.exists(tmp_sbc):
                blob = Path(tmp_sbc).read_bytes()
                s = sbc_info(blob, 0, len(blob))
                if "error" not in s:
                    score = abs(s["bitpool"] - bitpool)
                    if best is None or score < best[0]:
                        best = (score, br, blob, s)
                    if s["frame_len"] == target_len and s["bitpool"] == bitpool:
                        return blob, s
    if best is None:
        return None, None
    return best[2], best[3]


def cmd_replace(bin_path, prompt_idx, input_audio_path, out_bin_path):
    data = bytearray(Path(bin_path).read_bytes())
    entries = {e["idx"]: e for e in load_prompt_table(data)}
    match = entries.get(prompt_idx)
    if not match or not match.get("active"):
        print("Error: Prompt #%s not found in table." % prompt_idx)
        return 1
    info = match["sbc"]
    if "error" in info:
        print("Error: source prompt has invalid SBC framing: %s" % info["error"])
        return 1
    frame_len = info["frame_len"]

    if input_audio_path.lower().endswith(".wav"):
        if shutil.which("ffmpeg") is None:
            print("Error: ffmpeg is required to transcode WAV files.")
            return 1
        new_sbc, enc_info = transcode_wav(input_audio_path, info["rate"], info["bitpool"])
        if new_sbc is None:
            print("Error: ffmpeg failed to transcode input WAV to SBC.")
            return 1
        if enc_info["bitpool"] != info["bitpool"] or enc_info["rate"] != info["rate"]:
            print("Warning: encoder produced rate=%d bitpool=%d (slot is %d/%d)"
                  % (enc_info["rate"], enc_info["bitpool"], info["rate"], info["bitpool"]))
    else:
        new_sbc = Path(input_audio_path).read_bytes()

    new_info = sbc_info(new_sbc, 0, len(new_sbc))
    if "error" in new_info:
        print("Error: input is not a valid SBC stream: %s" % new_info["error"])
        return 1
    if new_info["frame_len"] != frame_len:
        print("Error: input SBC frame length %d B does not match slot frame length %d B."
              % (new_info["frame_len"], frame_len))
        print("Tip: re-encode at %d Hz, mono, 16 blocks, 8 subbands, bitpool %d."
              % (info["rate"], info["bitpool"]))
        return 1

    orig_size = match["size"]
    if len(new_sbc) > orig_size:
        print("Error: New SBC audio (%d B) exceeds allocated slot (%d B)."
              % (len(new_sbc), orig_size))
        print("Tip: use the same sample rate/bitpool or shorten the audio.")
        return 1

    # Pad with repeats of the last whole SBC frame, never zero bytes, and
    # never grow past the original slot size (both sizes are frame multiples).
    if len(new_sbc) < orig_size:
        last = new_sbc[-frame_len:]
        new_sbc += last * ((orig_size - len(new_sbc)) // frame_len)
    if len(new_sbc) != orig_size:
        print("Error: slot size %d is not a multiple of the SBC frame length %d."
              % (orig_size, frame_len))
        return 1

    # Patch every descriptor sharing this original payload (A/B twins, and
    # the separate-VA duplicate groups documented in docs/prompt-table.md).
    current = {e["idx"]: e for e in load_prompt_table(data)}
    group = [e for e in current.values()
             if e.get("active") and e.get("sha256") == match.get("sha256")
             and e.get("size") == orig_size]
    patched_vas = set()
    for e in group:
        if e["offset"] in patched_vas:
            continue
        patched_vas.add(e["offset"])
        data[e["offset"]:e["offset"] + len(new_sbc)] = new_sbc
        struct.pack_into("<I", data, e["table_offset"] + 4, len(new_sbc))
    Path(out_bin_path).write_bytes(data)
    print("Successfully patched Prompt #%d:" % prompt_idx)
    print("  Descriptors updated: %s" % ", ".join("#%d(%s)" % (e["idx"], e["bank"]) for e in group))
    print("  Flash VAs patched:   %s" % ", ".join("0x%06X" % (va + BASE_VA) for va in sorted(patched_vas)))
    print("  New audio size:      %d B (orig: %d B)" % (len(new_sbc), orig_size))
    print("  Output:               %s" % out_bin_path)
    return 0


def ota_chunks(ota_bytes):
    """Parse the OTA container into (compressed_bytes, decompressed_bytes) pairs."""
    if not ota_bytes.startswith(MAGIC):
        raise ValueError("missing 0xFFFFFFFF magic")
    pos = ota_bytes.find(MARKER)
    if pos < 0:
        raise ValueError("missing CRC32_OF_IMAGE marker")
    off = len(MAGIC)
    chunks = []
    while off < pos:
        (n,) = struct.unpack(">I", ota_bytes[off:off + 4])
        off += 4
        comp = ota_bytes[off:off + n]
        if len(comp) != n:
            raise ValueError("truncated chunk at 0x%X" % off)
        chunks.append((comp, lzma.decompress(comp, format=lzma.FORMAT_ALONE)))
        off += n
    if off != pos:
        raise ValueError("%d unclaimed bytes before marker" % (pos - off))
    return chunks, ota_bytes[pos:pos + len(MARKER)]


def cmd_repack(decomp_path, ota_out_path, product_id=DEFAULT_PRODUCT_ID):
    decomp_bytes = Path(decomp_path).read_bytes()
    print("Repacking %s (%d B) -> %s..." % (decomp_path, len(decomp_bytes), ota_out_path))
    with open(ota_out_path, "wb") as f:
        f.write(MAGIC)
        chunk_idx = 0
        for off in range(0, len(decomp_bytes), DEFAULT_CHUNK_SIZE):
            chunk = decomp_bytes[off:off + DEFAULT_CHUNK_SIZE]
            comp = lzma.compress(chunk, format=lzma.FORMAT_ALONE, filters=_LZMA_FILTERS)
            f.write(struct.pack(">I", len(comp)))
            f.write(comp)
            chunk_idx += 1
        f.write(MARKER)
    # The firmware's CRC32 covers MAGIC + all chunk length/stream bytes + the
    # literal marker "CRC32_OF_IMAGE=0x" (17 bytes), NOT the image itself.
    crc = zlib.crc32(Path(ota_out_path).read_bytes()) & 0xFFFFFFFF
    trailer = ("%08X\nPRODUCT_ID=%s\n" % (crc, product_id)).encode("ascii")
    with open(ota_out_path, "ab") as f:
        f.write(trailer)
    print("Done! %d chunks packed. Trailer CRC32: 0x%08X. Final OTA size: %d B."
          % (chunk_idx, crc, Path(ota_out_path).stat().st_size))
    return 0


def cmd_verify(ota_path, decomp_path=None):
    """Independent OTA + descriptor + SBC gate. Returns 0 on PASS."""
    problems = []
    ota = Path(ota_path).read_bytes()
    try:
        chunks, marker = ota_chunks(ota)
    except (ValueError, lzma.LZMAError) as exc:
        print("OTA parse FAIL: %s" % exc)
        return 1
    image = b"".join(dec for _, dec in chunks)
    pos = ota.find(MARKER)
    claimed = int(ota[pos + len(MARKER):pos + len(MARKER) + 8], 16)
    actual = zlib.crc32(ota[:pos + len(MARKER)]) & 0xFFFFFFFF
    if claimed != actual:
        problems.append("trailer CRC mismatch: 0x%08X != 0x%08X" % (claimed, actual))
    if decomp_path is not None:
        ref = Path(decomp_path).read_bytes()
        if ref != image:
            problems.append("decompressed image differs from reference")
    print("OTA: %d chunks, %d B image, CRC32 0x%08X (%s)"
          % (len(chunks), len(image), actual, "PASS" if actual == claimed else "FAIL"))

    entries = [e for e in load_prompt_table(image) if e.get("active")]
    if len(entries) != 42:
        problems.append("expected 42 active prompts, found %d" % len(entries))
    banks = {b: sum(1 for e in entries if e["bank"] == b) for b in ("A", "B")}
    print("Descriptors: A=%d B=%d total=%d" % (banks["A"], banks["B"], len(entries)))
    total_frames = 0
    for e in entries:
        if "error" in e:
            problems.append("slot #%d: %s" % (e["idx"], e["error"]))
        else:
            total_frames += e["sbc"]["frames"]
    print("SBC: %d streams, %d frames validated" % (len(entries), total_frames))
    groups = payload_groups(image, entries)
    print("Shared payload groups: %d" % len(groups))
    if problems:
        print("verify: FAIL")
        for p in problems:
            print("  !", p)
        return 1
    print("verify: PASS")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="prompt_tool.py",
        description="Inspect, extract, replace, repack and verify OnePlus Nord Buds 3 sound prompts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("Slot numbers are 0..99 (bank A = 0..49, bank B = 50..99); "
                "42 slots are active. Defaults point at the firmware files under "
                "firmware/."),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list", help="list all active prompts in both descriptor banks")
    p.add_argument("image", nargs="?", default=str(nb_common.IMAGE_PATH),
                   help="decoded flash image (default: %(default)s)")

    p = sub.add_parser("extract", help="extract one prompt by slot to .sbc or .wav")
    p.add_argument("image", nargs="?", default=str(nb_common.IMAGE_PATH),
                   help="decoded flash image (default: %(default)s)")
    p.add_argument("slot", type=int, help="global slot index 0..99")
    p.add_argument("output", help="output path (.sbc or .wav)")

    p = sub.add_parser("replace", help="replace a prompt's audio in a decoded image")
    p.add_argument("image", nargs="?", default=str(nb_common.IMAGE_PATH),
                   help="decoded flash image (default: %(default)s)")
    p.add_argument("slot", type=int, help="global slot index 0..99")
    p.add_argument("audio", help="input audio (.wav or .sbc)")
    p.add_argument("output", help="output decoded image path")

    p = sub.add_parser("repack", help="repack a decoded image into an OTA package")
    p.add_argument("image", nargs="?", default=str(nb_common.IMAGE_PATH),
                   help="decoded flash image (default: %(default)s)")
    p.add_argument("output", help="output OTA package path")
    p.add_argument("--product-id", default=DEFAULT_PRODUCT_ID,
                   help="PRODUCT_ID written to the trailer (default: %(default)s)")

    p = sub.add_parser("verify", help="verify an OTA package, its prompts and SBC framing")
    p.add_argument("ota", nargs="?", default=str(nb_common.OTA_PATH),
                   help="OTA package (default: %(default)s)")
    p.add_argument("reference", nargs="?", default=None,
                   help="optional decoded image to compare against")

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "list":
        return cmd_list(args.image)
    if args.command == "extract":
        return cmd_extract(args.image, args.slot, args.output)
    if args.command == "replace":
        return cmd_replace(args.image, args.slot, args.audio, args.output)
    if args.command == "repack":
        return cmd_repack(args.image, args.output, args.product_id)
    if args.command == "verify":
        return cmd_verify(args.ota, args.reference)
    parser.error("unknown command")  # pragma: no cover - argparse guards this
    return 1


if __name__ == "__main__":
    sys.exit(main())
