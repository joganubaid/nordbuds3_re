# nordbuds3_re

**Reverse engineering the OnePlus Nord Buds 3 (Bestechnic) firmware — with receipts.**

[![CI](https://github.com/joganubaid/nordbuds3_re/actions/workflows/ci.yml/badge.svg)](https://github.com/joganubaid/nordbuds3_re/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![C11](https://img.shields.io/badge/C-C11-informational.svg)](Makefile)

A Bestechnic TWS firmware teardown: the OTA container unpacked, the flash image
mapped, the voice prompts carved out, the crypto audited, and the first eight
firmware functions reconstructed as freestanding C that compile and run on the
host under tests. Every claim points at an address, a byte range, a hash, or a
command you can run from a fresh clone; proven facts and inferences are kept
separate.

> **Analysis only.** There is deliberately no flashing guide in this repository.
> Nothing here has been tested on physical earbuds, and I am not going to publish
> a flashing procedure I have not run myself.

## What's verified

- **OTA container:** `firmware/nordbuds3_firmware.bin` is 14 sequential
  LZMA-alone streams plus a 46-byte trailer (`CRC32_OF_IMAGE=0xD893F740`,
  `PRODUCT_ID=0x069010`). Unpacking yields the 1,821,672-byte decoded flash
  image byte-for-byte, and repacking it reproduces the original OTA
  **bit-exactly** (`88d4cdd5…2c53`).
- **No encrypted region remains.** The high-entropy tail that first looked
  encrypted is **SBC voice-prompt audio**.
- **Prompt table mapped:** `0x1904C0..0x1907E0` is **two 50-slot banks** (A/B)
  with **42 active descriptors**, **24 distinct payload ranges** (22 distinct
  audio byte sequences), **6,906 validated SBC frames**, and **17 shared-payload
  groups** (15 pairs, one 4-slot group, one 3-slot group).
- **No RSA.** Present instead: **two AES implementations**, **two SHA-256
  implementations**, HMAC-SHA256, a PCG-style PRNG, and two CRC32 tables. The
  Elevoc license layer is AES-256-CTR with a hardcoded key/IV.
- **Partial C reconstruction:** 8 of 8,132 decompiled functions (~0.1%) in
  `src/lowlevel/system.c`, each with a `@provenance` tag, a host behavioural
  test, and an original-byte SHA-256 gate.
- **Jump-table audit:** 612 functions are `JUMPOUT` veneers. 93 targets are
  bit-29 aliases of real ROM code; 187 low-memory targets are absent from the
  image.

## Quick start

Requires Python 3.10+, `make`, and a C11 compiler. `ffmpeg` is needed only for
`.wav` extraction/replacement; `cryptography` only for the Elevoc AES model.

```sh
git clone https://github.com/joganubaid/nordbuds3_re.git
cd nordbuds3_re

make check           # C host tests + Python tests + provenance/byte-hash gate
make check-all       # check + OTA round-trip selftest + crypto signature scan

python3 tools/prompt_tool.py list
python3 tools/prompt_tool.py extract 10 /tmp/slot10.sbc
python3 tools/prompt_tool.py extract 10 /tmp/slot10.wav
python3 tools/prompt_tool.py replace 10 /tmp/short.sbc /tmp/patched.bin
python3 tools/prompt_tool.py repack /tmp/patched.bin /tmp/patched_ota.bin
python3 tools/prompt_tool.py verify /tmp/patched_ota.bin /tmp/patched.bin

python3 tools/crypto_hunt.py firmware/nordbuds3_firmware_decompressed.bin \
    --base 0x2C010000
```

`prompt_tool.py` defaults to the files under `firmware/` when arguments are
omitted (`python3 tools/prompt_tool.py list` works with no arguments).
`python3 tools/<tool>.py --help` documents each CLI. The tools are also
installable as `nordbuds3-prompt`, `nordbuds3-crypto` and `nordbuds3-fidelity`
via `pip install .` (see `pyproject.toml`).

## Repository layout

```text
.
├── firmware/                      OTA package + decoded flash image
├── decoded_audio/                 13 contiguous SBC prompt streams (+ WAV decodes)
├── include/nb/lowlevel.h          Register/state constants for the C slice
├── src/lowlevel/system.c          8 reconstructed boot/system-control functions
├── tests/
│   ├── host_bus.{c,h}             Host model of the flattened address space
│   ├── test_lowlevel.c            Host behavioural tests for the C slice
│   └── test_tools.py              End-to-end tests for the Python toolchain
├── tools/
│   ├── prompt_tool.py             list / extract / replace / repack / verify prompts
│   ├── crypto_hunt.py             Generic crypto-signature scanner
│   ├── elevoc_decrypt.py          AES-256-CTR model for the Elevoc license layer
│   ├── verify_fidelity.py         Provenance + original-byte hash gate
│   ├── build_index.py             Rebuild function index + ledger from IDA exports
│   ├── selftest.py                End-to-end regression gate
│   ├── assist_mcp.py              Stdio MCP client for a local IDA Assist bridge
│   └── nb_common.py                Shared paths, constants, pinned digests
├── docs/                          Research reports (see Documentation below)
├── verification/                  Machine-readable evidence and generated gate output
├── third_party/besota/            Vendored upstream BES OTA tool (GPL-3.0, unmodified)
├── Makefile
├── pyproject.toml
├── CONTRIBUTING.md
└── LICENSE
```

## Firmware artifacts

| File | Size | SHA-256 | Role |
|---|---:|---|---|
| `firmware/nordbuds3_firmware.bin` | 1,094,234 B | `88d4cdd5ddf5f97b6b6fe9e4744823b5eaed26f1674c39406fb7ff9f4d112c53` | OTA package (14 LZMA-alone streams + trailer) |
| `firmware/nordbuds3_firmware_decompressed.bin` | 1,821,672 B | `31f10ce5c59fdaa16a673447860a7d55659067e202eb36670c4df5b335e3803f` | Decoded flash image; ROM base `0x2C010000`, `file_offset = VA - 0x2C010000` |
| `verification/decompile.txt` | 8,484,602 B | `7e1a8c4771f461a20175b10ec8822386ea8918761474894928814634a69742ef` | Hex-Rays 9.5 dump (16,466 declarations, 8,132 bodies) |

IDA `.i64` databases are not committed (they are mutable and large). To recreate
one, load the decoded image in IDA 9.5 as ARM 32-bit (Thumb-2) with ROM base
`0x2C010000`; the exported ground truth used by the toolchain is already in
`verification/ida_meta.json` and `verification/ida_functions.json`.

## Documentation

- [`docs/firmware-map.md`](docs/firmware-map.md) — image format, memory map, boot chain, subsystem map, open questions
- [`docs/prompt-table.md`](docs/prompt-table.md) — two-bank descriptor map, SBC framing, shared payloads, full 100-slot dump
- [`docs/decryption.md`](docs/decryption.md) — OTA container, 100% image byte allocation, gap coverage, extracted streams
- [`docs/crypto.md`](docs/crypto.md) — AES/SHA-256/HMAC/PRNG/CRC inventory and the RSA verdict
- [`docs/memory-map.md`](docs/memory-map.md) — live-IDB segments, JUMPOUT aliases, subsystem clustering, command log
- [`docs/decompilation-audit.md`](docs/decompilation-audit.md) — real decompiled bodies vs `JUMPOUT` veneers
- [`docs/ota-validation-review.md`](docs/ota-validation-review.md) — claim-by-claim review of OTA validation findings
- [`docs/journal.md`](docs/journal.md) — author notes and project history
- [`docs/history/encryption-findings.md`](docs/history/encryption-findings.md) — superseded early notes, kept for the audit trail

## Known limitations

- **The C reconstruction is partial:** 8 of 8,132 functions (~0.1%). Host tests
  are finite behavioural checks, not whole-firmware equivalence.
- **612 functions are `JUMPOUT` veneers** to code not present in this image.
  Recovering the absent `0x00xxxxxx` low-memory bodies needs a live-device RAM
  dump (see [`docs/memory-map.md`](docs/memory-map.md)).
- **The Elevoc 128-byte key blob source (`0x281E3000`) is off-image**, so the
  AES-256 license check cannot be completed without a device RAM dump.
- **No differential ARM execution gate** (Unicorn/Capstone/QEMU) exists in this
  checkout; decompiler output is a semantic sketch, not proof.
- **String-derived subsystem names are inferences** from retained log strings.
- **The RSA-absence conclusion is scoped to the captured code/rodata** and
  cannot rule out an unmapped library region.

## Legal, credits, license

OnePlus and Nord Buds are trademarks of their respective owners. The firmware
image is the property of its manufacturer and is included only as the subject
of interoperability and security research. This project is unaffiliated with
and not endorsed by OnePlus, OPPO or Bestechnic.

Credits: [IDA Pro](https://hex-rays.com/ida-pro/) 9.5 / Hex-Rays for the
decompiler dump; [FFmpeg](https://ffmpeg.org/) for SBC decode/encode;
[`nnonickreal/besota`](https://github.com/nnonickreal/besota) for the vendored
upstream BES OTA tool under `third_party/besota/` (GPL-3.0, unmodified, not
tested with Nord Buds 3); the `cryptography` package for the optional AES-CTR
model.

**License:** [MIT](LICENSE). The vendored `third_party/besota/` remains under
its own GPL-3.0 license (see `third_party/besota/LICENSE`). The firmware image
is excluded from the license and remains the property of its manufacturer.
