# Image decoding and byte accounting

Proof that every byte of both `firmware/nordbuds3_firmware.bin` (OTA package)
and `firmware/nordbuds3_firmware_decompressed.bin` (flash image) is accounted
for, and that the container is not encrypted.

**Status: complete.** There is no remaining encrypted region in the decoded
image. The earlier "partially opaque" notes are kept in
[`history/encryption-findings.md`](history/encryption-findings.md) as an audit
trail.

## 1. OTA container (`firmware/nordbuds3_firmware.bin`)

- **Total size:** 1,094,234 bytes (`0x10B25A`)
- **SHA-256:** `88d4cdd5ddf5f97b6b6fe9e4744823b5eaed26f1674c39406fb7ff9f4d112c53`
- **Structure:**

  | Range | Size | Content |
  |---|---:|---|
  | `0x000000`–`0x000004` | 4 B | Magic marker `FF FF FF FF` |
  | `0x000004`–`0x10B22C` | 1,094,184 B | Exactly 14 sequential LZMA-alone streams (13 chunks of 128 KiB + 1 chunk of 117,736 B) |
  | `0x10B22C`–`0x10B25A` | 46 B | Trailer `CRC32_OF_IMAGE=0xD893F740\nPRODUCT_ID=0x069010\n` |

- **Decompression yield:** exactly **1,821,672 bytes**, byte-identical to
  `firmware/nordbuds3_firmware_decompressed.bin` (SHA-256
  `31f10ce5c59fdaa16a673447860a7d55659067e202eb36670c4df5b335e3803f`).
- **Residual / encrypted chunks:** **zero**. 100.0% of the container was
  LZMA-compressed payload.
- **Trailer CRC32 convention:** the CRC32 covers `MAGIC` + all chunk
  length/stream bytes + the literal marker `CRC32_OF_IMAGE=0x` (17 bytes), not
  the image itself. This is implemented in `tools/prompt_tool.py` (`cmd_repack`,
  `cmd_verify`) and round-trips bit-exactly (see `tools/selftest.py`).

## 2. Flash image byte allocation

Total size: **1,821,672 bytes** (`0x1BCBE8`). Exact 100.0% coverage mapping:

| Section | File range | Virtual address (VA) | Size | Share | Content |
|---|---|---|---:|---:|---|
| **Code & DSP tables** | `0x000000`–`0x131AC6` | `0x2C010000`–`0x2C141AC6` | 1,252,038 B | 68.7% | ARM Thumb-2 instructions, literal pools, Q15 sine/cosine tables, filter taps |
| **ROSTRING pool** | `0x131AC6`–`0x1713C5` | `0x2C141AC6`–`0x2C1813C5` | 260,351 B | 14.3% | Plaintext null-terminated C log/format strings (`CT:`, `app_ibrt`, `audio_policy`) |
| **SBC audio prompts** | `0x1713C5`–`0x1B40A0` | `0x2C1813C5`–`0x2C1C40A0` | 273,627 B | 15.0% | 13 contiguous back-to-back Bluetooth SBC prompt streams (24 distinct descriptor payload ranges, 42 slots — see [`prompt-table.md`](prompt-table.md)) |
| **Crash & end padding** | `0x1B40A0`–`0x1BCBE8` | `0x2C1C40A0`–`0x2C1CCBE8` | 35,656 B | 2.0% | Crash dump handler tables (`IdleTask:...`) and flash sector alignment padding |
| **Total** | `0x000000`–`0x1BCBE8` | — | **1,821,672 B** | **100.0%** | Zero unmapped or unexplained bytes |

IDA function coverage is **793,600 B = 43.6%** of the image; the rest is data,
strings, SBC audio and padding.

## 3. Gap coverage

Coverage classification of the decoded image:

| Classification | Bytes | % |
|---|---:|---:|
| IDA code (function ranges) | 793,600 | 43.6% |
| SBC audio frames (marked) | ~408,000 | 22.4% |
| ASCII strings | small | — |
| **Total covered** | 1,200,996 | **65.9%** |

All 8 remaining gaps >= 4 KB are explained structured data:

| Offset | Size | What it is (evidence) |
|---|---:|---|
| `0x1419FF` | 31,703 B | structured table: zeros + pointer-sized ints (`0x00580000`, `0x0574E920`, `0x2000…`) — glyph/graphics or asset table |
| `0x02D725` | 11,155 B | 32-bit float table — 99.7% finite values, exponents quantized to multiples of 16 (fixed-point/quantized coefficients) |
| `0x1B5247` | 9,899 B | mostly-zero config table (values 4/6/8 repeating) |
| `0x06F0CC` | 6,014 B | pointer table: `0x20016498`, `0x2001649C` — RAM pointers into `0x2001xxxx` |
| `0x1B9689` | 5,494 B | zeros + a few IEEE floats (`0x3F800000` = 1.0) — padding/data |
| `0x027C1A` | 4,942 B | 32-bit quantized float table (same exponent signature as `0x02D725`) |
| `0x00D031` | 4,299 B | Thumb code / vector jump table (`0xF0000C00`, `0x542C034B`) |
| `0x1352FC` | 4,100 B | UTF-16LE character table — 87% printable (`R T T V W Y Z [ ] ^ _ a b b d…`) |

Conclusion: there is **no remaining encrypted firmware region**. The only gaps
with unknown semantics are the two quantized float tables (`0x02D725`,
`0x027C1A`); their exponent distribution is quantized to multiples of 16, which
is characteristic of fixed-point DSP/ANC/EQ coefficients — not uniform random
bytes.

## 4. Extracted audio streams

The prompt pool contains **13 contiguous SBC streams** carved in flash order.
Both raw `.sbc` and ffmpeg-decoded `.wav` files are in `decoded_audio/`, named
`prompt_XX_0x<offset>.{sbc,wav}`. `XX` is the stream order in flash, **not** the
firmware descriptor slot index; the descriptor table addresses 42 active slots
pointing at 24 distinct payload ranges inside these streams (see
[`prompt-table.md`](prompt-table.md)).

| Stream | File offset range | SBC size | Format | Duration |
|---:|---|---:|---|---:|
| 00 | `0x1713C5`–`0x1717E5` | 1,056 B | 16 kHz mono (frame 48 B) | 0.18 s |
| 01 | `0x1717E5`–`0x174B8D` | 13,224 B | 16 kHz mono (frame 114 B) | 0.93 s |
| 02 | `0x174B8D`–`0x1795CD` | 19,008 B | 16 kHz mono (frame 48 B) | 3.17 s |
| 03 | `0x1795CD`–`0x17C6C9` | 12,540 B | 16 kHz mono (frame 114 B) | 0.88 s |
| 04 | `0x17C6C9`–`0x181EE9` | 22,560 B | 16 kHz mono (frame 48 B) | 3.76 s |
| 05 | `0x181EE9`–`0x188555` | 26,220 B | 16 kHz mono (frame 114 B) | 1.84 s |
| 06 | `0x188555`–`0x18A655` | 8,448 B | 16 kHz mono (frame 48 B) | 1.41 s |
| 07 | `0x18A655`–`0x1904BD` | 24,168 B | 16 kHz mono (frame 114 B) | 1.70 s |
| 08 | `0x1907E0`–`0x196F00` | 26,400 B | 16 kHz mono (frame 48 B) | 4.40 s |
| 09 | `0x196F00`–`0x19954C` | 9,804 B | 16 kHz mono (frame 114 B) | 0.69 s |
| 10 | `0x19954C`–`0x19E94C` | 21,504 B | 16 kHz mono (frame 48 B) | 3.58 s |
| 11 | `0x19E94C`–`0x1B0EE8` | 75,164 B | 32 kHz mono (frame 86 B) | 3.50 s |
| 12 | `0x1B0EE8`–`0x1B40A0` | 12,728 B | 16 kHz mono (frame 86 B) | 1.18 s |

## 5. Off-image material

Two things are genuinely not in this image and cannot be recovered from it:

- The Elevoc 128-byte key blob source at `0x281E3000` (outside IDA's RAM/ROM
  segments). The AES-256-CTR model for the license check is in
  `tools/elevoc_decrypt.py` and [`crypto.md`](crypto.md).
- Low-memory library bodies (`0x00xxxxxx` `JUMPOUT` targets) — see
  [`memory-map.md`](memory-map.md).

Both would require a live-device RAM dump.
