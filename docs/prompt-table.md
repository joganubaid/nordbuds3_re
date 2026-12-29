# Sound-prompt descriptor table map

Two-bank descriptor map, SBC framing and shared-payload analysis for the
OnePlus Nord Buds 3 (Bestechnic) firmware.

**Input:** `firmware/nordbuds3_firmware_decompressed.bin` (1,821,672 B, SHA-256
`31f10ce5c59fdaa16a673447860a7d55659067e202eb36670c4df5b335e3803f`), parsed
from raw bytes with Python only.

**Implemented by:** `tools/prompt_tool.py` (`list`, `extract`, `replace`,
`repack`, `verify`), covered by `tests/test_tools.py`.

## 0. Headline findings

1. The 0x320-byte region at `0x1904C0..0x1907E0` is **two consecutive tables of 50 eight-byte descriptors**, not one table of 100:
   - Table A: `0x1904C0..0x19064F` (last entry starts `0x190648`), 50 slots, **21 active**.
   - Table B: `0x190650..0x1907DF` (last entry starts `0x1907D8`), 50 slots, **21 active**.
   - Stride 8 B, little-endian `(u32 flash_VA, u32 byte_size)`; `file_offset = VA - 0x2C010000`.
2. An earlier revision of `tools/prompt_tool.py` reported **40** entries because its upper VA bound
   `0x2C1C0000` silently discarded the two highest prompts at VA `0x2C1C0EE8` (slots 10 and 60).
   The current tool uses `ROM_END = 0x2C1CCBE8`; the true active count is **42**.
   The `idx` values are unique global slot numbers 0..99; what is duplicated is the **payload**, not the index:
   18 A/B slot pairs have byte-identical `(VA, size, audio)`.
3. All 42 declared sizes are **exact multiples** of the SBC frame length (no padding/truncation).
4. The 42 active descriptors address **24 distinct, non-overlapping flash payloads**. The 13 'prompt streams'
   in [`decryption.md`](decryption.md) are concatenations of adjacent same-config prompts, not 13 prompts.
5. Replacing one descriptor's audio generally **must** patch its twin in table B (18 twin pairs).
   Slots 32/82 (VA 0x2C18E409) and 40/90 (VA 0x2C18F669) are two twin pairs with byte-identical 1,536 B
   audio at two different addresses; slots 49/99 (VA 0x2C1A954C) and 87 (VA 0x2C184B8D) are three
   descriptors holding byte-identical 7,008 B audio at two different addresses.
6. Independent OTA re-pack reproduced `nordbuds3_firmware.bin` bit-for-bit (SHA-256 `88d4cdd5…2c53`).

## 1. Structure of the descriptor region

| Property | Value |
|---|---|
| Region | `0x1904C0` .. `0x1907E0` (exclusive end), 0x320 B = 100 slots |
| SHA-256 of region | `c078a11b60137cb1a8686c7d8469b4059777defc62372255c13c34b8282e6ed8` |
| Entry format | `<I` VA (offset 0), `<I` size (offset +4) |
| Table A | slots 0..49, `0x1904C0..0x190650`, SHA-256 `b81b4cce7ee7f3570339c9ae1fa92b9a81bb61d7ebc28a711de5758e3e8b96c8` |
| Table B | slots 50..99, `0x190650..0x1907E0`, SHA-256 `41c416524621ad6ed1dc1594d5aefaacdaa78b8d7dff2573c6880b03e90119bb` |
| Active / inactive | 42 active (`size>0`), 58 inactive (`size==0`) = 29 + 29 |
| Region ends | exactly at `0x1907E0`, the start of the first payload after the table (slot 22/72) |
| Bytes just before | `0x1904BD..0x1904C0` = `00 00 00` (3-byte alignment pad) |

### 1.1 Evidence for the two-table split

- Slot ranges 0..9, 10..31 and 40..49 are **byte-identical** between A and B (47 of 50 slot pairs match).
- Only slot pairs 37/87, 38/88, 39/89 differ — the same three prompt IDs resolve to different audio:

| Slot A | VA / size | Slot B | VA / size |
|---|---|---|---|
| #37 | 0x2C1817E5 / 13224 B | #87 | 0x2C184B8D / 7008 B |
| #38 | 0x2C1895CD / 12540 B | #88 | 0x2C18C6C9 / 7488 B |
| #39 | 0x2C1A6F00 / 9804 B | #89 | 0x2C1AB0AC / 7488 B |

This is consistent with two parallel prompt banks indexed by the same prompt ID (very likely two
languages / two voice sets, cf. the firmware log string `"language is set to: %d"` and
`"current_prompt_id = %x"` at `sub_2C11B870`), with only three prompts localized and the rest shared.
The actual language names are **not** recoverable from the bytes; confidence in 'two parallel banks'
is high, in 'two languages specifically' is medium.

### 1.2 What the 58 unused slots contain

Every inactive slot has `size == 0` but a **non-zero VA**, and that VA always points at a valid SBC
syncword `0x9C` inside the prompt pool. Only **nine** distinct stale VAs recur (all are starts of real prompts):

| Stale VA | File offset | Occurrences | Header | Actual prompt at this VA |
|---|---|---:|---|---|
| 0x2C18F669 | 0x17F669 | 14 | 9c3114b7 | slot #90 (B), 1536 B |
| 0x2C18EA09 | 0x17EA09 | 8 | 9c311426 | slot #95 (B), 3168 B |
| 0x2C1895CD | 0x1795CD | 6 | 9c31354f | slot #38 (A), 12540 B |
| 0x2C1813C5 | 0x1713C5 | 6 | 9c3114c1 | slot #91 (B), 1056 B |
| 0x2C184B8D | 0x174B8D | 6 | 9c31147e | slot #87 (B), 7008 B |
| 0x2C191EE9 | 0x181EE9 | 6 | 9c31354f | slot #93 (B), 26220 B |
| 0x2C18C6C9 | 0x17C6C9 | 6 | 9c311496 | slot #88 (B), 7488 B |
| 0x2C19A0B5 | 0x18A0B5 | 4 | 9c31141e | slot #97 (B), 1440 B |
| 0x2C1A6F00 | 0x196F00 | 2 | 9c31354f | slot #39 (A), 9804 B |

Inactive slots by table: A = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29, 30, 31; B = 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 73, 74, 75, 76, 77, 78, 79, 80, 81.

Interpretation: the bank is a fixed 50-slot-per-set array (high confidence); disabled slots retain a VA
while a zero size deactivates them (high confidence). Those VA values are not random — all nine point at
the start of a real SBC prompt in the current image — so they look like remnants of an earlier, smaller
descriptor generation, expanded to 50 slots with only the 21 used slots given real sizes (medium
confidence; the historical table itself is not present in the image). Because the tool filters on
`size > 0` these stale pointers are harmless for audio, but they are a trap for any code that follows a
VA without checking its size.

## 2. Full active-entry map (42 descriptors, frame-validated)

SBC frame layout used (verified frame-by-frame and against ffmpeg's decoded sample counts):

- header `9C b1 b2 b3`; `b1[7:6]` = sampling-frequency index (0=16 kHz, 1=32 kHz), `b1[5:4]` = block
  index (3 → 16 blocks), `b1[3:2]` = channel mode (0 = mono), `b2 & 0x3F` = bitpool.
- All frames here are mono, 16 blocks, 8 subbands = 128 samples/frame; scale-factor array = 4 B.
- Frame length `L = 4 + 4 + ceil(16*bitpool/8) = 8 + 2*bitpool` → 48 B (bp 20), 86 B (bp 39), 114 B (bp 53).
  (The 'subband' bit-field reads 0 in these headers; the 8-subband interpretation is forced by the decoded
  sample counts, e.g. prompt #11 = 111,872 samples = 874 frames × 128. Using the textbook 4-subband
  mapping would give 46/84/112 B and contradict the observed 48/86/114 B strides.)
- Duration = frames × 128 / sample_rate.

| Slot | Table | Descriptor offset | VA | File offset | Size (B) | SBC header | Rate (Hz) | Bitpool | Frame len | Frames | rem | Duration (s) | Copy A/B twins | SHA-256[:12] |
|---:|:---:|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|---|---|
| 10 | A | 0x190510 | 0x2C1C0EE8 | 0x1B0EE8 | 12728 | 9c312775 | 16000 | 39 | 86 | 148 | 0 | 1.184 | #60 | `1dd4eedea1a9` |
| 11 | A | 0x190518 | 0x2C1AE94C | 0x19E94C | 75164 | 9c71270a | 32000 | 39 | 86 | 874 | 0 | 3.496 | #61 | `53dd3386e353` |
| 22 | A | 0x190570 | 0x2C1A07E0 | 0x1907E0 | 24480 | 9c3114e7 | 16000 | 20 | 48 | 510 | 0 | 4.080 | #72 | `56e3a3a145cd` |
| 32 | A | 0x1905C0 | 0x2C18E409 | 0x17E409 | 1536 | 9c3114b7 | 16000 | 20 | 48 | 32 | 0 | 0.256 | #82 | `5d3b7322c47d` |
| 33 | A | 0x1905C8 | 0x2C198555 | 0x188555 | 7008 | 9c311437 | 16000 | 20 | 48 | 146 | 0 | 1.168 | #83 | `95f6feaab9c3` |
| 34 | A | 0x1905D0 | 0x2C1ACDEC | 0x19CDEC | 7008 | 9c311415 | 16000 | 20 | 48 | 146 | 0 | 1.168 | #84 | `3f4bcadc8b2b` |
| 35 | A | 0x1905D8 | 0x2C190809 | 0x180809 | 2976 | 9c3114b3 | 16000 | 20 | 48 | 62 | 0 | 0.496 | #85 | `d972b9a9f936` |
| 36 | A | 0x1905E0 | 0x2C18FC69 | 0x17FC69 | 2976 | 9c31143c | 16000 | 20 | 48 | 62 | 0 | 0.496 | #86 | `c998a108ecad` |
| 37 | A | 0x1905E8 | 0x2C1817E5 | 0x1717E5 | 13224 | 9c31354f | 16000 | 53 | 114 | 116 | 0 | 0.928 | — | `bfec7e22965b` |
| 38 | A | 0x1905F0 | 0x2C1895CD | 0x1795CD | 12540 | 9c31354f | 16000 | 53 | 114 | 110 | 0 | 0.880 | — | `a875d23f28b0` |
| 39 | A | 0x1905F8 | 0x2C1A6F00 | 0x196F00 | 9804 | 9c31354f | 16000 | 53 | 114 | 86 | 0 | 0.688 | — | `86d372c335a7` |
| 40 | A | 0x190600 | 0x2C18F669 | 0x17F669 | 1536 | 9c3114b7 | 16000 | 20 | 48 | 32 | 0 | 0.256 | #90 | `5d3b7322c47d` |
| 41 | A | 0x190608 | 0x2C1813C5 | 0x1713C5 | 1056 | 9c3114c1 | 16000 | 20 | 48 | 22 | 0 | 0.176 | #91 | `0495b7eef34b` |
| 42 | A | 0x190610 | 0x2C1866ED | 0x1766ED | 12000 | 9c311469 | 16000 | 20 | 48 | 250 | 0 | 2.000 | #92 | `e50ea65d2f48` |
| 43 | A | 0x190618 | 0x2C191EE9 | 0x181EE9 | 26220 | 9c31354f | 16000 | 53 | 114 | 230 | 0 | 1.840 | #93 | `3843015d6d44` |
| 44 | A | 0x190620 | 0x2C19A655 | 0x18A655 | 24168 | 9c31354f | 16000 | 53 | 114 | 212 | 0 | 1.696 | #94 | `81ece854e140` |
| 45 | A | 0x190628 | 0x2C18EA09 | 0x17EA09 | 3168 | 9c311426 | 16000 | 20 | 48 | 66 | 0 | 0.528 | #95 | `de5c9dad94d8` |
| 46 | A | 0x190630 | 0x2C1913A9 | 0x1813A9 | 2880 | 9c3114a7 | 16000 | 20 | 48 | 60 | 0 | 0.480 | #96 | `eb266452f9e2` |
| 47 | A | 0x190638 | 0x2C19A0B5 | 0x18A0B5 | 1440 | 9c31141e | 16000 | 20 | 48 | 30 | 0 | 0.240 | #97 | `38b27d2515c8` |
| 48 | A | 0x190640 | 0x2C1A6780 | 0x196780 | 1920 | 9c31141e | 16000 | 20 | 48 | 40 | 0 | 0.320 | #98 | `e0fc90a02053` |
| 49 | A | 0x190648 | 0x2C1A954C | 0x19954C | 7008 | 9c31147e | 16000 | 20 | 48 | 146 | 0 | 1.168 | #99 | `7079f3d83787` |
| 60 | B | 0x1906A0 | 0x2C1C0EE8 | 0x1B0EE8 | 12728 | 9c312775 | 16000 | 39 | 86 | 148 | 0 | 1.184 | #10 | `1dd4eedea1a9` |
| 61 | B | 0x1906A8 | 0x2C1AE94C | 0x19E94C | 75164 | 9c71270a | 32000 | 39 | 86 | 874 | 0 | 3.496 | #11 | `53dd3386e353` |
| 72 | B | 0x190700 | 0x2C1A07E0 | 0x1907E0 | 24480 | 9c3114e7 | 16000 | 20 | 48 | 510 | 0 | 4.080 | #22 | `56e3a3a145cd` |
| 82 | B | 0x190750 | 0x2C18E409 | 0x17E409 | 1536 | 9c3114b7 | 16000 | 20 | 48 | 32 | 0 | 0.256 | #32 | `5d3b7322c47d` |
| 83 | B | 0x190758 | 0x2C198555 | 0x188555 | 7008 | 9c311437 | 16000 | 20 | 48 | 146 | 0 | 1.168 | #33 | `95f6feaab9c3` |
| 84 | B | 0x190760 | 0x2C1ACDEC | 0x19CDEC | 7008 | 9c311415 | 16000 | 20 | 48 | 146 | 0 | 1.168 | #34 | `3f4bcadc8b2b` |
| 85 | B | 0x190768 | 0x2C190809 | 0x180809 | 2976 | 9c3114b3 | 16000 | 20 | 48 | 62 | 0 | 0.496 | #35 | `d972b9a9f936` |
| 86 | B | 0x190770 | 0x2C18FC69 | 0x17FC69 | 2976 | 9c31143c | 16000 | 20 | 48 | 62 | 0 | 0.496 | #36 | `c998a108ecad` |
| 87 | B | 0x190778 | 0x2C184B8D | 0x174B8D | 7008 | 9c31147e | 16000 | 20 | 48 | 146 | 0 | 1.168 | — | `7079f3d83787` |
| 88 | B | 0x190780 | 0x2C18C6C9 | 0x17C6C9 | 7488 | 9c311496 | 16000 | 20 | 48 | 156 | 0 | 1.248 | — | `a3b7a9700cba` |
| 89 | B | 0x190788 | 0x2C1AB0AC | 0x19B0AC | 7488 | 9c311431 | 16000 | 20 | 48 | 156 | 0 | 1.248 | — | `386ce40bab9d` |
| 90 | B | 0x190790 | 0x2C18F669 | 0x17F669 | 1536 | 9c3114b7 | 16000 | 20 | 48 | 32 | 0 | 0.256 | #40 | `5d3b7322c47d` |
| 91 | B | 0x190798 | 0x2C1813C5 | 0x1713C5 | 1056 | 9c3114c1 | 16000 | 20 | 48 | 22 | 0 | 0.176 | #41 | `0495b7eef34b` |
| 92 | B | 0x1907A0 | 0x2C1866ED | 0x1766ED | 12000 | 9c311469 | 16000 | 20 | 48 | 250 | 0 | 2.000 | #42 | `e50ea65d2f48` |
| 93 | B | 0x1907A8 | 0x2C191EE9 | 0x181EE9 | 26220 | 9c31354f | 16000 | 53 | 114 | 230 | 0 | 1.840 | #43 | `3843015d6d44` |
| 94 | B | 0x1907B0 | 0x2C19A655 | 0x18A655 | 24168 | 9c31354f | 16000 | 53 | 114 | 212 | 0 | 1.696 | #44 | `81ece854e140` |
| 95 | B | 0x1907B8 | 0x2C18EA09 | 0x17EA09 | 3168 | 9c311426 | 16000 | 20 | 48 | 66 | 0 | 0.528 | #45 | `de5c9dad94d8` |
| 96 | B | 0x1907C0 | 0x2C1913A9 | 0x1813A9 | 2880 | 9c3114a7 | 16000 | 20 | 48 | 60 | 0 | 0.480 | #46 | `eb266452f9e2` |
| 97 | B | 0x1907C8 | 0x2C19A0B5 | 0x18A0B5 | 1440 | 9c31141e | 16000 | 20 | 48 | 30 | 0 | 0.240 | #47 | `38b27d2515c8` |
| 98 | B | 0x1907D0 | 0x2C1A6780 | 0x196780 | 1920 | 9c31141e | 16000 | 20 | 48 | 40 | 0 | 0.320 | #48 | `e0fc90a02053` |
| 99 | B | 0x1907D8 | 0x2C1A954C | 0x19954C | 7008 | 9c31147e | 16000 | 20 | 48 | 146 | 0 | 1.168 | #49 | `7079f3d83787` |

**Validation:** every one of the 42 descriptors has `size % frame_len == 0` and every expected frame
position starts with `9C` and repeats the same `b1`/`b2` (4,000+ frames checked). There are **zero**
padding/truncation risks in the declared sizes. Sample-rate detection must use `b1[7:6]`; only slot
11/61 is 32 kHz, which happens to be the one with size 75,164 B — the current `size == 75164` test
works only for this exact image.

## 3. Overlap and shared-payload analysis

### 3.1 Flash overlaps

The 42 active ranges form **24 disjoint, contiguous prompt payloads**. The only overlaps are the
expected A/B twin pairs (both descriptors address the very same bytes). There are 18 such pairs:

- #10 (A) and #60 (B): `0x1B0EE8..0x1B40A0`, 12728 B — identical bytes.
- #11 (A) and #61 (B): `0x19E94C..0x1B0EE8`, 75164 B — identical bytes.
- #22 (A) and #72 (B): `0x1907E0..0x196780`, 24480 B — identical bytes.
- #32 (A) and #82 (B): `0x17E409..0x17EA09`, 1536 B — identical bytes.
- #33 (A) and #83 (B): `0x188555..0x18A0B5`, 7008 B — identical bytes.
- #34 (A) and #84 (B): `0x19CDEC..0x19E94C`, 7008 B — identical bytes.
- #35 (A) and #85 (B): `0x180809..0x1813A9`, 2976 B — identical bytes.
- #36 (A) and #86 (B): `0x17FC69..0x180809`, 2976 B — identical bytes.
- #40 (A) and #90 (B): `0x17F669..0x17FC69`, 1536 B — identical bytes.
- #41 (A) and #91 (B): `0x1713C5..0x1717E5`, 1056 B — identical bytes.
- #42 (A) and #92 (B): `0x1766ED..0x1795CD`, 12000 B — identical bytes.
- #43 (A) and #93 (B): `0x181EE9..0x188555`, 26220 B — identical bytes.
- #44 (A) and #94 (B): `0x18A655..0x1904BD`, 24168 B — identical bytes.
- #45 (A) and #95 (B): `0x17EA09..0x17F669`, 3168 B — identical bytes.
- #46 (A) and #96 (B): `0x1813A9..0x181EE9`, 2880 B — identical bytes.
- #47 (A) and #97 (B): `0x18A0B5..0x18A655`, 1440 B — identical bytes.
- #48 (A) and #98 (B): `0x196780..0x196F00`, 1920 B — identical bytes.
- #49 (A) and #99 (B): `0x19954C..0x19B0AC`, 7008 B — identical bytes.

No *distinct* payloads overlap: the sorted ranges abut exactly (e.g. `0x1713C5..0x1717E5`, then
`0x1717E5..0x174B8D`, …). The descriptor table itself occupies `0x1904C0..0x1907E0`, i.e. it is
inserted into the 0x323-byte gap between the payload ending at `0x1904BD` and the one starting at
`0x1907E0`; no descriptor points into the table.

### 3.2 Byte-identical payload groups

| Slots | VA(s) | Size | Note |
|---|---|---:|---|
| #10, #60 | 0x2C1C0EE8, 0x2C1C0EE8 | 12728 | same VA (A/B duplicate) |
| #11, #61 | 0x2C1AE94C, 0x2C1AE94C | 75164 | same VA (A/B duplicate) |
| #22, #72 | 0x2C1A07E0, 0x2C1A07E0 | 24480 | same VA (A/B duplicate) |
| #32, #82 / #40, #90 | 0x2C18E409 / 0x2C18F669 | 1536 | two A/B twin pairs, identical audio at two different VAs |
| #33, #83 | 0x2C198555, 0x2C198555 | 7008 | same VA (A/B duplicate) |
| #34, #84 | 0x2C1ACDEC, 0x2C1ACDEC | 7008 | same VA (A/B duplicate) |
| #35, #85 | 0x2C190809, 0x2C190809 | 2976 | same VA (A/B duplicate) |
| #36, #86 | 0x2C18FC69, 0x2C18FC69 | 2976 | same VA (A/B duplicate) |
| #41, #91 | 0x2C1813C5, 0x2C1813C5 | 1056 | same VA (A/B duplicate) |
| #42, #92 | 0x2C1866ED, 0x2C1866ED | 12000 | same VA (A/B duplicate) |
| #43, #93 | 0x2C191EE9, 0x2C191EE9 | 26220 | same VA (A/B duplicate) |
| #44, #94 | 0x2C19A655, 0x2C19A655 | 24168 | same VA (A/B duplicate) |
| #45, #95 | 0x2C18EA09, 0x2C18EA09 | 3168 | same VA (A/B duplicate) |
| #46, #96 | 0x2C1913A9, 0x2C1913A9 | 2880 | same VA (A/B duplicate) |
| #47, #97 | 0x2C19A0B5, 0x2C19A0B5 | 1440 | same VA (A/B duplicate) |
| #48, #98 | 0x2C1A6780, 0x2C1A6780 | 1920 | same VA (A/B duplicate) |
| #49, #87, #99 | 0x2C1A954C, 0x2C184B8D, 0x2C1A954C | 7008 | identical audio; two physical copies (#49/#99 share 0x2C1A954C, #87 is at 0x2C184B8D) |

Consequences for `replace`:

- Slots 32/82 (VA `0x2C18E409`, file `0x17E409`) and 40/90 (VA `0x2C18F669`, file `0x17F669`) are
  **two A/B twin pairs with byte-identical 1,536 B audio**. Patching one address does not change the
  other; each twin pair needs both of its size fields updated together.
- Slots 49 and 99 share VA `0x2C1A954C` (file `0x19954C`); slot 87 uses a second physical copy at
  VA `0x2C184B8D` (file `0x174B8D`). All three hold the same 7,008 B clip. Patching one physical
  copy leaves the other unchanged.
- Every A/B twin pair (18 pairs) needs both descriptor size fields updated; if only one is updated, the
  twin will read past the new (shorter) audio into the next prompt.

### 3.3 Relation to the 13 streams in decryption.md

| Carved stream | Real descriptors inside it |
|---|---|
| #00 0x1713C5 1,056 B | #41/#91 |
| #01 0x1717E5 13,224 B | #37 |
| #02 0x174B8D 19,008 B | #87 (7,008) + #42 (12,000), both 48 B frames |
| #03 0x1795CD 12,540 B | #38 |
| #04 0x17C6C9 22,560 B | #88 (7,488) + #32 (1,536) + #45 (3,168) + #40 (1,536) + #36 (2,976) + #35 (2,976) + #46 (2,880) |
| #05 0x181EE9 26,220 B | #43/#93 |
| #06 0x188555 8,448 B | #33 (7,008) + #47 (1,440) |
| #07 0x18A655 24,168 B | #44/#94 |
| #08 0x1907E0 26,400 B | #22 (24,480) + #48 (1,920) |
| #09 0x196F00 9,804 B | #39 |
| #10 0x19954C 21,504 B | #49 (7,008) + #89 (7,488) + #34 (7,008) |
| #11 0x19E94C 75,164 B | #11/#61 (32 kHz) |
| #12 0x1B0EE8 12,728 B | #10/#60 |

Sum of the 24 distinct payloads = 272,824 B; adding the 803 B table/gap gives the 273,627 B 'SBC region'
of [`decryption.md`](decryption.md). Its durations are consistent with this map (e.g. stream #04 = 1.248+0.256+
0.528+0.256+0.496+0.496+0.480 = 3.760 s).

## 4. Independent OTA round-trip verification

Run from the repository root with a temporary output directory:

```sh
OUT=$(mktemp -d)
python3 tools/prompt_tool.py repack firmware/nordbuds3_firmware_decompressed.bin \
  "$OUT/nb_independent_roundtrip.bin"
sha256sum firmware/nordbuds3_firmware.bin "$OUT/nb_independent_roundtrip.bin"
```

```
88d4cdd5ddf5f97b6b6fe9e4744823b5eaed26f1674c39406fb7ff9f4d112c53  firmware/nordbuds3_firmware.bin
88d4cdd5ddf5f97b6b6fe9e4744823b5eaed26f1674c39406fb7ff9f4d112c53  .../nb_independent_roundtrip.bin
```

This round-trip is automated in `tools/selftest.py` and
`tests/test_tools.py`.

An independent LZMA decoder (separate script, 14 chunks of 131,072 B, trailer `CRC32_OF_IMAGE=0xD893F740`,
`PRODUCT_ID=0x069010`) recovered 1,821,672 B with SHA-256 `31f10ce5…3803f`, byte-identical to the repo
decompressed image, and its recomputed CRC32 matches the trailer. **Round-trip confirmed independently.**

## 5. Implementation in `tools/prompt_tool.py`

All eight recommendations from the original audit are implemented and covered
by `tests/test_tools.py`: `ROM_END = 0x2C1CCBE8` includes slots 10/60; both
banks are modelled explicitly (`bank`, `local`, global `idx`); `sbc_info()`
validates every header and frame; `replace` groups descriptors by
`(size, sha256)` and patches every distinct VA; short replacements are padded
with whole SBC frames; and the regression tests pin the two 50-slot banks, 42
active descriptors, 6,906 frames, 24 distinct payload ranges, 22 distinct
audio byte sequences, 17 shared groups (15 pairs, one 4-slot group, one 3-slot
group), known slot properties and the table-region SHA-256
`c078a11b60137cb1a8686c7d8469b4059777defc62372255c13c34b8282e6ed8`.

## 6. Confidence levels

| Claim | Confidence | Basis |
|---|---|---|
| Two 50-slot banks at 0x1904C0/0x190650, 8-byte stride | **High** | Direct byte dump; 47/50 slot pairs byte-identical; exact 0x190 boundaries |
| 42 active slots, 58 zero-size with stale VAs | **High** | Direct `(VA,size)` parse of all 100 entries |
| 24 disjoint flash payloads; all sizes exact frame multiples | **High** | Frame-by-frame sync/header check of 4,000+ frames + ffmpeg sample counts |
| SBC config 16 kHz/32 kHz, mono, 16 blocks, 8 subbands, L = 8+2*bp | **High** | Empirical stride + decoded WAV sample counts |
| A/B tables are two language/voice banks | **Medium** | Structural symmetry + firmware strings; language identities not present in bytes |
| Inactive VAs are stale pointers from an earlier smaller table | **Medium** | All nine point to valid current SBC starts; zero sizes; no historical table in image |
| OTA repack is bit-exact | **High** | Independent filename, SHA-256 and independent LZMA decode/CRC |

## 7. Reproducing this map

```sh
python3 tools/prompt_tool.py list
python3 tools/prompt_tool.py verify
python3 tools/prompt_tool.py repack firmware/nordbuds3_firmware_decompressed.bin \
    "$(mktemp -d)/roundtrip.bin"
sha256sum firmware/nordbuds3_firmware.bin
python3 -m unittest tests.test_tools -v
ffmpeg -hide_banner -f sbc -i decoded_audio/prompt_11_0x19E94C.sbc -f null -
```

The frame-by-frame analysis and the appendix dump below were produced by
ad-hoc Python scripts run outside the repository. `tools/prompt_tool.py list`
prints the active table and `tools/prompt_tool.py verify` validates every SBC
frame.

## Appendix A — complete 0x1904C0..0x1907E0 dump (100 × 8-byte entries)

`idx` is the flat slot number; `raw` is the 8 bytes at `0x1904C0 + 8*idx` as stored
(little-endian VA then little-endian size). `A` = slots 0..49, `B` = slots 50..99.

| idx | off | VA | size | raw |
|---:|---|---|---:|---|
| 0 | 0x1904C0 | 0x2C18EA09 | 0 | `09ea182c00000000` |
| 1 | 0x1904C8 | 0x2C1895CD | 0 | `cd95182c00000000` |
| 2 | 0x1904D0 | 0x2C1895CD | 0 | `cd95182c00000000` |
| 3 | 0x1904D8 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 4 | 0x1904E0 | 0x2C18EA09 | 0 | `09ea182c00000000` |
| 5 | 0x1904E8 | 0x2C18EA09 | 0 | `09ea182c00000000` |
| 6 | 0x1904F0 | 0x2C1895CD | 0 | `cd95182c00000000` |
| 7 | 0x1904F8 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 8 | 0x190500 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 9 | 0x190508 | 0x2C18EA09 | 0 | `09ea182c00000000` |
| 10 | 0x190510 | 0x2C1C0EE8 | 12728 | `e80e1c2cb8310000` |
| 11 | 0x190518 | 0x2C1AE94C | 75164 | `4ce91a2c9c250100` |
| 12 | 0x190520 | 0x2C1813C5 | 0 | `c513182c00000000` |
| 13 | 0x190528 | 0x2C184B8D | 0 | `8d4b182c00000000` |
| 14 | 0x190530 | 0x2C191EE9 | 0 | `e91e192c00000000` |
| 15 | 0x190538 | 0x2C18C6C9 | 0 | `c9c6182c00000000` |
| 16 | 0x190540 | 0x2C1A6F00 | 0 | `006f1a2c00000000` |
| 17 | 0x190548 | 0x2C19A0B5 | 0 | `b5a0192c00000000` |
| 18 | 0x190550 | 0x2C184B8D | 0 | `8d4b182c00000000` |
| 19 | 0x190558 | 0x2C1813C5 | 0 | `c513182c00000000` |
| 20 | 0x190560 | 0x2C184B8D | 0 | `8d4b182c00000000` |
| 21 | 0x190568 | 0x2C18C6C9 | 0 | `c9c6182c00000000` |
| 22 | 0x190570 | 0x2C1A07E0 | 24480 | `e0071a2ca05f0000` |
| 23 | 0x190578 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 24 | 0x190580 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 25 | 0x190588 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 26 | 0x190590 | 0x2C191EE9 | 0 | `e91e192c00000000` |
| 27 | 0x190598 | 0x2C18C6C9 | 0 | `c9c6182c00000000` |
| 28 | 0x1905A0 | 0x2C191EE9 | 0 | `e91e192c00000000` |
| 29 | 0x1905A8 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 30 | 0x1905B0 | 0x2C19A0B5 | 0 | `b5a0192c00000000` |
| 31 | 0x1905B8 | 0x2C1813C5 | 0 | `c513182c00000000` |
| 32 | 0x1905C0 | 0x2C18E409 | 1536 | `09e4182c00060000` |
| 33 | 0x1905C8 | 0x2C198555 | 7008 | `5585192c601b0000` |
| 34 | 0x1905D0 | 0x2C1ACDEC | 7008 | `eccd1a2c601b0000` |
| 35 | 0x1905D8 | 0x2C190809 | 2976 | `0908192ca00b0000` |
| 36 | 0x1905E0 | 0x2C18FC69 | 2976 | `69fc182ca00b0000` |
| 37 | 0x1905E8 | 0x2C1817E5 | 13224 | `e517182ca8330000` |
| 38 | 0x1905F0 | 0x2C1895CD | 12540 | `cd95182cfc300000` |
| 39 | 0x1905F8 | 0x2C1A6F00 | 9804 | `006f1a2c4c260000` |
| 40 | 0x190600 | 0x2C18F669 | 1536 | `69f6182c00060000` |
| 41 | 0x190608 | 0x2C1813C5 | 1056 | `c513182c20040000` |
| 42 | 0x190610 | 0x2C1866ED | 12000 | `ed66182ce02e0000` |
| 43 | 0x190618 | 0x2C191EE9 | 26220 | `e91e192c6c660000` |
| 44 | 0x190620 | 0x2C19A655 | 24168 | `55a6192c685e0000` |
| 45 | 0x190628 | 0x2C18EA09 | 3168 | `09ea182c600c0000` |
| 46 | 0x190630 | 0x2C1913A9 | 2880 | `a913192c400b0000` |
| 47 | 0x190638 | 0x2C19A0B5 | 1440 | `b5a0192ca0050000` |
| 48 | 0x190640 | 0x2C1A6780 | 1920 | `80671a2c80070000` |
| 49 | 0x190648 | 0x2C1A954C | 7008 | `4c951a2c601b0000` |
| 50 | 0x190650 | 0x2C18EA09 | 0 | `09ea182c00000000` |
| 51 | 0x190658 | 0x2C1895CD | 0 | `cd95182c00000000` |
| 52 | 0x190660 | 0x2C1895CD | 0 | `cd95182c00000000` |
| 53 | 0x190668 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 54 | 0x190670 | 0x2C18EA09 | 0 | `09ea182c00000000` |
| 55 | 0x190678 | 0x2C18EA09 | 0 | `09ea182c00000000` |
| 56 | 0x190680 | 0x2C1895CD | 0 | `cd95182c00000000` |
| 57 | 0x190688 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 58 | 0x190690 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 59 | 0x190698 | 0x2C18EA09 | 0 | `09ea182c00000000` |
| 60 | 0x1906A0 | 0x2C1C0EE8 | 12728 | `e80e1c2cb8310000` |
| 61 | 0x1906A8 | 0x2C1AE94C | 75164 | `4ce91a2c9c250100` |
| 62 | 0x1906B0 | 0x2C1813C5 | 0 | `c513182c00000000` |
| 63 | 0x1906B8 | 0x2C184B8D | 0 | `8d4b182c00000000` |
| 64 | 0x1906C0 | 0x2C191EE9 | 0 | `e91e192c00000000` |
| 65 | 0x1906C8 | 0x2C18C6C9 | 0 | `c9c6182c00000000` |
| 66 | 0x1906D0 | 0x2C1A6F00 | 0 | `006f1a2c00000000` |
| 67 | 0x1906D8 | 0x2C19A0B5 | 0 | `b5a0192c00000000` |
| 68 | 0x1906E0 | 0x2C184B8D | 0 | `8d4b182c00000000` |
| 69 | 0x1906E8 | 0x2C1813C5 | 0 | `c513182c00000000` |
| 70 | 0x1906F0 | 0x2C184B8D | 0 | `8d4b182c00000000` |
| 71 | 0x1906F8 | 0x2C18C6C9 | 0 | `c9c6182c00000000` |
| 72 | 0x190700 | 0x2C1A07E0 | 24480 | `e0071a2ca05f0000` |
| 73 | 0x190708 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 74 | 0x190710 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 75 | 0x190718 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 76 | 0x190720 | 0x2C191EE9 | 0 | `e91e192c00000000` |
| 77 | 0x190728 | 0x2C18C6C9 | 0 | `c9c6182c00000000` |
| 78 | 0x190730 | 0x2C191EE9 | 0 | `e91e192c00000000` |
| 79 | 0x190738 | 0x2C18F669 | 0 | `69f6182c00000000` |
| 80 | 0x190740 | 0x2C19A0B5 | 0 | `b5a0192c00000000` |
| 81 | 0x190748 | 0x2C1813C5 | 0 | `c513182c00000000` |
| 82 | 0x190750 | 0x2C18E409 | 1536 | `09e4182c00060000` |
| 83 | 0x190758 | 0x2C198555 | 7008 | `5585192c601b0000` |
| 84 | 0x190760 | 0x2C1ACDEC | 7008 | `eccd1a2c601b0000` |
| 85 | 0x190768 | 0x2C190809 | 2976 | `0908192ca00b0000` |
| 86 | 0x190770 | 0x2C18FC69 | 2976 | `69fc182ca00b0000` |
| 87 | 0x190778 | 0x2C184B8D | 7008 | `8d4b182c601b0000` |
| 88 | 0x190780 | 0x2C18C6C9 | 7488 | `c9c6182c401d0000` |
| 89 | 0x190788 | 0x2C1AB0AC | 7488 | `acb01a2c401d0000` |
| 90 | 0x190790 | 0x2C18F669 | 1536 | `69f6182c00060000` |
| 91 | 0x190798 | 0x2C1813C5 | 1056 | `c513182c20040000` |
| 92 | 0x1907A0 | 0x2C1866ED | 12000 | `ed66182ce02e0000` |
| 93 | 0x1907A8 | 0x2C191EE9 | 26220 | `e91e192c6c660000` |
| 94 | 0x1907B0 | 0x2C19A655 | 24168 | `55a6192c685e0000` |
| 95 | 0x1907B8 | 0x2C18EA09 | 3168 | `09ea182c600c0000` |
| 96 | 0x1907C0 | 0x2C1913A9 | 2880 | `a913192c400b0000` |
| 97 | 0x1907C8 | 0x2C19A0B5 | 1440 | `b5a0192ca0050000` |
| 98 | 0x1907D0 | 0x2C1A6780 | 1920 | `80671a2c80070000` |
| 99 | 0x1907D8 | 0x2C1A954C | 7008 | `4c951a2c601b0000` |

## Appendix B — 24 unique payloads in flash order

| File range | Size | First descriptor | Frame config |
|---|---:|---|---|
| 0x1713C5..0x1717E5 | 1056 | #41 (A) | 16000 Hz, bp 20, L=48, 22 frames |
| 0x1717E5..0x174B8D | 13224 | #37 (A) | 16000 Hz, bp 53, L=114, 116 frames |
| 0x174B8D..0x1766ED | 7008 | #87 (B) | 16000 Hz, bp 20, L=48, 146 frames |
| 0x1766ED..0x1795CD | 12000 | #42 (A) | 16000 Hz, bp 20, L=48, 250 frames |
| 0x1795CD..0x17C6C9 | 12540 | #38 (A) | 16000 Hz, bp 53, L=114, 110 frames |
| 0x17C6C9..0x17E409 | 7488 | #88 (B) | 16000 Hz, bp 20, L=48, 156 frames |
| 0x17E409..0x17EA09 | 1536 | #32 (A) | 16000 Hz, bp 20, L=48, 32 frames |
| 0x17EA09..0x17F669 | 3168 | #45 (A) | 16000 Hz, bp 20, L=48, 66 frames |
| 0x17F669..0x17FC69 | 1536 | #40 (A) | 16000 Hz, bp 20, L=48, 32 frames |
| 0x17FC69..0x180809 | 2976 | #36 (A) | 16000 Hz, bp 20, L=48, 62 frames |
| 0x180809..0x1813A9 | 2976 | #35 (A) | 16000 Hz, bp 20, L=48, 62 frames |
| 0x1813A9..0x181EE9 | 2880 | #46 (A) | 16000 Hz, bp 20, L=48, 60 frames |
| 0x181EE9..0x188555 | 26220 | #43 (A) | 16000 Hz, bp 53, L=114, 230 frames |
| 0x188555..0x18A0B5 | 7008 | #33 (A) | 16000 Hz, bp 20, L=48, 146 frames |
| 0x18A0B5..0x18A655 | 1440 | #47 (A) | 16000 Hz, bp 20, L=48, 30 frames |
| 0x18A655..0x1904BD | 24168 | #44 (A) | 16000 Hz, bp 53, L=114, 212 frames |
| 0x1907E0..0x196780 | 24480 | #22 (A) | 16000 Hz, bp 20, L=48, 510 frames |
| 0x196780..0x196F00 | 1920 | #48 (A) | 16000 Hz, bp 20, L=48, 40 frames |
| 0x196F00..0x19954C | 9804 | #39 (A) | 16000 Hz, bp 53, L=114, 86 frames |
| 0x19954C..0x19B0AC | 7008 | #49 (A) | 16000 Hz, bp 20, L=48, 146 frames |
| 0x19B0AC..0x19CDEC | 7488 | #89 (B) | 16000 Hz, bp 20, L=48, 156 frames |
| 0x19CDEC..0x19E94C | 7008 | #34 (A) | 16000 Hz, bp 20, L=48, 146 frames |
| 0x19E94C..0x1B0EE8 | 75164 | #11 (A) | 32000 Hz, bp 39, L=86, 874 frames |
| 0x1B0EE8..0x1B40A0 | 12728 | #10 (A) | 16000 Hz, bp 39, L=86, 148 frames |

