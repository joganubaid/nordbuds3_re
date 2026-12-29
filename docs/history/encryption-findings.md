# Encryption / encoding findings (historical)

> **Historical document — superseded (kept for the audit trail).**
> Written 2026-11-17, before the high-entropy tail was identified as SBC audio
> and before the second AES implementation was discovered. Several statements
> below are known to be incomplete or wrong:
>
> - "the image is NOT fully decrypted" → the OTA is fully LZMA-unpacked and the
>   tail is SBC voice-prompt audio ([`../decryption.md`](../decryption.md)).
> - "exactly one crypto routine" → there are two independent AES
>   implementations ([`../crypto.md`](../crypto.md)).
> - "RAM-resident thunks" → the `0x00xxxxxx` targets are absent low-memory
>   stubs; the `0x0Cxxxxxx` class are bit-29 ROM aliases
>   ([`../memory-map.md`](../memory-map.md)).
>
> Current conclusions live in `docs/decryption.md`, `docs/crypto.md` and
> `docs/memory-map.md`.

Original status: **investigation in progress; the image is NOT fully decrypted.**
These are observations with addresses, not a working decryptor for the tail.

## 1. What is actually undecoded

- IDA function coverage: 793,600 / 1,821,672 B (43.6%).
- First major opaque boundary: last clean function is `sub_2C193586`
  (VA `0x2C193586`, file `0x183586`–`0x18359C`). Beyond it, Hex-Rays output is
  garbage: undefined locals (`v17`, `v16` never assigned), `__breakpoint(20)`,
  `MEMORY[0x2CA04474](...)`, `a4 << 25`. This is misdisassembled **data**, not
  code.
- However the region is not one uniform ciphertext. It contains valid data:
  - `dword_2C1C9174[148] = {32771, 202143993, 0, 0, 32770, …}` (VA `0x2C1C9174`)
  - `"POSIX"` at file `0x1B9020`, followed by IEEE doubles `1.0, 10.0, 100.0, …`
  - a very low-entropy block at `0x1B5500`–`0x1B5800` (mostly zeros with `0x08`
    every few words) — proving the region is not globally XOR-encrypted.
- High-entropy sub-blobs (H ≈ 7.8–7.9) are interleaved with that data. Most
  likely compressed/encrypted **assets** (voice prompts / algorithm models),
  not firmware code.

## 2. AES-256-CTR routine found (but for a license blob, not the tail)

`sub_2C09EC0C` (VA `0x2C09EC0C`, 1,964 B) is a complete AES-256-CTR decryptor:

- CRC32 check over `byte_20020C22[0..123]` with init `0xFFFFFF8A`, table
  `dword_2C159988`, expected value at `[124]` (bitwise NOT).
- AES S-box `byte_2C159DA8` = standard AES S-box (verified: permutation,
  starts `63 7c 77 7b …`).
- Rcon `byte_2C09F3C8 + 1` = `01 02 04 08 10 20 40 80 1b 36`.
- Hardcoded 32-byte key (eight dwords from the code):
  `fd77fe7142452c13a3c36363b9c292b1a882c54f0a510944a2c4c9e5a0a1f925`
- Initial counter `unk_2C159D88` =
  `5ec4146578e705ac52a6b3117a32cbd4`, incremented big-endian (carry from
  last byte toward first).
- It decrypts only 32 bytes at `byte_20020C22+32` into `byte_20020CA8`, then
  compares the result to `byte_2000ED2C` and prints `"decrypt err\n"` on
  mismatch.

Applying this key/IV to the opaque tail (CTR with BE counter, counter+1/+16,
LE counter, CBC, ECB, and byte/word-reversed key variants) produced only
high-entropy output (H ≈ 7.95) — so this key does **not** decrypt the tail.

## 3. The relevant subsystem is Elevoc (voice SDK)

- `sub_2C0A26D8` prints `"Hello:20240613v137\n"`, `"ELEVOC init ok…"`,
  `"ELEVOC set auth info failed…"` — Elevoc voice-algorithm SDK init.
- It calls `sub_2C0A2034`, which calls:
  - `sub_2C0A20A8` — `"elevoc_bin_read_data_item"`: copies 128 bytes from
    `0x281E3000` (outside IDA's RAM/ROM segments) into a RAM buffer, then logs
    `"elevoc_sdk_encryption_key_read:i = %d"` in four 32-byte chunks.
  - `sub_2C09EB74`, `sub_2C0A210C`, `sub_2C09EBEC`
  - `sub_2C09EC0C` — the AES-256-CTR license check above.
- Therefore the 128-byte key and the encrypted assets belong to the Elevoc
  SDK path; the key source (`0x281E3000`) is a region not present in the
  decoded image, so it must be located in the original OTA package or dumped
  from a live device.

## 4. Why the decompiler dump cannot finish the job

Many low-level routines are `JUMPOUT(0x20xxxxx)` thunks — code copied into SRAM
at runtime (e.g. `sub_2C128D78` → `0x20346C` printf, `sub_2C129158` →
`0x205BEC` memcpy, `sub_2C0A20A8`'s helpers). The real bodies of these
RAM-resident routines are not in the decompiler output, so the key handling
and any asset decryptor there are currently invisible.

## 5. Live IDA Assist verification (2026-11-17)

Driven through IDA Assist's `idascript`, `get_xrefs` and `emulate` against the
live IDB (`nordbuds3_firmware_decompressed.bin`, hash `e99342928bbe…`):

- Live segments are only `RAM 0x20000000–0x20050000` and `ROM 0x2C010000–0x2C1CCBE8`.
  `is_loaded(0x281E3000)`, `is_loaded(0x20346C)`, `is_loaded(0x205BEC)` are all
  **False** — the key blob and SRAM thunk targets are genuinely absent.
- `get_xrefs(to)` for `0x2C1C9170`, `0x2C19359C`, `0x2C1A61B8` returns **no
  references** — the opaque tail is not code reached by the firmware image.
- Xrefs to the AES S-box `0x2C159DA8`, Rcon `0x2C09F3C8` and CRC table
  `0x2C159988` resolve exclusively to `sub_2C09EC0C` — there is exactly **one**
  crypto routine in the whole database, and it is the Elevoc license check.
- `emulate` from `Reset_Handler` faults after 3 instructions (null global),
  and emulation of `sub_2C09EC0C` fails with an unsupported Thumb-2 encoding
  (`0xf640b095` at `0x2C09EC10`). So even IDA Assist's emulator cannot make
  the firmware decrypt itself from this database.

Conclusion: with the provided files, full decryption is not achievable — not
because of the tool, but because the key bytes and the asset decoder were never
loaded into this image. A RAM dump from a live device (covering `0x281E3000`
and `0x20000000–0x20050000`) is required.

## 6. Next concrete steps

1. Locate the 128-byte blob at/near `0x281E3000` inside
   `nordbuds3_firmware.bin` (the original encrypted package) by searching for
   the values printed by `elevoc_sdk_encryption_key_read`, or by mapping the
   OTA container's load addresses.
2. Dump the RAM-resident thunk targets (`0x20346C`, `0x205BEC`, …) from the
   image if they are stored as relocatable overlays in the tail, then
   decompile them with a new IDA load segment at `0x20000000`.
3. Identify the compressed-asset format in the high-entropy blobs (look for a
   magic/header immediately following `0x18359C`), then implement the decoder
   from the SDK code or match a known codec.
4. Do not claim full decryption until (a)–(c) produce plaintext that passes an
   independent check (ASCII strings, valid code, or known CRC).
