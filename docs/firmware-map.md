# Firmware map

Image format, memory map, boot chain and subsystem map for the OnePlus Nord
Buds 3 firmware (Bestechnic `best1306`).

**Conventions used throughout this repository**

- All addresses are virtual addresses (VAs) as loaded in IDA 9.5.
- `file_offset = VA - 0x2C010000` for every address in ROM. This is exact: the
  IDA `ROM` segment is `1,821,672 B` (`0x1BCBE8`) and equals the decoded image
  size.
- Claims are grounded in the retained IDA database, the Hex-Rays 9.5 decompiler
  dump, or byte inspection of the decoded image. Inferences are labelled as such.

Pinned inputs and their digests live in [`README.md`](../README.md) and
[`verification/ledger.json`](../verification/ledger.json).

## 1. Package and image

| Property | Value |
|---|---|
| OTA package | `firmware/nordbuds3_firmware.bin`, 1,094,234 B (`0x10B25A`), SHA-256 `88d4cdd5ddf5f97b6b6fe9e4744823b5eaed26f1674c39406fb7ff9f4d112c53` |
| First 16 bytes (OTA) | `ff ff ff ff 00 01 2f 84 5d 00 00 00 04 ff ff ff ff` |
| Container format | 14 sequential LZMA-alone streams + 46-byte trailer (`CRC32_OF_IMAGE=0xD893F740`, `PRODUCT_ID=0x069010`) — see [`decryption.md`](decryption.md) |
| Decoded flash image | `firmware/nordbuds3_firmware_decompressed.bin`, 1,821,672 B (`0x1BCBE8`), SHA-256 `31f10ce5c59fdaa16a673447860a7d55659067e202eb36670c4df5b335e3803f` |
| IDA processor | ARM, 32-bit, Thumb-2 (Cortex-M class; exact core unproven) |
| Entry point | `Reset_Handler` label at VA `0x2C010011` (Thumb bit set; real address `0x2C010010`) |

The decoded image is the byte-level reference used for every address-to-byte
mapping. It is not encrypted: every byte is accounted for in
[`decryption.md`](decryption.md).

## 2. Memory map

| Region | VA range | Size | Notes |
|---|---|---:|---|
| RAM | `0x20000000` – `0x20050000` | 327,680 B | IDA segment `RAM`; holds state variables such as `dword_20005900` |
| ROM / flash | `0x2C010000` – `0x2C1CCBE8` | 1,821,672 B | IDA segment `ROM`; code + rodata; XIP at `0x2C01xxxx` |

### 2.1 Historical note: identifying the high-entropy region (resolved)

The observations below were made on 2026-12-08 before the high-entropy region
was identified as SBC audio. They are kept as an audit trail only; the current
conclusion is in [`decryption.md`](decryption.md):

- IDA function coverage is **793,600 / 1,821,672 B = 43.6%**. The rest is data,
  strings, SBC audio or padding.
- The last function before the major high-entropy region is `sub_2C193586`
  (VA `0x2C193586`, file `0x183586`–`0x18359C`).
- From file offset `0x18359C` to ≈`0x1AEF22` (~150 KB) the entropy is
  **7.8–7.9 bits/byte**, with no ASCII strings and no valid zlib/gzip/LZMA/XZ/
  Zstd/LZ4 streams at the 410 candidate `78 9c` offsets.
- That region contains repeated 16-byte blocks such as
  `55 6d b5 56 db 55 6d b5 56 db 55 6d b5 56 db 55` (42 occurrences), typical
  of compressed payload rather than ARM code or plain tables.
- A second, lower-entropy opaque gap exists at `0x131AC6`–`0x1657BE` (212 KB,
  H ≈ 6.45) and several smaller ones; these are large tables/strings.

**Resolved 2026-12-08:** the region is concatenated Bluetooth SBC voice-prompt
streams. The OTA container is fully LZMA-unpacked, the 42 active prompt
descriptors and 24 distinct payloads are mapped in
[`prompt-table.md`](prompt-table.md), and no encrypted firmware region remains.

## 3. Boot chain (observed)

**Correction (2026-12-08):** the first 0x100 bytes are an **image header**, not a
Cortex-M vector table:

- `FF FF FF FF` magic at `0x2C010000`
- reset word `0x00040000` at `0x2C010004`
- pointer `0x2C1CCA18` at `0x2C01000C` that lands on the `\nCHIP=best1306\n`
  string at file offset `0x1BCA18`
- bytes at `0x2C010100` onward are already Thumb code, not vector entries.

`Reset_Handler` at `0x2C010011` is an IDA **label** (not a function); the body at
`0x2C010010` disassembles as a real reset handler:
`LDR R0, loc_2C010054; BX R0; BL sub_2C0103F4; MSR.W MSP, R0; ...`.

Functions immediately after the header (`0x2C010188`, `0x2C0101B0`,
`0x2C010230`, …) manipulate system-control registers and RAM state:

| VA | Observed behaviour |
|---|---|
| `0x2C0101B0` | conditional writes to `0x7FFA000`, `0x7FFA004`, `0x7FFA038` |
| `0x2C010230/26C/2A8` | `BASEPRI` critical sections around MMIO bit sets/clears at `0x4000005C` and `0x4008001C`; write a fault site + LR to `0x20005900/04` |
| `0x2C0102E4/2F8` | write `0x20000000` / `0x40000000` into `0x40000060/64` |
| `0x2C010308` | validates `a1 <= 2`, stores it at `0x200057FE`, encodes it into bits 17–18 of `0x40000070` |
| `0x2C010364` | maps `a1` (0,1,2→3) into bits 30–31 of `0x4000010C` |
| `0x2C0103B4` | calls `sub_2C069F78(0,5)`, `0x2C010308(0)`, `0x2C010364(0)`, then tail-jumps to `0x2C0100B4` |

Hardware names of these registers are inferences. The `BASEPRI` value 64 and the
"fault site" pattern match a small RTOS-style critical-section helper.

## 4. Function inventory

- **IDA:** 8,190 functions; 180 named, almost all `nullsub_*` / `jpt_*` /
  `j_nullsub_*`. The firmware is effectively **stripped**: no meaningful symbol
  names survive.
- **Hex-Rays dump:** 8,132 function bodies parsed (~99.3% of IDA's count);
  16,466 declarations.
- **612 functions are `JUMPOUT` veneers** (7.5%). The `0x00xxxxxx` class targets
  low memory (`0x0020xxxx` — earlier notes misread these as `0x2000xxxx` SRAM);
  the `0x0Cxxxxxx` class is a bit-29 alias of ROM code (`+0x20000000`), and
  `0xA0xxxxxx` targets look like a bit-31 SRAM alias. See
  [`memory-map.md`](memory-map.md).
- Each indexed function has its original byte range and SHA-256 computed from the
  decoded image using IDA's `end_ea` (`verification/ida_functions.json`).

## 5. Subsystem map (string-derived inferences)

The decompiler dump retains hundreds of log strings. Functions referencing them
can be grouped by module tag/literal. Representative clusters:

| Cluster | Evidence strings | Example VAs |
|---|---|---|
| Bluetooth stack | `bt_adapter_*`, `l2cap_*`, `rfcomm_*`, `sdp_create_record`, `avdtp_*`, `avrcp_*`, `AT+CHUP`, `LIB_INFO=1f4e8498b5-dirty` | `0x2C0CDE48`–`0x2C103318` |
| TWS / role switch | `PEER TWS`, `ibrt_*`, `btif_ibrt_switch_activity_start`, `app_tws_*` | `0x2C0D36A0`, `0x2C10C1D4` |
| Audio manager / EQ / ANC | `audio_policy`, `app_audio_manager_*`, `af_stream_*`, `af_anc_open/close`, `[EQ] update idx`, `drc on level` | `0x2C110DB4`–`0x2C118404` |
| Voice prompts | `app_prompt_*`, `Let peer bud play prompt`, `language is set to: %d` | `0x2C11AC68`–`0x2C11C000` |
| Flash / NVRecord | `norflash_api_*`, `nv_record_*`, `nvrec_dev_data_fill_xtal_fcap`, `get flash id fail!` | `0x2C112DC8`–`0x2C1136FC` |
| OTA | `OTA_LOG_*`, `ota_reset_env`, `crc32OfImage`, `totalImageSize`, `TOTA_CONTROL` | scattered |
| QC / factory | `QC_FACTORY`, `QC_ANC_UPDATA`, `QC_BT_NAME`, `QC_BURYING_POINT`, `qc_*` | scattered |
| Touch / wear / key | `qc_get_bes_wear_state`, `bes_touch`, `bt_key_handle_*` | scattered |
| System logging | central logger `sub_2C128E48(level, fmt, ...)` and `sub_2C128CB8(fmt, ...)` | `0x2C128E48` |

`sub_2C128E48` is called with numeric level/module ids and format strings and is
the main logging sink; reconstructing it would unlock naming many callers. A
fuller subsystem map with method and confidence is in
[`memory-map.md`](memory-map.md).

## 6. Open questions

- Exact CPU core and whether RAM-executed thunks are relocated code or payload.
- Whether the `0x7FFA000` register block is an alias of system control space.
- Semantics of the two quantized float tables at file offsets `0x02D725` and
  `0x027C1A` (likely fixed-point DSP/ANC/EQ coefficients).
- Identity of the off-image low-memory library (`0x00xxxxxx` JUMPOUT targets) —
  requires a live-device RAM dump.
- Differential equivalence of any reconstructed function (requires emulator
  tooling; see [`decryption.md`](decryption.md) and
  [`memory-map.md`](memory-map.md)).
