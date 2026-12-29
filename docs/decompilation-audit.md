# Decompilation audit: real bodies vs JUMPOUT thunks

Question: are the 8,132 decompiled functions genuine code, or just jump stubs?

All counts come from `verification/function_index.json`; the full target
inventory (including the address aliases below) is in
[`memory-map.md`](memory-map.md).

## Quantitative breakdown

| Category | Count | % |
|---|---:|---:|
| Pure `JUMPOUT` thunks | 612 | 7.5% |
| Real bodies (no JUMPOUT, >=30 chars) | 6,883 | 84.6% |
| Near-empty bodies (<30 chars) | 1,180 | 14.5% |
| With inline asm | 259 | 3.2% |

(Thunks and near-empty overlap; totals are not additive.)

## The JUMPOUT thunks are REAL stubs, not decompiler noise

Disassembly via IDA Assist proves it. Example `sub_2C011850` (10 bytes):

```
PUSH {R0}; LDR R0, =0x202C4D; MOV R12, R0; POP {R0}; BX R12
```

That is a textbook ARM/Thumb **long-branch veneer** (the compiler's way to
jump beyond BL's ±16 MB range). Hex-Rays renders it as `JUMPOUT(0x202C4C)`.

The low-memory targets checked are genuinely **unmapped** in the live IDB:

- `0x20333D` (central logger `sub_2C128E48`), `0x202C4D`, `0x20459D`,
  `0x205BED` (memcpy `sub_2C129158`), `0xA00380C1` — all `is_loaded() == False`.

A later full inventory of all 612 veneers ([`memory-map.md`](memory-map.md))
refined the picture:

- `0x00xxxxxx` (187 targets) are low-memory library stubs genuinely absent from
  this image (almost certainly `printf`/`memcpy`/logger and RTOS helpers copied
  in at boot from material not captured here).
- `0x0Cxxxxxx` (93 targets) are **not** missing: they are bit-29 aliases of ROM
  code at `target + 0x20000000`.
- `0xA0xxxxxx` (221 targets) behave like bit-31 aliases of SRAM (105/221 fall
  inside the declared `RAM` segment by clearing bit 31).
- `0x2Cxxxxxx` (142) are in-ROM tail jumps; `0x2Bxxxxxx` (17) are just below ROM.

## The non-thunk bodies are genuine decompiled code

- Spot checks of the highest "suspicion" functions (body/size expansion,
  undefined-var heuristics) showed **real logic**, not garbage:
  - `sub_2C01887A` — float normalization using `__clz` and shifts
  - `sub_2C0A59E8` — struct initialization with an off-image pointer store
  - `sub_2C01E30C` — ring-buffer memcpy with wraparound
  - `sub_2C02F5C0` — conditional 2-byte tail-call (correctly tiny)
  - `sub_2C09EC0C` — the full AES-256-CTR routine (1,964 bytes)
- The earlier "garbage functions" were confined to the SBC audio region
  (misdisassembled compressed data), which is now explained (SBC, not code).

## Conclusion

- **7.5% of the decompiled functions are just jump thunks** to unmapped code.
  They are not recoverable from this image, but their call sites still reveal
  the format strings and arguments (e.g. the logger's callers).
- **84.6% are real decompiled bodies** covering the Bluetooth stack, audio
  manager, OTA/NVRecord and the AES routine. Note: a decompiled body is not the
  same thing as a reconstructed C function — only 8 functions are reconstructed
  in `src/lowlevel/system.c` and gated by `tools/verify_fidelity.py`.
- The 14.5% "near-empty" are mostly tiny trivial functions (nullsubs,
  tail-calls) — not evidence of failed decryption.

So: the decompilation is genuine where it has body, and the "jump func" cases
are a normal embedded long-branch veneer pattern pointing at code outside the
captured image — not a decryption failure.
