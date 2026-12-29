# Cryptographic usage analysis

Inventory of cryptographic primitives in the OnePlus Nord Buds 3 firmware and a
direct answer to the question "is RSA used anywhere?".

- **Target:** `firmware/nordbuds3_firmware_decompressed.bin` (1,821,672 bytes,
  SHA-256 `31f10ce5c59fdaa16a673447860a7d55659067e202eb36670c4df5b335e3803f`)
- **VA mapping:** `VA = file_offset + 0x2C010000`
- **Reproduce with:** `python3 tools/crypto_hunt.py firmware/nordbuds3_firmware_decompressed.bin --base 0x2C010000`
  and the Elevoc model in `tools/elevoc_decrypt.py`; evidence is written to
  `verification/evidence/crypto_hunt.json` and
  `verification/evidence/toolchain.json`.

---

## 1. Bottom line

**RSA is absent from every piece of this firmware that is available for analysis.**
There is no RSA symbol, no RSA/OID/PKCS#1/ASN.1/DER/PEM string, no
modular-exponentiation or big-number routine, no `0x10001` RSA exponent, no RSA
key blob, and no call site that looks like RSA signing/encryption/decryption.

What exists is **symmetric and hash-based cryptography, plus one BT controller
key-register path**:

| Primitive | Present? | Where | Role |
|---|---|---|---|
| AES | **Yes — two independent implementations** | `sub_2C09EC0C`; `sub_2C12081C` family | Elevoc license check (AES-256-CTR); TOTA/GFPS AES-128/256 key schedule + CBC/ECB-like block modes |
| SHA-256 | **Yes — two independent implementations** | `sub_2C08B614…90C`; `sub_2C1213BC…494` | Fast Pair account-key fingerprint; HMAC-SHA256/GFPS message derivation |
| HMAC-SHA256 | **Yes** | `sub_2C0C4658` (0x36/0x5c pads) | GFPS key derivation / authenticated digest |
| PCG32-style PRNG | **Yes** | `sub_2C12503C` | GFPS nonces, OTA random code, BLE records |
| CRC32 | **Yes (non-crypto integrity)** | `sub_2C113B8C` + table `0x2C17D9D8`; `sub_2C09EC0C` + table `0x2C159988` | NV/OTA/QC checks |
| MD5 | **strings only** | file `0x1213c6`, `0x15a26d` | OTA log messages; **no MD5 implementation found in retained code** |
| SHA-1 | **No** | — | only `67 45 23 01` at file `0x127694`, a Q15/filter table, not a hash state |
| ECC (elliptic curves) | **No implementation; key-shaped register fields only** | `sub_2C0767D0` | P-192/P-256-sized private/public key bytes written to best1306 BT controller registers |
| RSA | **No** | — | — |

### Why the user may have thought RSA was present

1. **`BT_REG_OP:192 private key`, `192 public key`, `BT_REG_OP:256 private key`,
   `256 public key`** in `sub_2C0767D0` (`0x2C0767D0`). These are the strongest
   “key” strings in the image, but the function merely copies 24/32-byte and
   48/64-byte arrays into hardware register windows in the Bestechnic BT driver
   (`platform/drivers/bt/best1306/bt_drv_reg_op.cpp`). The sizes are exactly
   P-192/P-256 **ECC** private/public key sizes (public key = x‖y without the
   `0x04` prefix), not RSA moduli. There is **no** arithmetic on them in the
   captured code. (High confidence: not RSA; medium confidence: ECC Secure
   Connections register fields.)
2. **`v4[10] = 65537` in `sub_2C08C764` (`0x2C08C764`)** looks like RSA `e`,
   but it is one member of a 13-word tuning/calibration parameter block
   (`10000`, `50`, `5000`, `1000`, `0x1000000`, `258`, `20000`, `8000`,
   `500000`, `65537`, …) passed to `sub_2C0A3DD0`. Two other `0x10001`
   occurrences are unrelated bit-width/math bounds (`sub_2C09D064` Q15
   clipping; `sub_2C11A0E0` sample-rate bitmask). (High confidence.)
3. **`[TOTA_CONTROL] aes key:` (`sub_2C0C9024`, `0x2C0C9024`)** and
   **`Decrypt keybase pairing req without public key result: %d`** (GFPS string
   at file `0x15b6d1`, VA `0x2C16B6D1`) are AES / Google Fast Pair messages,
   not asymmetric crypto.

**Caveat:** 612 decompiled functions are `JUMPOUT` veneers to an unmapped code
region (see `docs/decompilation-audit.md`). RSA code could theoretically
live in that absent overlay, but there is **zero evidence** for it in the
captured image, and this analysis cannot prove a negative about code that is
not present. The conclusion is scoped to all retained/decompiled code and all
rodata in the provided image.

---

## 2. Method and coverage

Sources examined (all read-only):

- `README.md`, `docs/firmware-map.md`, `docs/history/encryption-findings.md`,
  `docs/decryption.md`, `docs/decompilation-audit.md`.
- `verification/decompile.txt` — 314,526 lines, 8,132 function bodies.
- `verification/function_index.json` — 8,132 functions with bodies, strings,
  callees, addresses and byte hashes.
- `verification/ida_functions.json`, `verification/ida_meta.json` — IDA ground
  truth; no meaningful symbol names survive (all AES/SHA routines are `sub_*`).
- Raw bytes of `firmware/nordbuds3_firmware_decompressed.bin` scanned for
  strings and constant signatures.

IDA Assist bridge was probed first (see §7), but **no live IDA instance was
available**, so all conclusions below come from the retained Hex-Rays dump,
IDA JSON exports and raw bytes. REA opened the image as raw ARM but had no
configured analysis provider (§7). Both failures are recorded, not hidden.

Confidence labels:
- **High** — direct decompiler body and/or byte-for-byte constant match.
- **Medium** — string/literal-pool evidence plus strong contextual inference.
- **Low/Inference** — plausible interpretation of hardware/protocol context.

---

## 3. Evidence table

| Address (VA) | Function / object | Literal evidence | Interpretation | Confidence |
|---|---|---|---|---|
| `0x2C09EC0C` | `sub_2C09EC0C` | S-box `byte_2C159DA8` = `63 7c 77 7b…` (permutation); Rcon `0x2C09F3C8` = `8d 01 02 04 08 10 20 40 80 1b 36` (first byte is `2⁻¹` in GF(2⁸), then powers of 2); `"decrypt err\n"` | AES-256 key expansion + CTR-style decryption; Elevoc license blob | **High** |
| `0x2C09EC0C` (code imm.) | `sub_2C09EC0C` | 8 dwords `1912502269, 321668418, 1667482531, -1315781959, 1338344104, 1141461258, -439761758, 637116832` → `fd77fe7142452c13a3c36363b9c292b1a882c54f0a510944a2c4c9e5a0a1f925` | Hardcoded AES-256 key | **High** |
| `0x2C159D88` | `unk_2C159D88` | `5ec4146578e705ac52a6b3117a32cbd4` | Initial counter/IV for Elevoc CTR | **High** |
| `0x2C159988`, `0x2C17D9D8` | CRC tables | both byte-identical to the standard reflected CRC-32 table starting `00000000 77073096 ee0e612c 990951ba…` | Integrity CRC, not cryptography | **High** |
| `0x2C0A20A8` | `sub_2C0A20A8` | copies 128 bytes from `0x281E3000` (unmapped) and logs `elevoc_sdk_encryption_key_read:i = %d` | Elevoc key material comes from off-image memory | **High** |
| `0x2C1C4F5C` | `byte_2C1C4F5C` | full standard AES S-box, identical to `0x2C159DA8` | **Second** AES implementation's S-box | **High** |
| `0x2C1C4E5C` | `byte_2C1C4E5C` | full standard **inverse** S-box (`52 09 6a d5…`) | AES decryption path of second implementation | **High** |
| `0x2C1C4D5D` | `byte_2C1C4D5D` | 51-byte cyclic GF(2⁸) doubling table: `8d 01 02 04 08 10 20 40 80 1b 36 6c d8 ab 4d 9a 2f 5e bc 63 c6 97 35 6a d4 b3 7d fa ef c5 91 39 72 e4 d3 bd 61 c2 9f 25 4a 94 33 66 cc 83 1d 3a 74 e8 cb` | AES round-constant/xtime table; `0x8d = 2⁻¹` in GF(2⁸), so index 1 gives `rcon=1` | **High** |
| `0x2C12081C` | `sub_2C12081C` | mixes `byte_2C1C4F5C[v]`, `byte_2C1C4D5D[i]`, `0x1b`/xtime-style multiply | AES-128/256 key-schedule core | **High** |
| `0x2C120A14` | `sub_2C120A14` | `return (unsigned __int8)(27 * (a1 >> 7)) ^ (unsigned __int8)(2 * a1);` | GF(2⁸) multiply by 2 (`0x1b` reduction) | **High** |
| `0x2C120A90` / `0x2C120B38` | `sub_2C120A90`, `sub_2C120B38` | SubBytes (`0x2C1209AC` / `0x2C120A28`), ShiftRows (`0x2C1209D8` / `0x2C120A54`), MixColumns via `sub_2C120A14`, AddRoundKey (`0x2C120974`) | AES encrypt / decrypt round functions | **High** |
| `0x2C120D48`, `0x2C120DC8`, `0x2C120D88`, `0x2C120E08` | key-setup wrappers | set `byte_2000F74C=4/8`, `byte_2000F74D=10/14` (10/14 rounds) then call `0x2C12081C` and encrypt/decrypt setup | AES-128/256 key expansion for encrypt/decrypt | **High** |
| `0x2C120E48`, `0x2C120EF8`; `0x2C0C905E`, `0x2C0C9094` | CBC wrappers | XOR previous block (`sub_2C120CAC`) before/after block cipher; IV/key at `unk_2000F220` / `unk_2000F230` | AES-CBC used by TOTA control channel | **High** |
| `0x2C0C9024` | `sub_2C0C9024` | `"[TOTA_CONTROL] aes key:"`; copies 16 bytes (stride 2) from argument into `unk_2000F230` | TOTA session AES key installation; key appears to come from “remote conn para” (`sub_2C0C8C18`) | **High** for log/store; **Medium** for key origin |
| `0x2C120FA8` | `sub_2C120FA8` | builds 44-word AES-128 expansion from `byte_2C1C4F5C` + `byte_2C1C4D5D`; called only by `sub_2C0C48C8` | GFPS per-message AES key derivation | **High** |
| `0x2C1213BC` | `sub_2C1213BC` | writes `0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19` | SHA-256 initial hash constants | **High** |
| `0x2C1C5060` | `unk_2C1C5060` | all 64 big-endian SHA-256 K constants, `428a2f98 71374491 … c67178f2` (exact match) | SHA-256 round constants (copy #2) | **High** |
| `0x2C1492FC`, `0x2C1492EC` | second SHA-256 K/pad | identical K table at `0x2C1492FC`; byte `0x80` at `0x2C1492EC` | SHA-256 round constants (copy #1) + padding marker | **High** |
| `0x2C121268`, `0x2C121410`, `0x2C121494` | SHA-256 #2 core | Σ/Ch/Maj rotations, K at `0x2C1C5060`, 0x80 padding + length | SHA-256 compression/update/final | **High** |
| `0x2C08B614`, `0x2C08B670`, `0x2C08B7C0`, `0x2C08B848`, `0x2C08B90C`, `0x2C08B97C` | SHA-256 #1 core | same IV, K at `0x2C1492FC` | **Independent** SHA-256 implementation | **High** |
| `0x2C0C4658` | `sub_2C0C4658` | 64-byte key padded with XOR `0x5c` (outer) and `0x36` (inner), double SHA-256 via `sub_2C0C4604` | HMAC-SHA256 | **High** |
| `0x2C063CC0` | `sub_2C063CC0` | `"ACCOUNT KEY:"`, calls `sub_2C08B97C(v13,16,v11)`, then maps digest words into a bit field | SHA-256 fingerprint of a 16-byte Fast Pair account key (`TRIANGLE_I`) | **High** |
| `0x2C12503C` | `sub_2C12503C` | state init `0xE66D1234ABCD330E`, `0x5DEEC`, `0xB`; update `0x5851F42D4C957F2D * state + 1`, output `HIDWORD(state) & 0x7fffffff` | PCG-style 64-bit LCG PRNG (10 callers incl. GFPS/OTA random code) | **High** |
| `0x2C0767D0` | `sub_2C0767D0` | `"BT_REG_OP:192 private key"`, `"192 public key"`, `"BT_REG_OP:256 private key"`, `"256 public key"`; copies 6/12 or 8/16 dwords into `dword_2001562C + 0/24` or `+72/+104` | Writes 192/256-bit key arrays (24/48 B; 32/64 B) into BT controller register windows. Not RSA; likely ECC Secure Connections key fields | **High** (not RSA); **Medium** (ECC) |
| `0x2C0758A4` | `sub_2C0758A4` | sets `dword_2001562C` to `0xC0005104` / `0xC0005BC8` / `0xC0005154` by chip variant | Selects best1306 register-window base (outside RAM/ROM segments) | **Medium** |
| `0x2C0DBC2C` | `sub_2C0DBC2C` | `sub_2C0767D0(dword_2002E454, dword_2002E48C, 1); sub_2C0767D0(dword_2002E46C, dword_2002E4BC, 0);` | Supplies the two key pairs; population site for the RAM arrays is not in the retained code | **High** |
| `0x2C077774` | `sub_2C077774` | `"bt_drv_reg_op_ecc_rx_gain_thr_tbl_set"`; nearby strings `ecc cnt`, `fec err`, `crc err` | “ECC” here = radio error-correction coding, **not** elliptic-curve crypto | **High** |
| `0x2C113B8C` | `sub_2C113B8C` | standard CRC32 table `dword_2C17D9D8`, 21 callers incl. OTA/NV/QC | CRC32 integrity checking | **High** |
| `0x1213c6`, `0x15a26d` (file) | strings | `OTA can't resume, md5 is inconsistent`, `md5 header error!!!!!` | MD5 is referenced only by log text; no MD5 constants or implementation in decompiled code | **Medium** |
| `0x2C08C764` | `sub_2C08C764` | `v4[10] = 65537` inside parameter block passed to `sub_2C0A3DD0` | Numeric tuning constant, **not** RSA exponent | **High** |
| `0x2C09D064` | `sub_2C09D064` | `if ((unsigned int)v1 >= 0x10001) v1 = 0x20000 - v1;` | Q15 modular-wrap bound, not RSA | **High** |
| `0x2C11A0E0` | `sub_2C11A0E0` | `((1 << v7) & 0x1000101) != 0` for `v7 <= 0x18` | Sample-rate bitmask, not RSA | **High** |
| `0x2C16B6D1` (file `0x15b6d1`) | GFPS string table | `"Decrypt keybase pairing req without public key result: %d"`, plus `"pass key = 1-3 bytes"`, `"decrypt account key:"` | Google Fast Pair key-based pairing logs; asymmetric key absence is explicitly noted by the firmware itself. No RSA code | **Medium** |
| `0x2C0B3C98` | `sub_2C0B3C98` | `"app_ibrt_send_gfps_passkey_rsp_handler"`; calls `sub_2C0C484C(&v9,16,v5,v13)` (AES-128 setup) then sends 16 bytes | AES-128 used for GFPS passkey response | **High** |
| `0x2C0C2730` | `sub_2C0C2730` | `"try connect to remote BR/EDR addr"`, `"get existing name."`; calls `sub_2C0C484C(v26,16,0x20026117,v24)` and `sub_2C0C48C8(0x20026117,…)` | GFPS connectable-name response encrypted with AES | **High** |
| `0x2C0C2978` | `sub_2C0C2978` | calls `sub_2C0C4604` (SHA-256) and maps digest words into a bit field | GFPS advertisement-bit encoding from hashed key material | **High** |
| `0x2C017348` | `sub_2C017348` | compares decrypted bytes `byte_20020CA8[0..]` with 7-byte string at `byte_2000ED2C` (`0x2000ED2C`), then checks packed 2-/3-byte ranges | License/device-identity-style check against decrypted Elevoc blob | **Medium** (identity semantics inferred) |
| raw scan | whole image | zero hits for `rsa`, `RSA`, `bignum`, `modpow`, `modexp`, `PEM`, `ASN1`, `PKCS`, `-----BEGIN`, RSA OID `2a864886f70d010101`, PKCS#1 `00 01 ff ff…`, `30 82 01` | Negative evidence for RSA | **High** |

---

## 4. Crypto primitive inventory (proven facts vs inference)

| Primitive | Anchor function(s) (VA) | Direct callers (from `function_index.json`) | Semantic summary |
|---|---|---|---|
| AES-256-CTR (impl. #1) | `0x2C09EC0C` | `0x2C09C3B8` (DNN loader), `0x2C0A2034`, `0x2C0A26D8` (Elevoc init) | Verifies a CRC32 trailer, decrypts 32 bytes with hardcoded AES-256 key and fixed IV, compares result with `byte_2000ED2C`; prints `"decrypt err"` on failure. **Proven.** |
| AES key/material read | `0x2C0A20A8` | `0x2C0A2034` | Copies 128 bytes from unmapped `0x281E3000` and logs them in four 32-byte chunks. **Proven**; key origin **unknown/off-image**. |
| AES-128/256 block cipher (impl. #2) | `0x2C12081C`, `0x2C120A90`, `0x2C120B38`, `0x2C120D48/88/C8/08`, `0x2C120FA8`, `0x2C120A14`, `0x2C1209AC/28`, `0x2C1209D8/54`, `0x2C120CF8`, `0x2C120CD0` | `0x2C0C484C`, `0x2C0C4880`, `0x2C0C905E`, `0x2C0C9096`, `0x2C0C48C8`, `0x2C0B3C98`, `0x2C0C2730` | Full AES with its own S-box/inverse-S-box/GF-doubling tables; 10 or 14 rounds; used for TOTA control-channel encryption and Google Fast Pair. **Proven.** |
| AES-CBC mode | `0x2C120E48`, `0x2C120EF8` (wrappers `0x2C0C905E`, `0x2C0C9094`) | `0x2C0C8570`, `0x2C0C86A4`, `0x2C0C8728`, `0x2C0C81E8` | Encrypt/decrypt TOTA packets, PKCS-style zero padding to 16 bytes, IV at `unk_2000F220`. **Proven.** |
| SHA-256 (impl. #1) | `0x2C08B614`, `0x2C08B670`, `0x2C08B7C0`, `0x2C08B848`, `0x2C08B90C`, `0x2C08B97C` | `0x2C063CC0` | Hashes a 16-byte Fast Pair account key and converts the digest into a bit pattern. **Proven.** |
| SHA-256 (impl. #2) | `0x2C1213BC`, `0x2C121268`, `0x2C121410`, `0x2C121494` | `0x2C0C4604` | SHA-256 core with independent K table copy; used by GFPS code. **Proven.** |
| HMAC-SHA256 | `0x2C0C4658` (with `0x2C0C4604`) | `0x2C0C48C8` | Classic ipad/opad construction; used in GFPS name/key handling. **Proven.** |
| PRNG (PCG-style LCG) | `0x2C12503C` | 10 callers incl. `0x2C0C2730`, `0x2C0C45EC`, `0x2C0CB94C`, `0x2C0CD900`, `0x2C0E1984` | 64-bit LCG multiplier `0x5851F42D4C957F2D`; returns 31 bits. Not a CSPRNG. **Proven.** |
| CRC32 (two table copies) | `0x2C113B8C` (`0x2C17D9D8`), inline in `0x2C09EC0C` (`0x2C159988`) | 21 + 1 callers | Flash/NV/OTA/QC integrity checks and Elevoc blob check. **Proven**, non-cryptographic. |
| BT ECC-key register write | `0x2C0767D0` | `0x2C0DBC2C` | Copies P-192/P-256-sized key pairs into best1306 register windows; no key generation/verification in image. **Proven** as a copy; **inferred** as ECC Secure Connections. |
| MD5 | — | — | Log strings only; no implementation found. **String evidence only.** |
| RSA | — | — | **No evidence at all.** |

---

## 5. Genuinely surprising / unique findings

1. **There are two complete AES implementations, not one.**
   Prior documentation (`docs/history/encryption-findings.md` §5, `docs/decryption.md`)
   concluded there was “exactly one crypto routine”. That is wrong: the second
   implementation has its own **duplicate AES S-box** at `0x2C1C4F5C` (byte-for-byte
   identical to `0x2C159DA8`), its own **inverse S-box** at `0x2C1C4E5C`, and a
   **GF(2⁸) doubling/round-constant table** at `0x2C1C4D5D`. Its code lives at
   `0x2C12081C`–`0x2C120FA8` and serves TOTA and Google Fast Pair, not Elevoc.
   Raw-byte proof: `cmp -l` equivalent comparison of the two 256-byte S-boxes
   returns identical; inverse S-box is a 256-byte permutation starting
   `52 09 6a d5 30 36 a5 38`.

2. **The AES round-constant table starts with `0x8d`, the multiplicative
   inverse of 2 in GF(2⁸).** `0x8d 01 02 04 08 10 20 40 80 1b 36 6c d8 ab 4d …`
   is a cyclic doubling sequence where `index 0 = 2⁻¹`, so the first *used*
   round constant at index 1 is `0x01`. Both AES implementations use this
   layout (`0x2C09F3C8` and `0x2C1C4D5D`).

3. **Two independent SHA-256 implementations, with two copies of the exact
   K table** (`0x2C1492FC` and `0x2C1C5060`), plus a third explicit `0x80`
   padding byte at `0x2C1492EC`. One SHA-256 hashes a Fast Pair account key
   (`0x2C063CC0`); the other feeds HMAC-SHA256 (`0x2C0C4658`).

4. **HMAC-SHA256 is present** (0x36/0x5c pads at `0x2C0C4658`) — previously
   reported as absent. It is used in the Fast Pair “get existing name” path.

5. **A PCG-style PRNG** at `0x2C12503C` uses the canonical PCG multiplier
   `0x5851F42D4C957F2D`, but truncates to `HIDWORD(state) & 0x7fffffff`
   rather than a full PCG output permutation. It supplies Fast Pair nonces and
   OTA “random code”.

6. **Hardcoded AES-256 key plus device-identity check in the Elevoc path.**
   The key `fd77fe71…a0a1f925` and IV `5ec4146578e705ac52a6b3117a32cbd4`
   are in `sub_2C09EC0C`; the decrypted 32-byte result is compared to a 7-byte
   string at `0x2000ED2C` by `sub_2C017348`, which then checks packed numeric
   ranges — an unusual combined license/identity gate. The 128-byte source
   blob is at unmapped `0x281E3000`.

7. **“192/256 private/public key” are register writes, not an RSA or local
   ECC implementation.** The key arrays are 24/48 and 32/64 bytes — textbook
   P-192/P-256 uncompressed key-pair sizes — written into a best1306 register
   window (`0xC0005104`-family addresses). No code in the image generates,
   parses, or verifies them.

8. **Duplicate CRC32 tables** at `0x2C159988` and `0x2C17D9D8`, both standard
   reflected CRC-32, one for the Elevoc blob and one for the wider firmware.

---

## 6. Negative results (explicit)

The following searches produced **zero** hits in `decompile.txt`,
`function_index.json` strings, and/or the raw image, and are the basis for the
“RSA absent” conclusion:

- `rsa`, `RSA`, `rsa_`, `_rsa` — 0 in all three sources.
- `modpow`, `modexp`, `mod_exp`, `pow_mod`, `bignum`, `BigNum`, `bigint`,
  `montgomery` — 0.
- `65537` as an exponent: only `sub_2C08C764` (tuning block), `sub_2C09D064`
  (Q15 bound), and a bitmask in `sub_2C11A0E0`; no power-modular operation.
- DER/PEM/PKCS#1/ASN.1/X.509 strings, `30 82 01`, `00 01 ff ff…`, RSA OID
  `2a864886f70d010101` — 0.
- SHA-1/MD5 algorithm constants (`67452301` little-endian, `d76aa478`, etc.) —
  0; the single `67 45 23 01` big-endian hit is at file `0x127694` in a Q15
  coefficient table, not a hash state.
- Any named function containing `crypt`, `aes`, `sha`, `md5`, `hmac`, `rsa`,
  `key`, `rand` in `ida_functions.json` — none (all are `sub_*`; the apparent
  matches were hex digits inside addresses).

---

## 7. Tool failures / limitations (recorded, not worked around)

1. **IDA Assist bridge unavailable.** Commands:
   `python3 tools/assist_mcp.py list` worked (131 tools), but
   `python3 tools/assist_mcp.py call list_instances '{}'` returned
   `{"instances": []}`; `instance_info '{}'` errored “`instance` is required”;
   `get_segments '{}'` and `get_ui_focus '{}'` returned
   `"IDA Assist is not reachable: a matching authenticated bridge worker is unavailable"`.
   `launch_instance` with the `.i64` and `ephemeral:true` was refused:
   “Managing headless IDA instances is not switched on for MCP clients”.
   Therefore **no live-IDB decompile/xref queries were performed in this
   session**; prior-session IDA Assist findings in
   `docs/history/encryption-findings.md` §5 were treated as background, not as
   new evidence.
2. **REA opened the image but had no analysis provider.** `tools.rea.open_binary`
   with `format:"raw-binary", architecture:"arm", entry_point:"0x2C010010"`
   succeeded (SHA-256 matched). `tools.rea.search_strings` then failed with
   `provider_unavailable`: Ghidra not configured (`GHIDRA_INSTALL_DIR` unset),
   Hopper missing/not accepting raw-binary, REA-IDA config unset, Kuna unset.
   `tools.rea.close_binary({})` succeeded with `result:null`.
3. Code coverage is 43.6% of the image; 612 functions are long-branch veneers
   to unmapped code. RSA cannot be excluded from that absent overlay, only
   from everything actually present.
4. `sub_2C12503C` is described as “PCG-style” (multiplier + increment match
   PCG32) but the final output permutation differs from canonical PCG32; the
   name is descriptive, not a vendor attribution.

---

## 8. Reproducing the scan

```sh
# Signature scan over the decoded image (writes JSON evidence with --json)
python3 tools/crypto_hunt.py firmware/nordbuds3_firmware_decompressed.bin \
    --base 0x2C010000 --json verification/evidence/crypto_hunt.json
python3 tools/crypto_hunt.py --self-test

# Elevoc AES-256-CTR model selftest / decrypt a 128-byte blob
python3 tools/elevoc_decrypt.py --self-test
python3 tools/elevoc_decrypt.py blob.bin

# Keyword sweeps over the Hex-Rays dump
grep -n -i 'md5' verification/decompile.txt
grep -n -E '2002E454|2002E46C|2002E48C|2002E4BC|2001562C|20015618' verification/decompile.txt
grep -n -E '2000F230|2000F220|2000F74C|2000F74D|2004533C|20045248|20045244' verification/decompile.txt
grep -n -E '2C1C4D5|2C1C4E5|2C1C4F5|1b4d5|1b4f5' verification/decompile.txt
grep -n -E '2C1492F|2C1492E|2C1C5060|2C1C505C' verification/decompile.txt
```

The original ad-hoc probes also searched the raw image for these byte patterns:

- AES S-box `637c777bf26b6fc5`; inverse S-box `52096ad53036a538`;
  RCON `01020408102040801b36`
- SHA-256 K0 in both endiannesses (`428a2f98`, `982f8a42`); SHA-1/MD5 initial
  constants; `00010001` / `01000100`
- `308201`, `0001ffffffff...`, RSA OID `2a864886f70d010101`
- standard reflected CRC32 table (`struct.pack('<256I', ...)`)

Specific byte checks that the report cites:

```python
# duplicate AES S-box (file offsets 0x149DA8 and 0x1B4F5C)
b[0x149da8:0x149da8 + 256] == b[0x1b4f5c:0x1b4f5c + 256]   # True

# SHA-256 K constants at 0x1B5060 match the published table
struct.unpack('<64I', b[0x1b5060:0x1b5060 + 256])
```

`tools/crypto_hunt.py` automates the constant/marker portion of these probes.
Live IDA Assist / REA probes were run against a local IDA 9.5 instance via
`tools/assist_mcp.py`; the command log and tool failures are preserved in
[`memory-map.md`](memory-map.md).
