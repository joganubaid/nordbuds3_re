# OTA validation review

Review of the claim set: "OTA validation uses CRC32, AES packets, no RSA".

**Date:** 2026-12-08
**Method:** live IDA Assist (`decompile`, `disassemble`, `resolve_address`,
`get_xrefs`, `idb_query`) plus the retained Hex-Rays index
(`verification/function_index.json`).
**Verdict:** substantially valid, with one unsupported address and two
over-stated inferences.

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| 1 | Image checked with IEEE CRC32 | **Valid** | `sub_2C113B8C` is the standard reflected CRC-32 (poly `0xEDB88320`, table `dword_2C17D9D8`, byte-verified). Called for TOTA packets in `sub_2C0C81E8` (`0x2C0C82C4`) and for the staged image in `sub_2C057A30` (4 KiB chunks). |
| 2 | AES keyed processing at `0x2C0C8326` is packet-layer, not proof of image encryption | **Valid** | `0x2C0C8326` disassembles to `BL sub_2C0C9094` (AES-CBC decrypt wrapper), inside `sub_2C0C81E8` in the `TOTA_SHAKE_HANDED` branch, operating on the received buffer `v16` of length `v7`. The caveat is correct. |
| 3 | Checker normalizes first word to `0xFFFFFFFF`, CRCs in chunks, compares with expected value at `0x2C0C67CC` | **Partly valid — address wrong** | `sub_2C057A30` checks first word `== 0xBE57EC1C`, writes `0xFFFFFFFF`, then CRCs 4 KiB chunks from off-image flash `0x28200000`. The comparison is in `sub_2C0592D8`: boot-info CRC (`v6` from `sub_2C057A1C`, reading `0x28001000`) vs calculated `dword_20013180`. IDA reports **zero xrefs** to `0x2C0C67CC`; no function covers it; bytes there are `20 6a 83 1b` (looks like undefined Thumb code), not a CRC value. Drop that address. |
| 4 | `ota_apply` reads a boot word and dispatches through callback at `0x2C0C7614` | **Valid** | `sub_2C0C75DC`: logs `_boot_word 0x%x`, computes a table index with `sub_2C0C506C`, loads callback pointer `[unk_2002A558 + 6*idx + 0xC8]`, and `0x2C0C7614` is exactly `BX R3`. |
| 5 | Success path at `0x2C059424` checks status or image magic before rebooting | **Valid with wording fix** | `sub_2C059424` checks status word `[dword_2000CB6C+4]` and boot-info magic `v7[0] != 0x5A5A5A5A` (from `sub_2C057A1C` reading `0x28001000`); on success it logs `"ota success, it will reboot"` and calls `sub_2C067F78(-1, ...)` / `sub_2C067F38(0x40000000)`. It is a **boot-info** magic, not necessarily an image magic. |
| 6 | Callback `0x2C0C4F18` updates boot metadata via `0x2C0C5EC4` and reaches conditional reboot at `0x2C0C5D78` | **Valid with one inference** | `sub_2C0C4F18` = log `_firmware_apply`, `sub_2C0C5EC4()` (logs `app_update_ota_boot_info`, reads boot word `0xBE57EC1C`, computes new image flash offset), then tail-call `sub_2C0C5D78`: `if (byte_2002A6A8 && HIBYTE(word_2002A580)==1) return sub_2C092838();`. `sub_2C092838` writes `0x800000 \| [0x40080038]` to MMIO `0x40080038` then calls `sub_2C11ECE4` (syscall wrapper) — a **plausible** reset path, not a proven `NVIC_SystemReset`. |
| 7 | No RSA signature verification, other signature check, or image decryption in traced application path | **Valid within scope** | [`docs/crypto.md`](crypto.md) + `verification/evidence/crypto_hunt.json`: no RSA OID/PKCS/ASN.1/modpow/bignum evidence in any captured code or rodata; AES use is Elevoc license check and TOTA/GFPS packet handling. Cannot exclude an unmapped library/bootloader region. |
| 8 | Bootloader authentication/decryption unknown; needs bootloader or boot ROM | **Valid scope statement** | The staged image and boot info live in unmapped flash aliases (`0x28001000`, `0x28200000`). The captured file does contain code at file `0x40000` (IDA VA `0x2C050000`, header reset word `0x00040000`), but no signature/crypto markers were found there either; its role is unproven. "Blocked, not complete" is the right status. |

## Bottom line

The narrative is accurate: the application layer uses **CRC32 for integrity only**
and shows **no signature verification or image decryption**. Keep the explicit
"integrity, not authentication" caveat — it is the most important part.

Two corrections were identified for the write-up:

1. Remove `0x2C0C67CC` as the "expected CRC" address; cite `sub_2C0592D8` and
   `sub_2C057A30` instead.
2. Downgrade "reboot" to "conditional reset-like path" unless the MMIO write at
   `0x40080038` is identified as a watchdog/system-reset register.

## Reproduce

Run from the repository root. The first block needs a live IDA 9.5 instance
with the IDA Assist bridge available (`tools/assist_mcp.py` resolves it from
`IDA_ASSIST_BRIDGE`, `PATH`, or `~/.local/bin/ida-assist`).

```sh
python3 tools/assist_mcp.py list
python3 tools/crypto_hunt.py firmware/nordbuds3_firmware_decompressed.bin \
    --base 0x2C010000
```

```python
# decompile the functions cited in the table via the bridge
import sys
sys.path.insert(0, "tools")
from assist_mcp import Bridge
b = Bridge()
r = b.request("tools/call", {"name": "decompile", "arguments": {
    "addresses": [0x2C0C81E8, 0x2C057A30, 0x2C0592D8, 0x2C059424,
                  0x2C0C75DC, 0x2C0C4F18, 0x2C0C5EC4, 0x2C0C5D78],
    "include_xrefs": False}})
for c in r["result"]["content"]:
    if "[assist:tool-output]" in c.get("text", ""):
        print(c["text"].split("[assist:tool-output]", 1)[1][:12000])
b.close()
```
