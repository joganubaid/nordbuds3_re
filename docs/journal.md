# Journal

Personal notes on how this project got here. The technical reports in this
directory are the source of truth; this page is just the human timeline.

## 2026-11-17 — first look

Unpacked the OTA and loaded the decoded image in IDA 9.5. The first 0x100
bytes looked like a vector table but are actually an image header
(`FF FF FF FF`, reset word `0x00040000`, a pointer to `CHIP=best1306`). The
firmware is stripped — everything is `sub_*` — so the only way in was through
the strings and the few early registers.

Most of the tail had entropy around 7.9 bits/byte. I assumed it was still
encrypted and went hunting for a decryptor. Found a real AES-256-CTR routine
in the Elevoc path (`sub_2C09EC0C`), extracted its key and counter, and spent
a while trying it on the tail. It did not decrypt the tail. That was the right
answer, just for the wrong reason.

Wrote the first eight reconstructed functions in `src/lowlevel/system.c` with a
host address-bus model and tests. That part was real and worked.

## 2026-12-08 — the tail is just audio

The "opaque" tail is Bluetooth SBC voice prompts. Every 16-byte block that
looked like ciphertext was an SBC frame. Once I accepted that, the rest fell
into place:

- The OTA is 14 LZMA-alone streams and a 46-byte trailer; repacking is
  bit-exact.
- The prompt descriptor table at `0x1904C0` is two 50-slot banks. The old
  tool only saw 40 of the 42 active slots because of a hard-coded upper bound
  one hex digit too low.
- The descriptor pairs are not always the same address. A few pairs have
  byte-identical audio at different VAs, and one 4-slot group shares 1,536
  bytes of audio. Replacing only one copy would leave a language bank stale.
- There is no RSA anywhere in the captured image. There are two complete AES
  implementations, two SHA-256 implementations, HMAC-SHA256, a PCG-style PRNG
  and two copies of the CRC32 table. The "192/256 private/public key" strings
  are BT controller register writes, not RSA.

Also cleaned up the memory-map confusion: the `0x00xxxxxx` JUMPOUT targets are
low-memory addresses (not `0x200xxxxx` RAM), 93 `0x0Cxxxxxx` targets are bit-29
aliases of ROM, and the `0xA0xxxxxx` bank looks like a bit-31 alias of SRAM.

## 2026-12-30 — making it a real repo

The scratchpad had grown into a pile of reports with local paths, a duplicated
audio folder, stale conclusions next to corrected ones, and a flashing guide
that was never tested on hardware. Rewrote it as a normal GitHub project:

- Portable paths everywhere (tools default to `firmware/` in the checkout).
- `make check` actually passes from a fresh clone again.
- Added Python unit tests, CI, a license and contributing notes.
- Moved superseded reports to `docs/history/` with a banner instead of deleting
  them.
- Removed the untested flashing guide. It was not tested on a real device, and
  an untested flashing guide is worse than no guide.
- Removed duplicate `decoded_audio/s_*` files (they were byte-identical copies
  of the `prompt_*` files) and the large mutable IDA `.i64` databases (recreate
  by loading the image at `0x2C010000`).

Still open: an emulator/differential execution gate for the C reconstruction, a
device RAM dump for the off-image low-memory library and the Elevoc key blob,
and the identity of the two quantized float tables.
