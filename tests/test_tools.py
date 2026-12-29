"""Behavioural tests for the Python toolchain.

These tests exercise the real firmware artifacts checked into ``firmware/``.
They are intentionally plain ``unittest`` (no pytest dependency) so CI and
local runs behave identically.
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import crypto_hunt
import elevoc_decrypt
import nb_common
import prompt_tool
import verify_fidelity

TABLE_REGION_SHA256 = (
    "c078a11b60137cb1a8686c7d8469b4059777defc62372255c13c34b8282e6ed8"
)


class PinnedArtifactsTest(unittest.TestCase):
    def test_pinned_digests(self):
        self.assertEqual(nb_common.sha256_file(nb_common.OTA_PATH), nb_common.OTA_SHA256)
        self.assertEqual(nb_common.sha256_file(nb_common.IMAGE_PATH), nb_common.IMAGE_SHA256)
        self.assertEqual(nb_common.sha256_file(nb_common.DECOMPILE_PATH),
                         nb_common.DECOMPILE_SHA256)

    def test_ota_container_unpacks_to_reference_image(self):
        ota = nb_common.OTA_PATH.read_bytes()
        chunks, marker = prompt_tool.ota_chunks(ota)
        self.assertEqual(marker, prompt_tool.MARKER)
        self.assertEqual(len(chunks), 14)
        image = b"".join(dec for _, dec in chunks)
        self.assertEqual(image, nb_common.IMAGE_PATH.read_bytes())

    def test_rom_size_matches_image(self):
        self.assertEqual(nb_common.FLASH_END - nb_common.FLASH_BASE,
                         nb_common.IMAGE_PATH.stat().st_size)


class PromptTableTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = nb_common.IMAGE_PATH.read_bytes()
        cls.entries = prompt_tool.load_prompt_table(cls.image)
        cls.active = [e for e in cls.entries if e["active"]]

    def test_two_banks_42_active_descriptors(self):
        self.assertEqual(len(self.active), 42)
        self.assertEqual(sum(1 for e in self.active if e["bank"] == "A"), 21)
        self.assertEqual(sum(1 for e in self.active if e["bank"] == "B"), 21)

    def test_table_region_digest(self):
        region = self.image[prompt_tool.TABLE_A:prompt_tool.TABLE_B + prompt_tool.TABLE_SIZE]
        self.assertEqual(nb_common.sha256_bytes(region), TABLE_REGION_SHA256)

    def test_all_payloads_have_valid_sbc_framing(self):
        total_frames = 0
        for e in self.active:
            self.assertNotIn("error", e, "slot #%d" % e["idx"])
            total_frames += e["sbc"]["frames"]
        self.assertEqual(total_frames, 6906)

    def test_24_distinct_payloads_and_17_shared_groups(self):
        distinct_offsets = {e["offset"] for e in self.active}
        self.assertEqual(len(distinct_offsets), 24)
        distinct_content = {(e["size"], e["sha256"]) for e in self.active}
        self.assertEqual(len(distinct_content), 22)
        groups = prompt_tool.payload_groups(self.image, self.active)
        self.assertEqual(len(groups), 17)
        self.assertEqual(sorted(len(g) for g in groups),
                         [2] * 15 + [3, 4])
        quad = [g for g in groups if len(g) == 4]
        self.assertEqual(len(quad), 1)
        self.assertEqual(sorted(e["idx"] for e in quad[0]), [32, 40, 82, 90])
        triple = [g for g in groups if len(g) == 3]
        self.assertEqual(len(triple), 1)
        self.assertEqual(sorted(e["idx"] for e in triple[0]), [49, 87, 99])

    def test_known_slot_properties(self):
        by_idx = {e["idx"]: e for e in self.active}
        self.assertEqual(by_idx[11]["sbc"]["rate"], 32000)
        self.assertEqual(by_idx[11]["sbc"]["bitpool"], 39)
        self.assertEqual(by_idx[10]["sbc"]["rate"], 16000)
        self.assertEqual(by_idx[10]["sbc"]["bitpool"], 39)
        self.assertEqual(by_idx[10]["size"], 12728)
        # #32/#82 and #40/#90 are identical audio at different VAs.
        self.assertEqual(by_idx[32]["sha256"], by_idx[82]["sha256"])
        self.assertEqual(by_idx[40]["sha256"], by_idx[90]["sha256"])
        self.assertNotEqual(by_idx[32]["offset"], by_idx[40]["offset"])
        # #49/#87/#99 are identical audio; #49 and #99 share a VA.
        self.assertEqual(by_idx[49]["sha256"], by_idx[87]["sha256"])
        self.assertEqual(by_idx[49]["sha256"], by_idx[99]["sha256"])
        self.assertEqual(by_idx[49]["offset"], by_idx[99]["offset"])

    def test_cli_list(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = prompt_tool.main(["list"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("42 active, 0 with SBC framing errors", out)


class OtaRoundTripTest(unittest.TestCase):
    def test_repack_is_bit_exact_and_verifies(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "roundtrip.bin"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = prompt_tool.cmd_repack(str(nb_common.IMAGE_PATH), str(out))
            self.assertEqual(rc, 0)
            self.assertEqual(nb_common.sha256_file(out), nb_common.OTA_SHA256)
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = prompt_tool.main(["verify", str(out), str(nb_common.IMAGE_PATH)])
            self.assertEqual(rc, 0)
            self.assertIn("verify: PASS", buf.getvalue())


class ExtractReplaceTest(unittest.TestCase):
    def test_extract_sbc_matches_image(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "slot10.sbc"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = prompt_tool.main(["extract", str(nb_common.IMAGE_PATH), "10", str(out)])
            self.assertEqual(rc, 0)
            image = nb_common.IMAGE_PATH.read_bytes()
            self.assertEqual(out.read_bytes(), image[0x1B0EE8:0x1B0EE8 + 12728])

    @unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg not installed")
    def test_extract_wav(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "slot10.wav"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = prompt_tool.main(["extract", str(nb_common.IMAGE_PATH), "10", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(out.read_bytes()[:4], b"RIFF")

    def test_replace_updates_shared_payload_and_repacked_ota_verifies(self):
        image = nb_common.IMAGE_PATH.read_bytes()
        entries = {e["idx"]: e for e in prompt_tool.load_prompt_table(image)}
        slot10 = entries[10]
        # First 10 frames of the slot's own SBC stream: valid, smaller than slot.
        short_sbc = image[slot10["offset"]:slot10["offset"] + 10 * 86]
        self.assertEqual(len(short_sbc), 860)
        with tempfile.TemporaryDirectory() as tmpdir:
            sbc_path = Path(tmpdir) / "short.sbc"
            sbc_path.write_bytes(short_sbc)
            patched = Path(tmpdir) / "patched.bin"
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = prompt_tool.main(["replace", str(nb_common.IMAGE_PATH), "10",
                                        str(sbc_path), str(patched)])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("Descriptors updated: #10(A), #60(B)", out)
            new_image = patched.read_bytes()
            self.assertEqual(len(new_image), len(image))
            self.assertNotEqual(new_image, image)
            new_entries = {e["idx"]: e for e in prompt_tool.load_prompt_table(new_image)}
            for idx in (10, 60):
                self.assertEqual(new_entries[idx]["size"], slot10["size"])
                self.assertNotIn("error", new_entries[idx])
                self.assertEqual(new_entries[idx]["sha256"], new_entries[10]["sha256"])
            # Every descriptor remains valid after the patch.
            self.assertEqual(len(prompt_tool.load_prompt_table(new_image)), 42)
            # Repack and verify the modified image.
            ota_path = Path(tmpdir) / "patched_ota.bin"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(prompt_tool.main(["repack", str(patched), str(ota_path)]), 0)
            with contextlib.redirect_stdout(io.StringIO()) as vbuf:
                self.assertEqual(prompt_tool.main(["verify", str(ota_path), str(patched)]), 0)
            self.assertIn("verify: PASS", vbuf.getvalue())
            self.assertNotEqual(nb_common.sha256_file(ota_path), nb_common.OTA_SHA256)

    def test_replace_rejects_oversized_and_mismatched_audio(self):
        image = nb_common.IMAGE_PATH.read_bytes()
        entries = {e["idx"]: e for e in prompt_tool.load_prompt_table(image)}
        slot10, slot61 = entries[10], entries[61]
        oversized = image[slot61["offset"]:slot61["offset"] + slot61["size"]]
        self.assertEqual(slot61["sbc"]["frame_len"], slot10["sbc"]["frame_len"])
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "oversized.sbc"
            p.write_bytes(oversized)
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = prompt_tool.main(["replace", str(nb_common.IMAGE_PATH), "10",
                                        str(p), str(Path(tmpdir) / "out.bin")])
            self.assertEqual(rc, 1)
            self.assertIn("exceeds allocated slot", buf.getvalue())

            # A valid SBC stream with a different frame length is rejected.
            slot41 = entries[41]  # 16 kHz, bitpool 20 -> frame length 48
            self.assertEqual(slot41["sbc"]["frame_len"], 48)
            p2 = Path(tmpdir) / "wrong_frame.sbc"
            p2.write_bytes(image[slot41["offset"]:slot41["offset"] + slot41["size"]])
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = prompt_tool.main(["replace", str(nb_common.IMAGE_PATH), "10",
                                        str(p2), str(Path(tmpdir) / "out2.bin")])
            self.assertEqual(rc, 1)
            self.assertIn("does not match slot frame length", buf.getvalue())

            # Garbage is rejected.
            p3 = Path(tmpdir) / "garbage.sbc"
            p3.write_bytes(b"\x00" * 48)
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = prompt_tool.main(["replace", str(nb_common.IMAGE_PATH), "10",
                                        str(p3), str(Path(tmpdir) / "out3.bin")])
            self.assertEqual(rc, 1)
            self.assertIn("not a valid SBC stream", buf.getvalue())


class CryptoToolsTest(unittest.TestCase):
    def test_crypto_hunt_inventory_on_firmware(self):
        self.assertEqual(crypto_hunt.self_test(), 0)
        image = nb_common.IMAGE_PATH.read_bytes()
        report = crypto_hunt.hunt(image, nb_common.FLASH_BASE)
        counts = {h["signature"]: h["count"] for h in report["signatures"]}
        self.assertEqual(counts["AES_SBOX"], 2)
        self.assertGreaterEqual(counts["AES_INV_SBOX"], 1)
        self.assertEqual(counts["SHA256_K_LE"], 2)
        self.assertEqual(counts["CRC32_TABLE_LE"], 2)
        self.assertFalse(report["rsa_evidence"])

    def test_elevoc_decrypt_when_cryptography_installed(self):
        if elevoc_decrypt.Cipher is None:
            self.skipTest("cryptography is not installed")
        with contextlib.redirect_stdout(io.StringIO()):
            elevoc_decrypt.selftest()
        probe = elevoc_decrypt.make_blob(b"\x11" * 32 + bytes(range(32)) + b"\x22" * 60)
        self.assertEqual(len(elevoc_decrypt.decrypt(probe, 32, 32)), 32)
        bad = bytearray(probe)
        bad[0] ^= 0xFF
        with self.assertRaises(ValueError):
            elevoc_decrypt.decrypt(bytes(bad), 32, 32)


class FidelityGateTest(unittest.TestCase):
    def test_gate_passes_on_repo_image(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "fidelity.json"
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = verify_fidelity.main(["--out", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("fidelity: PASS", buf.getvalue())
            report = json.loads(out.read_text())
            self.assertEqual(report["result"], "PASS")
            self.assertEqual(report["indexed_functions"], 8132)
            self.assertEqual(report["reconstructed_functions"], 8)
            self.assertEqual(report["image"], "firmware/nordbuds3_firmware_decompressed.bin")

    def test_cli_help_exits_zero(self):
        for cmd in ("prompt_tool.py", "verify_fidelity.py", "crypto_hunt.py",
                    "elevoc_decrypt.py", "build_index.py"):
            proc = subprocess.run([sys.executable, str(TOOLS / cmd), "--help"],
                                   capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0, "%s --help failed: %s"
                             % (cmd, proc.stderr))


if __name__ == "__main__":
    unittest.main()
