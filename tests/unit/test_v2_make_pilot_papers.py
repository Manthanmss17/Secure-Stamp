"""Unit tests for V2 synthetic pilot paper generator (TDD first)."""

import json
import tempfile
import unittest
from pathlib import Path

import docx
import pymupdf


class TestV2MakePilotPapers(unittest.TestCase):
    def test_generate_pilot_bundle_creates_three_papers_canaries_and_blueprint(self):
        from scripts.make_pilot_papers import generate_pilot_bundle

        with tempfile.TemporaryDirectory(prefix="ss_v2_papers_") as tmp:
            out_dir = Path(tmp) / "papers"
            summary = generate_pilot_bundle(out_dir=out_dir, subject="Pilot Cryptography")

            self.assertEqual(len(summary["papers"]), 3)
            kinds = {p["kind"] for p in summary["papers"]}
            self.assertEqual(kinds, {"vector_pdf", "docx", "scanned_pdf"})

            seen_canaries = set()
            for item in summary["papers"]:
                fpath = Path(item["path"])
                self.assertTrue(fpath.is_file(), f"Missing generated paper: {fpath}")
                canary = item["canary"]
                self.assertRegex(canary, r"^CANARY_PILOT_[0-9A-F]{12}$")
                self.assertNotIn(canary, seen_canaries)
                seen_canaries.add(canary)
                self.assertGreaterEqual(item["expected_questions"], 4)

                # Verify vector PDF and DOCX carry readable text containing their unique canary
                if item["kind"] == "vector_pdf":
                    with pymupdf.open(str(fpath)) as doc:
                        text = "\n".join(page.get_text("text") for page in doc)
                    self.assertIn(canary, text)
                elif item["kind"] == "docx":
                    d = docx.Document(str(fpath))
                    text = "\n".join(p.text for p in d.paragraphs)
                    self.assertIn(canary, text)
                elif item["kind"] == "scanned_pdf":
                    # Scanned PDF must contain raster image(s) and zero vector text objects
                    with pymupdf.open(str(fpath)) as doc:
                        self.assertGreaterEqual(len(doc), 1)
                        self.assertEqual(doc[0].get_text("text").strip(), "")
                        self.assertGreaterEqual(len(doc[0].get_images()), 1)

            self.assertEqual(
                summary["expected_total_vault_questions"],
                sum(p["expected_questions"] for p in summary["papers"]),
            )
            bp_path = Path(summary["blueprint_path"])
            self.assertTrue(bp_path.is_file())
            bp_data = json.loads(bp_path.read_text(encoding="utf-8"))
            self.assertEqual(bp_data["subject"], "Pilot Cryptography")
            self.assertFalse(bp_data["blueprint"]["is_system_preset"])

            manifest_path = out_dir / "pilot_manifest.json"
            self.assertTrue(manifest_path.is_file())
            # Second run into a separate dir produces distinct random canaries
            summary2 = generate_pilot_bundle(out_dir=Path(tmp) / "papers2", subject="Pilot Cryptography")
            canaries2 = {p["canary"] for p in summary2["papers"]}
            self.assertEqual(len(seen_canaries & canaries2), 0)

    def test_vector_pdf_and_docx_extract_exact_expected_questions(self):
        from scripts.make_pilot_papers import generate_pilot_bundle, run_ocr_extraction_check

        with tempfile.TemporaryDirectory(prefix="ss_v2_ocr_") as tmp:
            summary = generate_pilot_bundle(out_dir=Path(tmp) / "papers", subject="Pilot Cryptography")
            ocr_rows = run_ocr_extraction_check(summary["papers"], "Pilot Cryptography")
            by_kind = {r["kind"]: r for r in ocr_rows}
            self.assertEqual(by_kind["vector_pdf"]["extracted_questions"], 4)
            self.assertTrue(by_kind["vector_pdf"]["matches_expected"])
            self.assertEqual(by_kind["docx"]["extracted_questions"], 4)
            self.assertTrue(by_kind["docx"]["matches_expected"])
            self.assertIn("extracted_questions", by_kind["scanned_pdf"])


if __name__ == "__main__":
    unittest.main()
