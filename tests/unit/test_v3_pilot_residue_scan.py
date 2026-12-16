"""Unit tests for V3 read-only pilot canary residue scanner (TDD first)."""

import json
import os
import tempfile
import unittest
from pathlib import Path


class TestV3PilotResidueScan(unittest.TestCase):
    def test_scan_detects_canaries_by_count_only_without_modifying_files_and_handles_missing_spool(self):
        from scripts.pilot_residue_scan import scan_residue

        canary_a = "CANARY_PILOT_AABBCCDDEEFF"
        canary_b = "CANARY_PILOT_112233445566"

        with tempfile.TemporaryDirectory(prefix="ss_v3_scan_") as tmp:
            root = Path(tmp)
            log_file = root / "app.log"
            spool_file = root / "spool_fake.spl"
            clean_file = root / "clean.txt"
            secret_context = "TOP_SECRET_LINE_SHOULD_NOT_BE_PRINTED"

            log_file.write_text(f"{secret_context} {canary_a} repeat {canary_a}\n", encoding="utf-8")
            spool_file.write_bytes(b"\x00\x01PDF-FAKE-" + canary_b.encode("ascii") + b"\x00")
            clean_file.write_text("unrelated clean log text\n", encoding="utf-8")

            before_stat = log_file.stat().st_mtime_ns
            report = scan_residue(
                canaries=[canary_a, canary_b],
                scan_paths=[root],
                spool_dir=root / "nonexistent_spool",
                include_docker_volumes=False,
            )
            after_stat = log_file.stat().st_mtime_ns
            self.assertEqual(before_stat, after_stat)

            # Check hit aggregation
            self.assertEqual(report["total_unexpected_hits"], 3)
            paths_hit = {Path(h["path"]).name: h["count"] for h in report["hits"]}
            self.assertEqual(paths_hit.get("app.log"), 2)
            self.assertEqual(paths_hit.get("spool_fake.spl"), 1)
            self.assertNotIn("clean.txt", paths_hit)

            # Must never leak surrounding text or raw lines
            serialized = json.dumps(report)
            self.assertNotIn(secret_context, serialized)

            # Exclusion of declared input dummy paper directory works properly
            manifest = root / "papers" / "pilot_manifest.json"
            manifest.parent.mkdir()
            dummy_pdf = root / "papers" / "pilot_paper_01_vector.pdf"
            dummy_pdf.write_text(canary_a, encoding="utf-8")
            manifest.write_text(json.dumps({"papers": [{"path": str(dummy_pdf), "canary": canary_a}]}), encoding="utf-8")
            report_excluded = scan_residue(
                canaries=[canary_a],
                scan_paths=[root],
                excluded_paths=[manifest.parent],
                spool_dir=root / "nonexistent_spool",
                include_docker_volumes=False,
            )
            self.assertFalse(
                any("pilot_paper_01_vector.pdf" in h["path"] for h in report_excluded["hits"])
            )

    def test_scan_handles_inaccessible_spool_gracefully(self):
        from unittest.mock import patch
        from scripts.pilot_residue_scan import scan_residue

        with tempfile.TemporaryDirectory(prefix="ss_v3_perm_") as tmp:
            spool = Path(tmp) / "locked_spool"
            spool.mkdir()
            with patch("os.walk", side_effect=PermissionError("Access is denied")):
                report = scan_residue(
                    canaries=["CANARY_PILOT_001122334455"],
                    scan_paths=[],
                    spool_dir=spool,
                    include_docker_volumes=False,
                )
            self.assertTrue(any("permission_denied" in w or "Access is denied" in w for w in report["warnings"]))


if __name__ == "__main__":
    unittest.main()
