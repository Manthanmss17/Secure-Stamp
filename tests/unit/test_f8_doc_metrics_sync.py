"""F8 regression test: fail CI if documentation metrics drift from scripts/report_metrics.py."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import report_metrics  # noqa: E402


class TestF8DocMetricsSync(unittest.TestCase):
    def test_docs_match_report_metrics_and_lack_stale_claims(self):
        metrics = report_metrics.collect_metrics(run_tests=False)
        errors = report_metrics.check_docs_sync(metrics)
        self.assertEqual(
            errors,
            [],
            "Documentation drifted from `python scripts/report_metrics.py`:\n" + "\n".join(errors),
        )


if __name__ == "__main__":
    unittest.main()
