"""Tests for version 1.2: public-exploit index, priority back-test, ticket export, offline bundle,
scanner export samples, and window accessibility. Offline; uses the fixtures in tests/support.py."""

from __future__ import annotations

import importlib.util
import csv
import io
import json
import os
import unittest
import zipfile
from datetime import date
from pathlib import Path
from unittest import mock

from epss_desk import __version__
from epss_desk.cli import main as cli_main
from epss_desk.core import bundle, validate
from epss_desk.core.models import CveRecord
from epss_desk.core.sources import RateLimiter, SourceError, parse_exploitdb
from epss_desk.core.tickets import COLUMNS, to_tickets_csv
from epss_desk.core.importers import collect
from tests.support import FakeHttp, make_engine, temp_dir

ROOT = Path(__file__).resolve().parents[1]


class VersionTest(unittest.TestCase):
    def test_version_is_1_2_0_everywhere(self):
        self.assertEqual(__version__, "1.2.0")
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "1.2.0"', text)


class ExploitIndex(unittest.TestCase):
    def test_parser_splits_multi_cve_codes_and_flags_verified(self):
        from tests.support import EXPLOITDB_CSV
        rows = parse_exploitdb(EXPLOITDB_CSV.encode("utf-8"))
        by_cve = {}
        for cve, edb, _date, verified, _desc in rows:
            by_cve.setdefault(cve, []).append((edb, verified))
        self.assertEqual(sorted(by_cve["CVE-2021-44228"]), [("50592", 1), ("50593", 0)])
        self.assertIn("CVE-2021-45046", by_cve)  # second CVE from the same exploit
        self.assertNotIn("1002", str(by_cve))  # exploit with no CVE is skipped

    def test_parser_rejects_a_file_with_no_cve_links(self):
        with self.assertRaises(SourceError):
            parse_exploitdb(b"id,codes\n1,\n")

    def test_exploits_are_shown_but_do_not_change_the_priority(self):
        d = temp_dir()
        eng = make_engine(d)
        eng.nvd_limiter = RateLimiter(0)
        eng.refresh_feeds(force=True)
        status = eng.refresh_feeds(force=False)
        self.assertIn("exploitdb", status)
        # Online, so CVSS is known; offline with no CVSS would be a provisional priority 4 (correct, but not this test).
        res = eng.enrich(["CVE-2021-44228", "CVE-2010-0001"], seen_in={})
        by = {r.cve: r for r in res.records}
        self.assertEqual(by["CVE-2021-44228"].exploit_count, 2)
        self.assertIn("public exploits: 2", by["CVE-2021-44228"].reason)
        self.assertEqual(by["CVE-2010-0001"].exploit_count, 1)
        # Priority is the same as it would be without exploit data: KEV still makes it priority 1.
        self.assertEqual(by["CVE-2021-44228"].priority, 1)
        self.assertEqual(by["CVE-2010-0001"].priority, 5)

    def test_exploit_refresh_failure_is_reported_not_fatal(self):
        d = temp_dir()
        eng = make_engine(d, FakeHttp())
        with mock.patch("epss_desk.core.engine.parse_exploitdb", side_effect=SourceError("gone")):
            status = eng.refresh_feeds(force=True)
        self.assertTrue(status["exploitdb"].startswith("unavailable"))
        self.assertIn("epss", status)


class Backtest(unittest.TestCase):
    def test_evaluate_counts_precision_recall_and_lift(self):
        universe = {"A": 0.5, "B": 0.2, "C": 0.05, "D": 0.01}
        positives = {"A", "C"}
        out = validate._evaluate("2026-01-01", "2026-01-31", universe, positives, (0.1,))
        t = out["thresholds"]["0.1"]
        self.assertEqual((t["flagged"], t["true_positives"]), (2, 1))
        self.assertAlmostEqual(t["precision"], 0.5)
        self.assertAlmostEqual(t["recall"], 0.5)
        self.assertAlmostEqual(t["lift"], 1.0)  # base rate is also 0.5 here

    def test_backtest_uses_only_CVEs_not_yet_in_kev_and_the_horizon(self):
        d = temp_dir()
        eng = make_engine(d)
        eng.nvd_limiter = RateLimiter(0)
        eng.refresh_feeds(force=True)  # loads the KEV fixture (Log4Shell added 2021-12-10)
        scores = {
            # snapshot 2021-12-02: Log4Shell is not yet in KEV and is added within 30 days
            "2021-12-02": {"CVE-2021-44228": 0.52, "CVE-2010-0001": 0.001},
        }
        with mock.patch.object(validate, "_snapshot_scores", side_effect=lambda eng, day: scores.get(day)):
            report = validate.backtest(eng, snapshots=3, horizon_days=30, thresholds=(0.1,),
                                       today=date(2022, 1, 1))
        self.assertEqual([r["date"] for r in report["snapshots"]], ["2021-12-02"])
        self.assertEqual(len(report["method"]["skipped_no_archive"]), 2)
        snap = report["snapshots"][0]
        self.assertEqual(snap["universe"], 2)
        self.assertEqual(snap["positives"], 1)
        self.assertAlmostEqual(report["pooled"]["thresholds"]["0.1"]["precision"], 1.0)

    def test_backtest_needs_kev_data(self):
        d = temp_dir()
        eng = make_engine(d)
        with self.assertRaises(SourceError):
            validate.backtest(eng, snapshots=1)

    def test_report_states_the_limits_and_random_baseline(self):
        report = {
            "method": {"snapshots": ["2026-01-01"], "skipped_no_archive": [], "horizon_days": 30,
                       "outcome": "x", "universe": "y", "cvss_used": False},
            "limits": ["Circularity: example"],
            "snapshots": [{"date": "2026-01-01", "universe": 10, "positives": 1, "base_rate": 0.1}],
            "pooled": {"universe": 10, "positives": 1, "base_rate": 0.1,
                       "thresholds": {"0.1": {"flagged": 5, "true_positives": 1, "precision": 0.2,
                                              "recall": 1.0, "lift": 2.0}},
                       "top_share": {"top_1pct_recall": 0.0, "top_5pct_recall": 0.5, "top_10pct_recall": 1.0}},
        }
        text = validate.to_markdown(report)
        self.assertIn("random: 5%", text)
        self.assertIn("Circularity: example", text)
        self.assertIn("Queue size at the EPSS 0.1 threshold", text)


class Tickets(unittest.TestCase):
    def test_columns_and_priority_names_for_jira(self):
        rec = CveRecord(cve="CVE-2021-44228", priority=1, reason="listed in KEV", kev=True,
                        kev_due_date="2021-12-24", epss=0.97, epss_date="2026-12-24", cvss=10.0,
                        cvss_source="NVD", exploit_count=2, exploit_ids=["50592", "50593"])
        text = to_tickets_csv([rec])
        reader = csv.DictReader(io.StringIO(text))
        self.assertEqual(reader.fieldnames, COLUMNS)
        row = next(reader)  # descriptions span several lines, so parse the CSV properly
        self.assertEqual(row["Priority"], "Highest")
        self.assertEqual(row["Labels"], "epss-desk p1 kev")
        self.assertEqual(row["Due Date"], "2021-12-24")
        self.assertIn("Public exploits (ExploitDB): 2", row["Description"])

    def test_provisional_and_unknown_values_are_marked(self):
        rec = CveRecord(cve="CVE-2024-0001", priority=2, reason="EPSS unknown", provisional=True)
        text = to_tickets_csv([rec])
        self.assertIn("provisional", text)
        self.assertIn("unknown", text)


class Bundle(unittest.TestCase):
    def _source(self):
        src_dir = temp_dir()
        eng = make_engine(src_dir)
        eng.nvd_limiter = RateLimiter(0)
        eng.refresh_feeds(force=True)
        eng.enrich(["CVE-2021-44228"], seen_in={"CVE-2021-44228": ["a.txt"]}, progress=None)
        eng.decide("CVE-2021-44228", "accept", note="my private note")
        return src_dir, eng

    def test_round_trip_moves_feeds_but_not_decisions(self):
        src_dir, src = self._source()
        out = src_dir / "feeds.zip"
        manifest = bundle.export_bundle(src.cache, out)
        self.assertEqual(manifest["counts"]["kev"], 2)
        self.assertIn("decisions", manifest["excluded"])

        dst = make_engine(temp_dir(), FakeHttp(offline=True))
        result = bundle.import_bundle(dst.cache, out)
        self.assertEqual(result["written"]["kev"], 2)
        self.assertEqual(dst.cache.kev_count(), src.cache.kev_count())
        self.assertEqual(len(dst.cache.exploits_for("CVE-2021-44228")), 2)
        self.assertEqual(dst.cache.decisions(), [])  # the decision log is not in the bundle
        self.assertIsNotNone(dst.cache.get_meta("kev_fetched_at"))

    def test_checksum_mismatch_is_refused(self):
        src_dir, src = self._source()
        good = src_dir / "good.zip"
        bundle.export_bundle(src.cache, good)
        bad = src_dir / "bad.zip"
        with zipfile.ZipFile(good) as zin, zipfile.ZipFile(bad, "w") as zout:
            manifest = json.loads(zin.read("manifest.json"))
            manifest["data_sha256"] = "0" * 64
            zout.writestr("manifest.json", json.dumps(manifest))
            zout.writestr("data.sqlite", zin.read("data.sqlite"))
        with self.assertRaisesRegex(bundle.BundleError, "checksum"):
            bundle.import_bundle(make_engine(temp_dir()).cache, bad)

    def test_not_a_bundle_is_refused(self):
        plain = temp_dir() / "plain.zip"
        plain.write_text("not a zip", encoding="utf-8")
        with self.assertRaises(bundle.BundleError):
            bundle.import_bundle(make_engine(temp_dir()).cache, plain)

    def test_older_bundle_does_not_replace_newer_kev_list(self):
        src_dir, src = self._source()
        out = src_dir / "old.zip"
        bundle.export_bundle(src.cache, out)
        dst = make_engine(temp_dir())
        dst.nvd_limiter = RateLimiter(0)
        dst.refresh_feeds(force=True)
        dst.cache.set_meta("kev_fetched_at", "2099-01-01T00:00:00Z")  # our copy is "newer"
        dst.cache.replace_kev([])  # our KEV list is empty; a stale bundle must not overwrite it
        result = bundle.import_bundle(dst.cache, out)
        self.assertEqual(result["written"]["kev"], 0)
        self.assertEqual(dst.cache.kev_count(), 0)

    def test_cli_export_then_import(self):
        src_dir, src = self._source()
        out = src_dir / "cli.zip"
        self.assertEqual(cli_main(["--data-dir", str(src_dir), "bundle", "export", str(out)]), 0)
        dst = temp_dir()
        self.assertEqual(cli_main(["--data-dir", str(dst), "bundle", "import", str(out)]), 0)
        self.assertEqual(cli_main(["--data-dir", str(dst), "bundle", "import", str(src_dir / "missing.zip")]), 2)


class ScannerExports(unittest.TestCase):
    SAMPLES = ROOT / "samples"

    def test_each_sample_imports_its_cves(self):
        expect = {
            "tenable_vulns_export.csv": {"CVE-2021-44228", "CVE-2010-0001", "CVE-2010-0002"},
            "qualys_host_findings.csv": {"CVE-2019-0708", "CVE-2023-4863"},
            "trivy_image_report.json": {"CVE-2021-44228", "CVE-2023-4863"},
            "grype_matches.json": {"CVE-2021-44228", "CVE-2023-4863"},
        }
        for name, cves in expect.items():
            with self.subTest(name=name):
                seen, warnings = collect([str(self.SAMPLES / name)])
                self.assertEqual(set(seen), cves)
                self.assertEqual(warnings, [])

    def test_tenable_row_without_cve_is_ignored(self):
        seen, _ = collect([str(self.SAMPLES / "tenable_vulns_export.csv")])
        self.assertNotIn("", seen)


@unittest.skipUnless(importlib.util.find_spec("PySide6") is not None, "PySide6 is not installed")
class WindowV12(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        from epss_desk.gui.main_window import MainWindow
        self.data = temp_dir()
        self.win = MainWindow(str(self.data))

    def tearDown(self):
        self.win.close()

    def test_controls_have_accessible_names(self):
        from PySide6.QtWidgets import QWidget
        expect = {"resultsTable": "Ranked CVEs", "rankButton": "Rank", "cancelButton": "Cancel task"}
        for object_name, name in expect.items():
            widget = self.win.findChild(QWidget, object_name)
            self.assertIsNotNone(widget, object_name)
            self.assertEqual(widget.accessibleName(), name)

    def test_first_run_shows_a_start_guide(self):
        self.assertIn("Start here", self.win.detail_view.toPlainText())

    def test_exploit_column_and_back_test_menu_item(self):
        from epss_desk.gui.main_window import COLUMNS as WINDOW_COLUMNS
        self.assertIn("Public exploits", WINDOW_COLUMNS)
        labels = [a.text() for m in self.win.menuBar().actions() if m.menu()
                  for a in m.menu().actions()]
        self.assertIn("Back-test priority rules…", labels)


if __name__ == "__main__":
    unittest.main()
