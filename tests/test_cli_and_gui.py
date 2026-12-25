import contextlib
import importlib.util
import io
import json
import os
import unittest
from pathlib import Path

from epss_desk import cli
from epss_desk.core.importers import collect
from epss_desk.core.engine import sort_key
from tests.support import FakeHttp, make_engine, temp_dir

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "mixed_report.txt"


def _run(argv) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main(argv)
    return code, out.getvalue()


class CliMatchesEngine(unittest.TestCase):
    """The command line and the engine must give identical answers for the same input."""

    def test_offline_rank_matches_engine(self):
        data_dir = temp_dir()
        # Fill the cache once, as "epss-desk update" and a first online run would.
        seen, _ = collect([str(SAMPLE)])
        engine = make_engine(data_dir)
        engine.enrich(list(seen), seen_in=seen)

        code, text = _run(["--data-dir", str(data_dir), "rank", str(SAMPLE), "--offline", "--format", "json"])
        self.assertEqual(code, 0)
        cli_results = json.loads(text)["results"]

        offline = make_engine(data_dir, FakeHttp(offline=True))
        expected = [r.to_dict() for r in sorted(offline.enrich(list(seen), seen_in=seen, offline=True).records, key=sort_key)]
        self.assertEqual(cli_results, expected)

    def test_priority_one_for_log4shell_in_the_cli(self):
        data_dir = temp_dir()
        seen, _ = collect([str(SAMPLE)])
        make_engine(data_dir).enrich(list(seen), seen_in=seen)
        _, text = _run(["--data-dir", str(data_dir), "rank", str(SAMPLE), "--offline", "--format", "json"])
        first = json.loads(text)["results"][0]
        self.assertEqual((first["cve"], first["priority"]), ("CVE-2021-44228", 1))

    def test_no_input_is_a_clean_error(self):
        with self.assertRaises(SystemExit):
            cli.main(["rank", "--offline"])


@unittest.skipUnless(importlib.util.find_spec("PySide6"), "PySide6 is not installed")
class WindowSmoke(unittest.TestCase):
    def setUp(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

    def test_window_builds_and_shows_ranked_rows(self):
        from PySide6.QtWidgets import QApplication
        from epss_desk.gui.main_window import MainWindow

        app = QApplication.instance() or QApplication([])
        data_dir = temp_dir()
        seen, _ = collect([str(SAMPLE)])
        records = make_engine(data_dir).enrich(list(seen), seen_in=seen).records
        win = MainWindow(str(data_dir))
        win.records = records
        win.seen = seen
        win.apply_filters()
        self.assertEqual(win.table.rowCount(), len(records))
        self.assertEqual(win.table.item(0, 1).text(), "CVE-2021-44228")
        win.kev_only.setChecked(True)
        self.assertTrue(all(r.kev for r in win.visible))
        win.close()
        app.processEvents()


if __name__ == "__main__":
    unittest.main()
