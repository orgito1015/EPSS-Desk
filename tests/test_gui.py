"""Window tests: real clicks and typing (QTest), real background jobs, and a theme check.

Skipped automatically when PySide6 is not installed.
"""

import importlib.util
import os
import time
import unittest
from unittest import mock

HAS_QT = importlib.util.find_spec("PySide6") is not None
if HAS_QT:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QColor, QPalette
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QPushButton

    from epss_desk.core.cache import Cache
    from epss_desk.core.engine import Cancelled
    from epss_desk.gui.main_window import MainWindow
    from tests.support import make_engine, temp_dir

SEEDED = ["CVE-2021-44228", "CVE-2010-0001", "CVE-2019-0708"]


def wait_for(predicate, timeout: float = 30.0) -> bool:
    app = QApplication.instance()
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    return False


def button(win, text: str) -> QPushButton:
    for btn in win.findChildren(QPushButton):
        if btn.text() == text:
            return btn
    raise AssertionError(f"no button called {text!r}")


@unittest.skipUnless(HAS_QT, "PySide6 is not installed")
class WindowInteraction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.data = temp_dir()
        make_engine(self.data).enrich(SEEDED)  # warm the cache so the tests run offline
        self.win = MainWindow(str(self.data))
        self.win.show()
        self.app.processEvents()

    def tearDown(self):
        self.win.close()
        self.app.processEvents()

    def rank_pasted(self, text: str) -> None:
        self.win.input.setPlainText(text)
        self.win.offline_check.setChecked(True)
        QTest.mouseClick(self.win.rank_btn, Qt.MouseButton.LeftButton)
        self.assertTrue(wait_for(lambda: bool(self.win.records) and not self.win.tasks))

    def test_rank_button_ranks_pasted_cves_and_orders_by_priority(self):
        self.rank_pasted("CVE-2010-0001\nCVE-2021-44228\nCVE-2019-0708")
        self.assertEqual(self.win.table.rowCount(), 3)
        self.assertEqual(self.win.table.item(0, 0).text()[:1], "1")
        self.assertEqual(self.win.table.item(2, 0).text(), "5")
        self.assertIn("3 shown of 3", self.win.summary.text())

    def test_kev_only_checkbox_filters_the_table(self):
        self.rank_pasted("\n".join(SEEDED))
        QTest.mouseClick(self.win.kev_only, Qt.MouseButton.LeftButton)
        self.assertTrue(self.win.kev_only.isChecked())
        self.assertEqual(self.win.table.rowCount(), 2)  # Log4Shell and BlueKeep are in KEV

    def test_search_box_filters_by_cve_text(self):
        self.rank_pasted("\n".join(SEEDED))
        self.win.search.clear()
        QTest.keyClicks(self.win.search, "2010-0001")
        self.assertEqual(self.win.table.rowCount(), 1)
        self.assertEqual(self.win.table.item(0, 1).text(), "CVE-2010-0001")

    def test_priority_combo_hides_lower_priorities(self):
        self.rank_pasted("\n".join(SEEDED))
        index = self.win.max_pri.findData(1)
        self.win.max_pri.setCurrentIndex(index)
        self.assertEqual(self.win.table.rowCount(), 2)

    def test_accept_button_records_a_decision(self):
        self.rank_pasted("CVE-2021-44228")
        self.win.decision_note.setText("lab only")
        QTest.mouseClick(button(self.win, "Accept risk"), Qt.MouseButton.LeftButton)
        self.assertTrue(wait_for(lambda: not self.win.tasks))
        cache = Cache(self.data)
        decisions = cache.decisions()
        cache.close()
        self.assertEqual(len(decisions), 1)
        self.assertEqual((decisions[0]["cve"], decisions[0]["status"], decisions[0]["note"]),
                         ("CVE-2021-44228", "accept", "lab only"))

    def test_export_writes_a_sarif_file(self):
        self.rank_pasted("\n".join(SEEDED))
        target = self.data / "export.sarif"
        with mock.patch("epss_desk.gui.main_window.QFileDialog.getSaveFileName",
                        return_value=(str(target), "SARIF (*.sarif)")):
            QTest.mouseClick(button(self.win, "Export visible…"), Qt.MouseButton.LeftButton)
        self.assertTrue(target.exists())
        self.assertIn('"version": "2.1.0"', target.read_text(encoding="utf-8"))

    def test_cancel_button_stops_a_running_job(self):
        def slow_job(progress, cancel):
            while not cancel.is_set():
                progress("working", -1)
                time.sleep(0.01)
            raise Cancelled("cancelled")

        self.win.start_task(slow_job, lambda r: None, "Testing")
        self.assertTrue(wait_for(lambda: self.win.cancel_btn.isEnabled()))
        QTest.mouseClick(self.win.cancel_btn, Qt.MouseButton.LeftButton)
        self.assertTrue(wait_for(lambda: not self.win.tasks))
        self.assertIn("Cancelled", self.win.statusBar().currentMessage())
        self.assertTrue(self.win.rank_btn.isEnabled())
        self.assertFalse(self.win.cancel_btn.isEnabled())

    def test_window_shows_the_current_version_and_idle_progress_row(self):
        from epss_desk import __version__
        self.assertEqual(__version__, "1.2.0")
        self.assertIn("1.2.0", self.win.windowTitle())
        self.assertTrue(self.win.progress_bar.isVisible())
        self.assertEqual(self.win.progress_bar.format(), "Ready")
        self.assertFalse(self.win.cancel_btn.isEnabled())

    def test_tools_menu_opens_settings_and_log(self):
        labels = [a.text() for m in self.win.menuBar().actions() for a in m.menu().actions() if m.menu()]
        self.assertTrue(any("settings file" in t for t in labels))
        self.assertTrue(any("log file" in t for t in labels))

    def test_progress_bar_follows_reported_fraction(self):
        self.win._on_progress("halfway", 0.5)
        self.assertEqual(self.win.progress_bar.maximum(), 1000)
        self.assertEqual(self.win.progress_bar.value(), 500)
        self.win._on_progress("unknown amount", -1)
        self.assertEqual(self.win.progress_bar.maximum(), 0)

    def test_failed_job_shows_the_error_instead_of_crashing(self):
        def broken(progress, cancel):
            raise RuntimeError("boom")

        with mock.patch("epss_desk.gui.main_window.QMessageBox.warning") as warn:
            self.win.start_task(broken, lambda r: None, "Testing")
            self.assertTrue(wait_for(lambda: not self.win.tasks))
        warn.assert_called_once()
        self.assertIn("boom", warn.call_args.args[2])


@unittest.skipUnless(HAS_QT, "PySide6 is not installed")
class ThemeReadability(unittest.TestCase):
    """Regression test for the white-on-pale-row bug in dark Windows mode."""

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyle("Fusion")

    def _palette(self, dark: bool) -> QPalette:
        p = QPalette()
        base = QColor(30, 30, 30) if dark else QColor(255, 255, 255)
        text = QColor(240, 240, 240) if dark else QColor(20, 20, 20)
        p.setColor(QPalette.ColorRole.Window, base)
        p.setColor(QPalette.ColorRole.Base, base)
        p.setColor(QPalette.ColorRole.Text, text)
        p.setColor(QPalette.ColorRole.WindowText, text)
        return p

    def _check_theme(self, dark: bool) -> None:
        self.app.setPalette(self._palette(dark))
        data = temp_dir()
        make_engine(data).enrich(SEEDED)
        win = MainWindow(str(data))
        win.show()
        try:
            win.records = make_engine(data).enrich(SEEDED, offline=True).records
            win.apply_filters()
            self.app.processEvents()
            tinted = 0
            for row in range(win.table.rowCount()):
                for col in range(win.table.columnCount()):
                    item = win.table.item(row, col)
                    # Text must come from the theme: no hard-coded foreground colour on tinted rows.
                    self.assertIsNone(item.data(Qt.ItemDataRole.ForegroundRole),
                                      f"row {row} column {col} has a fixed text colour")
                    bg = item.background().color()
                    if item.background().style() != Qt.BrushStyle.NoBrush:
                        tinted += 1
                        self.assertLess(bg.alpha(), 255, "tints must be translucent so theme text shows through")
            self.assertGreater(tinted, 0)
        finally:
            win.close()
            self.app.setPalette(QPalette())

    def test_rows_readable_in_dark_mode(self):
        self._check_theme(dark=True)

    def test_rows_readable_in_light_mode(self):
        self._check_theme(dark=False)


if __name__ == "__main__":
    unittest.main()
