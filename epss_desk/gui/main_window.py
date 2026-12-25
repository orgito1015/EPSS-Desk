"""The EPSS Desk window: input, ranked table, CVE details with charts, decision log."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QDate, Qt
from PySide6.QtGui import QAction, QColor
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDateEdit, QDialog, QFileDialog, QGroupBox, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QListWidget, QMainWindow, QMessageBox, QPlainTextEdit,
    QProgressBar, QPushButton, QSplitter, QTabWidget, QTableWidget, QTableWidgetItem,
    QTextBrowser, QVBoxLayout, QWidget,
)

from .. import __version__
from ..core import reports
from ..core.cache import Cache
from ..core.engine import Change, sort_key
from ..core.importers import collect
from ..core.models import PRIORITY_LABELS, CveRecord
from ..core.tickets import to_tickets_csv
from . import jobs
from .charts import DistributionChart, HistoryChart
from .worker import Task

# Semi-transparent tints (R, G, B, alpha): they take on the theme's background, so the text
# colour from the theme stays readable in both light and dark Windows modes.
ROW_COLORS = {1: (220, 38, 38, 90), 2: (234, 120, 20, 80), 3: (234, 179, 8, 70), 4: (37, 99, 235, 70), 5: None}
FLAG_COLOR = (234, 179, 8, 90)
COLUMNS = ["Priority", "CVE", "EPSS", "Percentile", "CVSS", "CVSS source", "KEV", "Public exploits", "Reason"]
PROGRESS_STEPS = 1000


class SortItem(QTableWidgetItem):
    """Table cell that sorts by a hidden key rather than by its display text."""

    def __init__(self, text: str, key):
        super().__init__(text)
        self.setData(Qt.ItemDataRole.UserRole, key)

    def __lt__(self, other):
        return self.data(Qt.ItemDataRole.UserRole) < other.data(Qt.ItemDataRole.UserRole)


class ChangesDialog(QDialog):
    def __init__(self, title: str, changes: list[Change], warnings: list[str], parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(900, 500)
        layout = QVBoxLayout(self)
        table = QTableWidget(len(changes), 5)
        table.setObjectName("changesTable")
        table.setHorizontalHeaderLabels(["CVE", "Before", "After", "Direction", "Why"])
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        for r, c in enumerate(changes):
            values = [c.cve, "-" if c.before is None else str(c.before), "-" if c.after is None else str(c.after),
                      c.direction, "; ".join(c.reasons)]
            for col, value in enumerate(values):
                table.setItem(r, col, QTableWidgetItem(value))
        layout.addWidget(table)
        if not changes:
            layout.addWidget(QLabel("No changes between the two sets."))
        if warnings:
            notes = QPlainTextEdit("\n".join(dict.fromkeys(warnings)))
            notes.setReadOnly(True)
            notes.setMaximumHeight(90)
            layout.addWidget(notes)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        layout.addWidget(close, alignment=Qt.AlignmentFlag.AlignRight)


class MainWindow(QMainWindow):
    def __init__(self, data_dir: Optional[str] = None):
        super().__init__()
        self.data_dir = str(data_dir) if data_dir else None
        self.records: list[CveRecord] = []
        self.visible: list[CveRecord] = []
        self.seen: dict[str, list[str]] = {}
        self.files: list[str] = []
        self.current: Optional[CveRecord] = None
        self.tasks: list[Task] = []
        self.decision_items: list[dict] = []
        self.setWindowTitle(f"EPSS Desk {__version__}")
        self.resize(1400, 860)
        self._build_ui()
        self._build_menus()
        self._name_widgets()
        Cache(self.data_dir).close()  # create the cache folder and schema on first start
        self.statusBar().showMessage("Ready. Paste CVE ids or open a report, then press Rank.")
        self._set_busy(False)
        self.detail_view.setHtml(
            "<h3>Start here</h3>"
            "<ol><li>Paste CVE ids, or add report files, on the left.</li>"
            "<li>Press <b>Rank</b>. The first run downloads scores and can take a few minutes.</li>"
            "<li>Click a row to see why it has its priority. Use <b>Update feeds</b> (Tools menu) for the newest data.</li></ol>"
            "<p>Priority 1 means fix now. Priority 5 means no action needed on current evidence.</p>")

    _ACCESSIBLE_NAMES = {
        "input": "CVE ids or report text", "rankButton": "Rank", "updateButton": "Update feeds",
        "resultsTable": "Ranked CVEs", "kevOnly": "Only CISA KEV entries", "maxPriority": "Maximum priority shown",
        "search": "Search ranked CVEs", "notes": "Notes and warnings", "tabs": "CVE details",
        "detail": "Why this priority", "decisionNote": "Decision note", "acceptButton": "Accept risk",
        "postponeButton": "Postpone review", "fixButton": "Mark as fixed", "historyButton": "Show EPSS history",
        "checkDecisions": "Check decision log", "decisionTable": "Decision log", "progressBar": "Task progress",
        "cancelButton": "Cancel task",
    }

    def _name_widgets(self) -> None:
        """Screen readers announce these names. Labels alone are not enough for some controls."""
        for widget in self.findChildren(QWidget):
            name = widget.objectName()
            if name in self._ACCESSIBLE_NAMES:
                widget.setAccessibleName(self._ACCESSIBLE_NAMES[name])

    # --- layout -------------------------------------------------------------

    def _build_ui(self) -> None:
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._input_panel())
        right = QSplitter(Qt.Orientation.Vertical)
        right.addWidget(self._results_panel())
        right.addWidget(self._details_tabs())
        right.setSizes([420, 380])
        splitter.addWidget(right)
        splitter.setSizes([340, 1060])
        self.setCentralWidget(splitter)

    def _input_panel(self) -> QWidget:
        box = QWidget()
        lay = QVBoxLayout(box)
        lay.addWidget(QLabel("Paste CVE ids, or any report text"))
        self.input = QPlainTextEdit()
        self.input.setObjectName("input")
        self.input.setPlaceholderText("CVE-2021-44228\nCVE-2023-4863 ...")
        lay.addWidget(self.input, 2)

        file_row = QHBoxLayout()
        add_files = QPushButton("Add report files…")
        add_files.clicked.connect(self.pick_files)
        clear_files = QPushButton("Clear files")
        clear_files.clicked.connect(self.clear_files)
        file_row.addWidget(add_files)
        file_row.addWidget(clear_files)
        lay.addLayout(file_row)
        self.file_list = QListWidget()
        self.file_list.setMaximumHeight(90)
        lay.addWidget(self.file_list)

        options = QGroupBox("Options")
        opt = QVBoxLayout(options)
        self.replay_check = QCheckBox("Replay EPSS and KEV to a date")
        self.as_of = QDateEdit(QDate.currentDate())
        self.as_of.setCalendarPopup(True)
        self.as_of.setDisplayFormat("yyyy-MM-dd")
        self.as_of.setEnabled(False)
        self.replay_check.toggled.connect(self.as_of.setEnabled)
        row = QHBoxLayout()
        row.addWidget(self.replay_check)
        row.addWidget(self.as_of)
        opt.addLayout(row)
        self.offline_check = QCheckBox("Offline: use cached data only")
        self.refresh_check = QCheckBox("Re-fetch CVSS records (NVD, then CVE.org)")
        opt.addWidget(self.offline_check)
        opt.addWidget(self.refresh_check)
        lay.addWidget(options)

        self.rank_btn = QPushButton("Rank")
        self.rank_btn.setObjectName("rankButton")
        self.rank_btn.setDefault(True)
        self.rank_btn.clicked.connect(self.on_rank)
        self.update_btn = QPushButton("Update feeds (EPSS daily file, KEV)")
        self.update_btn.setObjectName("updateButton")
        self.update_btn.clicked.connect(self.on_update)
        lay.addWidget(self.rank_btn)
        lay.addWidget(self.update_btn)
        lay.addStretch(1)
        return box

    def _results_panel(self) -> QWidget:
        box = QWidget()
        lay = QVBoxLayout(box)
        bar = QHBoxLayout()
        self.max_pri = QComboBox()
        self.max_pri.setObjectName("maxPriority")
        for p in range(5, 0, -1):
            self.max_pri.addItem(f"Priority {p} or higher" if p < 5 else "All priorities", p)
        self.max_pri.currentIndexChanged.connect(self.apply_filters)
        self.kev_only = QCheckBox("KEV only")
        self.kev_only.setObjectName("kevOnly")
        self.kev_only.toggled.connect(self.apply_filters)
        self.search = QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Filter by CVE, reason or description")
        self.search.textChanged.connect(self.apply_filters)
        self.summary = QLabel("")
        export = QPushButton("Export visible…")
        export.clicked.connect(self.on_export)
        changes_dates = QPushButton("Changes between dates…")
        changes_dates.clicked.connect(self.on_changes_dates)
        changes_scans = QPushButton("Compare two scans…")
        changes_scans.clicked.connect(self.on_changes_scans)
        for w in (self.max_pri, self.kev_only, self.search):
            bar.addWidget(w)
        bar.addWidget(self.summary, 1)
        for w in (changes_dates, changes_scans, export):
            bar.addWidget(w)
        lay.addLayout(bar)

        # progress row: hidden when idle, shown while a job runs
        progress_row = QHBoxLayout()
        self.progress_bar = QProgressBar()
        self.progress_bar.setObjectName("progressBar")
        self.progress_bar.setTextVisible(True)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setObjectName("cancelButton")
        self.cancel_btn.clicked.connect(self.on_cancel)
        progress_row.addWidget(self.progress_bar, 1)
        progress_row.addWidget(self.cancel_btn)
        lay.addLayout(progress_row)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setObjectName("resultsTable")
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemSelectionChanged.connect(self.on_select)
        lay.addWidget(self.table, 1)

        self.notes = QPlainTextEdit()
        self.notes.setObjectName("notes")
        self.notes.setReadOnly(True)
        self.notes.setMaximumHeight(70)
        self.notes.setPlaceholderText("Notes from the last run appear here (missing data, offline mode, skipped values)")
        lay.addWidget(self.notes)
        return box

    def _details_tabs(self) -> QTabWidget:
        self.tabs = QTabWidget()
        self.tabs.setObjectName("tabs")
        # Details
        details = QWidget()
        dl = QVBoxLayout(details)
        self.detail_view = QTextBrowser()
        self.detail_view.setObjectName("detail")
        self.detail_view.setOpenExternalLinks(False)
        dl.addWidget(self.detail_view, 1)
        row = QHBoxLayout()
        self.decision_note = QLineEdit()
        self.decision_note.setObjectName("decisionNote")
        self.decision_note.setPlaceholderText("Note for the decision (optional)")
        self.until = QDateEdit(QDate.currentDate().addDays(30))
        self.until.setCalendarPopup(True)
        self.until.setDisplayFormat("yyyy-MM-dd")
        self.until.setToolTip("Review date, used by Postpone")
        self.decision_buttons: list[QPushButton] = []
        for label, status, name in (("Accept risk", "accept", "acceptButton"),
                                    ("Postpone", "postpone", "postponeButton"),
                                    ("Mark fixed", "fix", "fixButton")):
            btn = QPushButton(label)
            btn.setObjectName(name)
            btn.clicked.connect(lambda _=False, s=status: self.on_decide(s))
            self.decision_buttons.append(btn)
            row.addWidget(btn)
        row.addWidget(self.decision_note, 1)
        row.addWidget(QLabel("Review on"))
        row.addWidget(self.until)
        dl.addLayout(row)
        self.tabs.addTab(details, "Details")

        # History
        history = QWidget()
        hl = QVBoxLayout(history)
        self.history_chart = HistoryChart()
        hl.addWidget(self.history_chart, 1)
        hbtn = QPushButton("Load 30-day history (uses network unless Offline is ticked)")
        hbtn.setObjectName("historyButton")
        hbtn.clicked.connect(self.on_history)
        hl.addWidget(hbtn)
        self.tabs.addTab(history, "30-day history")

        # Distribution
        dist = QWidget()
        dl2 = QVBoxLayout(dist)
        self.dist_chart = DistributionChart()
        dl2.addWidget(self.dist_chart, 1)
        self.dist_note = QLabel("")
        dl2.addWidget(self.dist_note)
        self.tabs.addTab(dist, "Distribution")

        # Decisions
        dec = QWidget()
        dcl = QVBoxLayout(dec)
        top = QHBoxLayout()
        refresh = QPushButton("Check decisions against current evidence")
        refresh.setObjectName("checkDecisions")
        refresh.clicked.connect(self.on_decisions)
        self.flagged_only = QCheckBox("Flagged only")
        self.flagged_only.toggled.connect(self.populate_decisions)
        top.addWidget(refresh)
        top.addWidget(self.flagged_only)
        top.addStretch(1)
        dcl.addLayout(top)
        self.dec_table = QTableWidget(0, 6)
        self.dec_table.setObjectName("decisionTable")
        self.dec_table.setHorizontalHeaderLabels(["Flag", "CVE", "Decision", "Priority then → now", "Changed since decision", "Note"])
        self.dec_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dec_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        dcl.addWidget(self.dec_table, 1)
        self.tabs.addTab(dec, "Decision log")
        self.tabs.currentChanged.connect(self.on_tab_changed)
        return self.tabs

    def _build_menus(self) -> None:
        file_menu = self.menuBar().addMenu("&File")
        for text, slot in (("Open report files…", self.pick_files), ("Export visible…", self.on_export)):
            act = QAction(text, self)
            act.triggered.connect(slot)
            file_menu.addAction(act)
        file_menu.addSeparator()
        quit_act = QAction("Quit", self)
        quit_act.triggered.connect(self.close)
        file_menu.addAction(quit_act)
        tools = self.menuBar().addMenu("&Tools")
        for text, slot in (
            ("Update feeds", self.on_update),
            ("Changes between dates…", self.on_changes_dates),
            ("Compare two scans…", self.on_changes_scans),
            ("Check decision log", self.on_decisions),
            ("Back-test priority rules…", self.on_validate),
        ):
            act = QAction(text, self)
            act.triggered.connect(slot)
            tools.addAction(act)
        tools.addSeparator()
        for text, slot in (("Open settings file (config.json)…", self.open_settings),
                           ("Open log file…", self.open_log)):
            act = QAction(text, self)
            act.triggered.connect(slot)
            tools.addAction(act)
        helpm = self.menuBar().addMenu("&Help")
        about = QAction("About", self)
        about.triggered.connect(lambda: QMessageBox.about(
            self, "About EPSS Desk",
            f"EPSS Desk {__version__}\n\nRanks vulnerabilities by EPSS, CISA KEV and CVSS. "
            "It does not scan, exploit or patch anything. A priority is guidance only."))
        helpm.addAction(about)

    def _folder(self) -> Path:
        from ..core.cache import default_data_dir
        return Path(self.data_dir) if self.data_dir else default_data_dir()

    def open_settings(self) -> None:
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices
        from ..core.config import ConfigError, load_settings
        try:
            load_settings(self._folder())  # writes config.json with defaults if it is missing
        except ConfigError as exc:
            QMessageBox.warning(self, "EPSS Desk", f"config.json has a problem:\n{exc}")
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._folder() / "config.json")))
        self.statusBar().showMessage("Edit config.json and restart EPSS Desk to apply changes.")

    def open_log(self) -> None:
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices
        path = self._folder() / "epss-desk.log"
        if not path.exists():
            self.statusBar().showMessage("No log yet. It is created on the first run that does some work.")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    # --- background work ----------------------------------------------------

    def _update_decision_buttons(self) -> None:
        enabled = self.current is not None and not self.tasks
        for btn in self.decision_buttons:
            btn.setEnabled(enabled)

    def _set_busy(self, busy: bool) -> None:
        self.rank_btn.setEnabled(not busy)
        self.update_btn.setEnabled(not busy)
        self._update_decision_buttons()
        # The progress row stays visible so the user can see it; it reads "Ready" when idle.
        self.cancel_btn.setEnabled(busy)
        if busy:
            self.progress_bar.setFormat("Working…")
            self.progress_bar.setRange(0, 0)  # busy until the first progress report arrives
        else:
            self.progress_bar.setRange(0, 1)
            self.progress_bar.setValue(0)
            self.progress_bar.setFormat("Ready")

    def start_task(self, fn, on_done, label: str) -> None:
        self.statusBar().showMessage(label + "…")
        task = Task(fn)
        task.progress.connect(self._on_progress)
        task.done.connect(lambda result: self._finish(task, on_done, result))
        task.failed.connect(lambda msg: self._fail(task, msg))
        task.cancelled.connect(lambda: self._cancelled(task))
        self.tasks.append(task)
        self._set_busy(True)
        task.start()

    def _on_progress(self, message: str, fraction: float) -> None:
        self.statusBar().showMessage(message)
        if fraction < 0:
            self.progress_bar.setRange(0, 0)
            self.progress_bar.setFormat("Working…")
        else:
            self.progress_bar.setRange(0, PROGRESS_STEPS)
            self.progress_bar.setValue(int(fraction * PROGRESS_STEPS))
            self.progress_bar.setFormat(f"{int(fraction * 100)}%")

    def on_cancel(self) -> None:
        for task in list(self.tasks):
            task.cancel()
        self.cancel_btn.setEnabled(False)
        self.statusBar().showMessage("Cancelling…")

    def _finish(self, task: Task, on_done, result) -> None:
        self._release(task)
        on_done(result)

    def _cancelled(self, task: Task) -> None:
        self._release(task)
        self.statusBar().showMessage("Cancelled. Data fetched so far is kept in the cache.")

    def _fail(self, task: Task, message: str) -> None:
        self._release(task)
        self.statusBar().showMessage("Error: " + message)
        QMessageBox.warning(self, "EPSS Desk", message)

    def _release(self, task: Task) -> None:
        if task in self.tasks:
            self.tasks.remove(task)
        if not self.tasks:
            self._set_busy(False)

    def closeEvent(self, event):
        for task in list(self.tasks):
            task.cancel()
            task.wait(10000)
        super().closeEvent(event)

    # --- input --------------------------------------------------------------

    def pick_files(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Choose reports", "",
            "Reports (*.txt *.csv *.tsv *.json *.jsonl *.xml *.nessus *.nmap *.gnmap *.cdx.json *.log);;All files (*)")
        for p in paths:
            if p not in self.files:
                self.files.append(p)
                self.file_list.addItem(p)

    def clear_files(self) -> None:
        self.files.clear()
        self.file_list.clear()

    def on_rank(self) -> None:
        text = self.input.toPlainText()
        if not text.strip() and not self.files:
            self.statusBar().showMessage("Paste CVE ids or add a report file first.")
            return
        try:
            cves_map, warnings = collect(list(self.files), [text] if text.strip() else [])
        except Exception as exc:  # unsupported or unsafe input is reported, not crashed on
            QMessageBox.warning(self, "EPSS Desk", f"Could not read the input: {exc}")
            return
        if not cves_map:
            self.notes.setPlainText("\n".join(warnings) or "No CVE identifiers found.")
            self.statusBar().showMessage("No CVE identifiers found.")
            return
        as_of = self.as_of.date().toString("yyyy-MM-dd") if self.replay_check.isChecked() else None
        offline = self.offline_check.isChecked()
        refresh = self.refresh_check.isChecked()
        cves = list(cves_map)
        self.seen = cves_map

        def job(progress, cancel):
            return jobs.job_rank(self.data_dir, cves, cves_map, as_of, offline, refresh, progress, cancel)

        def done(result):
            self.records = result["records"]
            self.notes.setPlainText("\n".join(dict.fromkeys(warnings + result["warnings"])))
            self.apply_filters()
            self.statusBar().showMessage(f"Ranked {len(self.records)} CVE(s).")

        self.start_task(job, done, "Ranking")

    def on_validate(self) -> None:
        def done(report):
            from ..core.validate import to_markdown
            self.notes.setPlainText(to_markdown(report))
            self.statusBar().showMessage("Back-test finished. The result is in the Notes box.")

        self.start_task(lambda progress, cancel: jobs.job_validate(self.data_dir, progress, cancel),
                        done, "Back-testing the priority rules")

    def on_update(self) -> None:
        def done(status):
            lines = [f"{k}: {v}" for k, v in status.items()]
            self.notes.setPlainText("\n".join(lines))
            self.statusBar().showMessage("Feeds: " + "; ".join(lines))

        self.start_task(lambda progress, cancel: jobs.job_update(self.data_dir, progress, cancel),
                        done, "Updating feeds")

    # --- results ------------------------------------------------------------

    def apply_filters(self) -> None:
        limit = self.max_pri.currentData() or 5
        needle = self.search.text().strip().lower()
        out = []
        for r in sorted(self.records, key=sort_key):
            if r.priority > limit:
                continue
            if self.kev_only.isChecked() and not r.kev:
                continue
            if needle and needle not in f"{r.cve} {r.reason} {r.description or ''}".lower():
                continue
            out.append(r)
        self.visible = out
        self.populate_table()
        kev = sum(1 for r in self.records if r.kev)
        prov = sum(1 for r in self.records if r.provisional)
        self.summary.setText(f"{len(self.visible)} shown of {len(self.records)} · KEV {kev} · provisional {prov}")

    def populate_table(self) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(self.visible))
        for row, r in enumerate(self.visible):
            color = ROW_COLORS.get(r.priority)
            values = [
                (str(r.priority) + ("?" if r.provisional else ""), r.priority),
                (r.cve, r.cve),
                ("unknown" if r.epss is None else f"{r.epss:.4f}", -1 if r.epss is None else r.epss),
                ("unknown" if r.percentile is None else f"{r.percentile * 100:.1f}", -1 if r.percentile is None else r.percentile),
                ("unknown" if r.cvss is None else f"{r.cvss:.1f}", -1 if r.cvss is None else r.cvss),
                (r.cvss_source or "", r.cvss_source or ""),
                ("yes" if r.kev else "no", int(r.kev)),
                (str(r.exploit_count) if r.exploit_count else "none", r.exploit_count),
                (r.reason, r.reason),
            ]
            for col, (text, key) in enumerate(values):
                item = SortItem(text, key)
                if color:
                    item.setBackground(QColor(*color))
                self.table.setItem(row, col, item)
        self.table.setSortingEnabled(True)
        self.table.sortItems(0, Qt.SortOrder.AscendingOrder)
        if self.visible:
            self.table.selectRow(0)
        else:
            self.current = None
            self.detail_view.setHtml("<p>No CVE selected.</p>")
        self._update_decision_buttons()

    def _selected_record(self) -> Optional[CveRecord]:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows:
            return None
        cve_item = self.table.item(rows[0].row(), 1)
        if cve_item is None:
            return None
        cve = cve_item.text()
        return next((r for r in self.visible if r.cve == cve), None)

    def on_select(self) -> None:
        rec = self._selected_record()
        if rec is None:
            return
        self.current = rec
        self._update_decision_buttons()
        self.render_details(rec)
        self.on_tab_changed(self.tabs.currentIndex())

    def render_details(self, r: CveRecord) -> None:
        e = html.escape
        if r.epss is None:
            epss = "unknown"
        elif r.percentile is not None:
            epss = f"{r.epss:.4f} (percentile {r.percentile * 100:.1f})"
        else:
            epss = f"{r.epss:.4f}"
        cvss = "unknown" if r.cvss is None else f"{r.cvss:.1f} {r.cvss_version or ''} from {r.cvss_source or 'unknown source'}"
        kev = "not listed" if not r.kev else f"listed{' on ' + r.kev_date_added if r.kev_date_added else ''}; due {r.kev_due_date or 'n/a'}; ransomware use: {r.kev_ransomware or 'unknown'}"
        provisional = "<p><b>Provisional:</b> missing data could change this priority.</p>" if r.provisional else ""
        warnings = "".join(f"<li>{e(w)}</li>" for w in r.warnings)
        self.detail_view.setHtml(f"""
<h2>{e(r.cve)} &nbsp; <span>Priority {r.priority}: {e(r.label)}</span></h2>
<p><b>Why:</b> {e(r.reason)}</p>{provisional}
<table cellspacing="4">
<tr><td><b>EPSS</b></td><td>{e(epss)}{' on ' + e(r.epss_date) if r.epss_date else ''}</td></tr>
<tr><td><b>CVSS</b></td><td>{e(cvss)}</td></tr>
<tr><td><b>CVSS vector</b></td><td><code>{e(r.cvss_vector or 'n/a')}</code></td></tr>
<tr><td><b>CISA KEV</b></td><td>{e(kev)}</td></tr>
<tr><td><b>Published</b></td><td>{e(r.published or 'unknown')}</td></tr>
<tr><td><b>Seen in</b></td><td>{e('; '.join(r.seen_in) or 'n/a')}</td></tr>
</table>
<h3>Description</h3><p>{e(r.description or 'No description cached. Run again while online.')}</p>
{('<h3>Notes</h3><ul>' + warnings + '</ul>') if warnings else ''}
""")

    def on_tab_changed(self, index: int) -> None:
        if self.current is None:
            return
        name = self.tabs.tabText(index)
        if name == "Distribution":
            self.on_distribution()
        elif name == "Decision log":
            self.populate_decisions()

    def on_history(self) -> None:
        rec = self.current
        if rec is None:
            return
        offline = self.offline_check.isChecked()

        def done(result):
            self.history_chart.set_data(result["series"])
            if result["warnings"]:
                self.statusBar().showMessage(result["warnings"][-1])

        self.start_task(lambda progress, cancel: jobs.job_history(self.data_dir, rec.cve, offline, progress, cancel),
                        done, "Loading history")

    def on_distribution(self) -> None:
        rec = self.current
        cve = rec.cve if rec else None

        def done(data):
            if not data.get("available"):
                self.dist_note.setText(data.get("reason", ""))
                self.dist_chart.set_data([], None, "")
                return
            marker = None
            label = ""
            if rec is not None and rec.epss is not None:
                marker = rec.epss
                label = f"{rec.cve}: {rec.epss:.4f}"
            self.dist_chart.set_data(data["counts"], marker, label)
            self.dist_note.setText(f"EPSS daily file {data['date']}, {data['total']} CVEs")

        self.start_task(lambda progress, cancel: jobs.job_distribution(self.data_dir, cve, progress, cancel),
                        done, "Building distribution")

    def on_decide(self, status: str) -> None:
        rec = self.current
        if rec is None:
            return
        until = self.until.date().toString("yyyy-MM-dd") if status == "postpone" else None
        note = self.decision_note.text().strip()
        offline = self.offline_check.isChecked()

        def done(row):
            self.statusBar().showMessage(f"Recorded {status} for {row['cve']} at priority {row['snap_priority']}")
            self.decision_note.clear()

        self.start_task(lambda progress, cancel: jobs.job_decide(
            self.data_dir, rec.cve, status, note, until, offline, progress, cancel),
            done, "Saving decision")

    def on_decisions(self) -> None:
        offline = self.offline_check.isChecked()

        def done(result):
            self.decision_items = result["items"]
            self.populate_decisions()
            flagged = sum(1 for i in self.decision_items if i["flagged"])
            self.statusBar().showMessage(f"{len(self.decision_items)} decision(s), {flagged} flagged")

        self.start_task(lambda progress, cancel: jobs.job_decisions(self.data_dir, offline, progress, cancel),
                        done, "Checking decisions")

    def populate_decisions(self) -> None:
        items = [i for i in self.decision_items if i["flagged"]] if self.flagged_only.isChecked() else self.decision_items
        self.dec_table.setRowCount(len(items))
        for row, i in enumerate(items):
            vals = ["FLAGGED" if i["flagged"] else "", i["cve"], i["status"],
                    f"{i['priority_then']} → {i['priority_now']}", "; ".join(i["flags"]), i["note"]]
            for col, v in enumerate(vals):
                cell = QTableWidgetItem(str(v))
                if i["flagged"]:
                    cell.setBackground(QColor(*FLAG_COLOR))
                self.dec_table.setItem(row, col, cell)

    def on_export(self) -> None:
        if not self.visible:
            self.statusBar().showMessage("Nothing to export yet.")
            return
        path, flt = QFileDialog.getSaveFileName(
            self, "Export", "epss_desk_report.html",
            "HTML report (*.html);;CSV (*.csv);;Tickets for Jira or GitLab (*.tickets.csv);;JSON (*.json);;SARIF (*.sarif)")
        if not path:
            return
        ext = Path(path).suffix.lower()
        if path.lower().endswith(".tickets.csv"):
            ext = ".tickets.csv"
        elif ext not in (".html", ".csv", ".json", ".sarif"):
            ext = (".html" if "HTML" in flt else ".tickets.csv" if "Tickets" in flt else ".csv" if "CSV" in flt
                   else ".sarif" if "SARIF" in flt else ".json")
            path += ext
        warnings = self.notes.toPlainText().splitlines()
        if ext == ".tickets.csv":
            text = to_tickets_csv(self.visible)
        elif ext == ".csv":
            text = reports.to_csv(self.visible)
        elif ext == ".json":
            text = reports.to_json(self.visible, warnings)
        elif ext == ".sarif":
            text = reports.to_sarif(self.visible, warnings)
        else:
            text = reports.to_html(self.visible, warnings)
        Path(path).write_text(text, encoding="utf-8", newline="")
        self.statusBar().showMessage(f"Exported {len(self.visible)} row(s) to {path}")

    # --- changes ------------------------------------------------------------

    def _current_cves(self) -> list[str]:
        return list(self.seen) or [r.cve for r in self.records]

    def on_changes_dates(self) -> None:
        cves = self._current_cves()
        if not cves:
            self.statusBar().showMessage("Rank a report first; changes are computed for its CVEs.")
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Changes between two dates")
        lay = QVBoxLayout(dlg)
        lay.addWidget(QLabel(f"Compare EPSS and KEV for the {len(cves)} CVE(s) in the current report."))
        row = QHBoxLayout()
        d1 = QDateEdit(QDate.currentDate().addDays(-30))
        d2 = QDateEdit(QDate.currentDate())
        for d in (d1, d2):
            d.setCalendarPopup(True)
            d.setDisplayFormat("yyyy-MM-dd")
        row.addWidget(QLabel("From"))
        row.addWidget(d1)
        row.addWidget(QLabel("To"))
        row.addWidget(d2)
        lay.addLayout(row)
        buttons = QHBoxLayout()
        ok = QPushButton("Compare")
        cancel = QPushButton("Cancel")
        ok.clicked.connect(dlg.accept)
        cancel.clicked.connect(dlg.reject)
        buttons.addWidget(ok)
        buttons.addWidget(cancel)
        lay.addLayout(buttons)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        a, b = d1.date().toString("yyyy-MM-dd"), d2.date().toString("yyyy-MM-dd")
        if a > b:
            a, b = b, a
        offline = self.offline_check.isChecked()
        seen = dict(self.seen) if self.seen else {c: [] for c in cves}

        def done(result):
            ChangesDialog(f"Changes {a} → {b}", result["changes"], result["warnings"], self).exec()

        self.start_task(lambda progress, cancel: jobs.job_changes(
            self.data_dir, "dates", cves, seen, a, b, offline, progress, cancel),
            done, "Replaying dates")

    def on_changes_scans(self) -> None:
        first, _ = QFileDialog.getOpenFileName(self, "Earlier scan")
        if not first:
            return
        second, _ = QFileDialog.getOpenFileName(self, "Later scan")
        if not second:
            return
        offline = self.offline_check.isChecked()

        def done(result):
            ChangesDialog(f"Changes {Path(first).name} → {Path(second).name}", result["changes"],
                          result["warnings"], self).exec()

        self.start_task(lambda progress, cancel: jobs.job_changes(
            self.data_dir, "scans", [], {}, first, second, offline, progress, cancel),
            done, "Comparing scans")
