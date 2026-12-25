"""Small charts drawn with QPainter: 30-day EPSS history and the EPSS score distribution."""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen, QPainterPath
from PySide6.QtWidgets import QSizePolicy, QWidget

ACCENT = QColor("#1f6feb")
GRID = QColor("#d0d7de")
TEXT = QColor("#57606a")
MARK = QColor("#cf222e")
BAR = QColor("#8c959f")


class _Base(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(220)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def _frame(self) -> QRectF:
        return QRectF(56, 16, self.width() - 72, self.height() - 52)


class HistoryChart(_Base):
    """EPSS score by day. Values are on a 0 to 1 scale."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.points: list[tuple[str, float]] = []
        self.message = "No history loaded"

    def set_data(self, series: list[tuple[str, float, float]]) -> None:
        self.points = [(d, e) for d, e, _ in series]
        self.message = "" if self.points else "No EPSS history in the cache for this CVE"
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), self.palette().base())
        frame = self._frame()
        p.setPen(QPen(GRID, 1))
        p.drawRect(frame)
        if not self.points:
            p.setPen(TEXT)
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.message)
            return
        for frac in (0.0, 0.5, 1.0):
            y = frame.bottom() - frac * frame.height()
            p.setPen(QPen(GRID, 1, Qt.PenStyle.DotLine))
            p.drawLine(QPointF(frame.left(), y), QPointF(frame.right(), y))
            p.setPen(TEXT)
            p.drawText(QRectF(0, y - 9, 50, 18), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{frac:.1f}")
        n = len(self.points)
        step = frame.width() / max(n - 1, 1)
        path = QPainterPath()
        for i, (_, score) in enumerate(self.points):
            x = frame.left() + i * step if n > 1 else frame.center().x()
            y = frame.bottom() - max(0.0, min(score, 1.0)) * frame.height()
            if i == 0:
                path.moveTo(x, y)
            else:
                path.lineTo(x, y)
        p.setPen(QPen(ACCENT, 2))
        p.drawPath(path)
        p.setPen(TEXT)
        p.setFont(QFont(self.font().family(), 8))
        p.drawText(QRectF(frame.left(), frame.bottom() + 4, 120, 16), self.points[0][0])
        p.drawText(QRectF(frame.right() - 120, frame.bottom() + 4, 120, 16),
                   Qt.AlignmentFlag.AlignRight, self.points[-1][0])


class DistributionChart(_Base):
    """How the current EPSS file spreads across scores, with a marker for the selected CVE."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.counts: list[int] = []
        self.marker: float | None = None
        self.marker_label = ""
        self.message = "Select a CVE to see where it sits"

    def set_data(self, counts: list[int], marker: float | None, marker_label: str) -> None:
        self.counts = counts
        self.marker = marker
        self.marker_label = marker_label
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), self.palette().base())
        frame = self._frame()
        p.setPen(QPen(GRID, 1))
        p.drawRect(frame)
        if not self.counts or max(self.counts) == 0:
            p.setPen(TEXT)
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.message)
            return
        top = max(self.counts)
        n = len(self.counts)
        bw = frame.width() / n
        # log scale: most CVEs sit near zero, so a linear axis hides everything else
        top_log = math.log10(top + 1)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(BAR)
        for i, c in enumerate(self.counts):
            if c <= 0:
                continue
            h = frame.height() * math.log10(c + 1) / top_log
            p.drawRect(QRectF(frame.left() + i * bw + 0.5, frame.bottom() - h, bw - 1, h))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(TEXT)
        for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
            x = frame.left() + frac * frame.width()
            p.drawText(QRectF(x - 20, frame.bottom() + 4, 40, 16), Qt.AlignmentFlag.AlignCenter, f"{frac:.2f}")
        p.drawText(QRectF(frame.left(), frame.top() - 14, 300, 14), "Number of CVEs per score band (log scale)")
        if self.marker is not None:
            x = frame.left() + max(0.0, min(self.marker, 1.0)) * frame.width()
            p.setPen(QPen(MARK, 2))
            p.drawLine(QPointF(x, frame.top()), QPointF(x, frame.bottom()))
            p.drawText(QRectF(min(x + 4, frame.right() - 220), frame.top() + 2, 220, 16), self.marker_label)
