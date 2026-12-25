"""Runs a job on a worker thread and reports back to the window through signals.

Signals:
  progress(message, fraction)  fraction is 0..1, or -1 when the amount of work is unknown
  done(result)                 the job finished
  failed(message)              the job raised an error
  cancelled()                  the user cancelled the job

A job is called as fn(progress, cancel_event). It must pass cancel_event to its Engine.
"""

from __future__ import annotations

import threading
from typing import Callable, Optional

from PySide6.QtCore import QThread, Signal

from ..core.engine import Cancelled
from ..logsetup import get_logger

log = get_logger("gui")

JobFn = Callable[[Callable[[str, Optional[float]], None], threading.Event], object]


class Task(QThread):
    progress = Signal(str, float)
    done = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, fn: JobFn, parent=None):
        super().__init__(parent)
        self._fn = fn
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        self._cancel_event.set()

    def _emit_progress(self, message: str, fraction: Optional[float]) -> None:
        self.progress.emit(message, -1.0 if fraction is None else float(fraction))

    def run(self) -> None:
        try:
            result = self._fn(self._emit_progress, self._cancel_event)
        except Cancelled:
            log.info("job cancelled")
            self.cancelled.emit()
            return
        except Exception as exc:  # shown to the user, never silently dropped
            log.exception("job failed")
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        if self._cancel_event.is_set():
            # Finished just before the cancel was noticed. Work done so far is still cached.
            self.cancelled.emit()
            return
        self.done.emit(result)
