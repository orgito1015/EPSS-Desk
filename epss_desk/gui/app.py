"""Starts the window."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional


def run(data_dir: Optional[str] = None) -> int:
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print("The window needs PySide6: pip install PySide6", file=sys.stderr)
        return 1
    from ..core.cache import default_data_dir
    from ..core.config import ConfigError, load_settings
    from ..logsetup import setup_logging
    from .main_window import MainWindow

    folder = Path(data_dir) if data_dir else default_data_dir()
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("EPSS Desk")
    try:
        level = load_settings(folder)["logging"]["level"]
    except ConfigError as exc:
        from PySide6.QtWidgets import QMessageBox
        QMessageBox.critical(None, "EPSS Desk", f"config.json has a problem:\n{exc}\n\nFix the file or delete it to reset.")
        return 1
    setup_logging(folder, level, console=False)
    window = MainWindow(str(folder))
    window.show()
    return app.exec()
