"""Entry point for the packaged program (PyInstaller). Same as `python -m epss_desk`."""

import sys

from epss_desk.cli import main

if __name__ == "__main__":
    sys.exit(main())
