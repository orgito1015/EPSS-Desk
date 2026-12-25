# PyInstaller spec: builds dist\EPSS-Desk\EPSS-Desk.exe (a folder with the program and its files).
# Build with:  pyinstaller --noconfirm packaging\epss_desk.spec
# -*- mode: python ; coding: utf-8 -*-
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))

a = Analysis(
    [os.path.join(ROOT, "run_epss_desk.py")],
    pathex=[ROOT],
    binaries=[],
    datas=[(os.path.join(ROOT, "samples"), "samples")],
    hiddenimports=[],
    hookspath=[],
    excludes=["tkinter", "test", "unittest", "pygame"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="EPSS-Desk",
    console=True,  # keep the console so the command line and --version work
    disable_windowed_traceback=False,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="EPSS-Desk",
)
