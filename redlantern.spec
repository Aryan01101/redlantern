# PyInstaller spec: one-file redlantern.exe with the probe YAML packs bundled.
# Build: uv run pyinstaller redlantern.spec --noconfirm   (or scripts\build_exe.ps1)
from pathlib import Path

root = Path(SPECPATH)

a = Analysis(
    [str(root / "src" / "redlantern" / "__main__.py")],
    pathex=[str(root / "src")],
    datas=[(str(root / "src" / "redlantern" / "probes" / "*.yaml"), "redlantern/probes")],
    hiddenimports=["redlantern.cli", "redlantern.probes", "redlantern.detectors", "redlantern.runner",
                   "redlantern.targets", "redlantern.report", "redlantern.config", "yaml", "httpx"],
    excludes=["tkinter", "unittest", "pytest", "pydoc"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="redlantern",
    console=True,
    upx=False,
    strip=False,
    debug=False,
)
