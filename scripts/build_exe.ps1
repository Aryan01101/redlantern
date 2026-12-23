# Build dist\redlantern.exe (PyInstaller one-file) and smoke-test it.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\build_exe.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

uv run pyinstaller redlantern.spec --noconfirm
if ($LASTEXITCODE -ne 0) { throw "pyinstaller failed with exit code $LASTEXITCODE" }

$exe = Join-Path (Get-Location) "dist\redlantern.exe"
if (-not (Test-Path $exe)) { throw "build finished but $exe is missing" }

& $exe --version
if ($LASTEXITCODE -ne 0) { throw "smoke test failed: redlantern.exe --version" }
"{0} ({1:N1} MB)" -f $exe, ((Get-Item $exe).Length / 1MB)
