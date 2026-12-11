# Windows build and release guide

Build on Windows with Python 3.12 and use the same architecture as the intended target (normally x64). The packaged application includes its Python runtime and dependencies. A build on one Windows machine is not, by itself, proof of compatibility across all Windows 10/11 versions.

## Prepare the build environment

Run PowerShell from the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
```

If `.venv` already exists, use its interpreter rather than replacing that environment.

## Build and test onedir first

Choose a new release ID for each build so existing output is not overwritten:

```powershell
$releaseId = Get-Date -Format "yyyyMMdd-HHmmss"
$distRoot = ".\dist\ShadowTect-$releaseId"
$workRoot = ".\build\ShadowTect-$releaseId"
$env:SHADOWTECT_ONEFILE = "0"
.\.venv\Scripts\pyinstaller.exe --noconfirm --distpath "$distRoot\onedir" --workpath "$workRoot\onedir" .\ShadowTect.spec
if ($LASTEXITCODE -ne 0) { throw "The onedir build failed." }
```

Run `"$distRoot\onedir\ShadowTect\ShadowTect.exe"` and check login/registration, the dashboard, database-backed views, report generation/preview, logging, and the settings UI. Use a disposable Windows account or isolated `%LOCALAPPDATA%` path when verifying first-run behavior. Do not run scans against systems without permission.

## Build onefile after onedir passes

In the same PowerShell session, with `$releaseId`, `$distRoot`, and `$workRoot` still set:

```powershell
$env:SHADOWTECT_ONEFILE = "1"
.\.venv\Scripts\pyinstaller.exe --noconfirm --distpath "$distRoot\onefile" --workpath "$workRoot\onefile" .\ShadowTect.spec
if ($LASTEXITCODE -ne 0) { throw "The onefile build failed." }
Remove-Item Env:SHADOWTECT_ONEFILE
```

The standalone executable is `"$distRoot\onefile\ShadowTect.exe"`. Distribute the onefile executable separately via a GitHub Release. Keep the onedir folder available for troubleshooting; do not copy source databases, logs, reports, `.env` files, or development configuration into a release.

The spec includes the application icon, stylesheet, existing GUI icons, and SQL schema. PyInstaller's PyQt6 and matplotlib hooks collect their required runtime modules, Qt platform plugin, and matplotlib data. User databases and generated data stay outside the executable in `%LOCALAPPDATA%\ShadowTect`.
