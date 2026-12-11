# ShadowTect

ShadowTect is a PyQt6 desktop application for security scanning and local result management. It uses SQLite for application data and Python HTTP/socket libraries for scanning; it does not start a local FastAPI or Uvicorn server.

## Run the standalone Windows application

Download and extract the release for Windows, then run `ShadowTect.exe`. Python and separately installed Python packages are not required. The first registered account in a new local database becomes the administrator; later registrations are regular users.

The application stores its database, logs, and reports under `%LOCALAPPDATA%\ShadowTect`. If a legacy `shadowtect.db` is beside the executable and no application-data database exists yet, the application copies it to that location and leaves the original in place.

## Run from source

Use Python 3.10 or later on Windows 10/11:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m shadowtect_gui.main
```

Alternatively, run `shadowtect.bat` from the project directory.

## Scan authorization

Only scan systems for which you have explicit authorization. Scanner actions can generate traffic against the selected target.

## Build

See [BUILD.md](./BUILD.md) for onedir testing, onefile packaging, and release validation.
