import os
import shutil
import sys
from pathlib import Path


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def resource_root() -> Path:
    bundle_root = getattr(sys, "_MEIPASS", None)
    if bundle_root:
        return Path(bundle_root)
    return project_root()


def app_data_dir() -> Path:
    if not is_frozen():
        return project_root()

    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "ShadowTect"
    return Path.home() / "AppData" / "Local" / "ShadowTect"


def app_data_path(*parts: str) -> Path:
    return app_data_dir().joinpath(*parts)


def reports_dir(gui_reports: bool = False) -> Path:
    if is_frozen():
        return app_data_path("reports")
    if gui_reports:
        return project_root() / "shadowtect_gui" / "reports"
    return project_root() / "reports"


def database_path() -> Path:
    if not is_frozen():
        return project_root() / "shadowtect.db"

    data_dir = app_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    destination = data_dir / "shadowtect.db"
    legacy_database = Path(sys.executable).resolve().parent / "shadowtect.db"
    if not destination.exists() and legacy_database.is_file():
        shutil.copy2(legacy_database, destination)
    return destination
