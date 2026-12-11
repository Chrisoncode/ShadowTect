import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.auth.auth_service import AuthService
from app.database.models import SQLiteScannerDB
from app.paths import database_path, reports_dir, resource_root
from app.scanner.report_generator import ReportGenerator
from shadowtect_gui.dialogs.login import LoginDialog


class PackagingPathTests(unittest.TestCase):
    def test_new_database_copies_legacy_file_without_replacing_existing_data(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            install_directory = root / "install"
            local_app_data = root / "local"
            install_directory.mkdir()
            legacy_database = install_directory / "shadowtect.db"
            legacy_database.write_bytes(b"legacy database contents")
            executable = install_directory / "ShadowTect.exe"

            with patch.dict(os.environ, {"LOCALAPPDATA": str(local_app_data)}):
                with patch.object(sys, "frozen", True, create=True):
                    with patch.object(sys, "executable", str(executable)):
                        destination = database_path()
                        self.assertEqual(destination, local_app_data / "ShadowTect" / "shadowtect.db")
                        self.assertEqual(destination.read_bytes(), b"legacy database contents")
                        self.assertEqual(legacy_database.read_bytes(), b"legacy database contents")

                        destination.write_bytes(b"current user database")
                        legacy_database.write_bytes(b"updated adjacent database")
                        self.assertEqual(database_path(), destination)
                        self.assertEqual(destination.read_bytes(), b"current user database")

    def test_packaged_reports_use_application_data(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patch.dict(os.environ, {"LOCALAPPDATA": temporary_directory}):
                with patch("app.paths.is_frozen", return_value=True):
                    self.assertEqual(
                        reports_dir(),
                        Path(temporary_directory) / "ShadowTect" / "reports",
                    )

    def test_report_generator_writes_to_configured_report_directory(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_directory = Path(temporary_directory) / "reports"
            with patch("app.scanner.report_generator.reports_dir", return_value=output_directory):
                report_path = Path(ReportGenerator._generate_json({"scan": {"status": "completed"}}))

            self.assertEqual(report_path.parent, output_directory)
            self.assertTrue(report_path.is_file())

    def test_development_resources_use_project_root(self):
        with patch("app.paths.is_frozen", return_value=False):
            self.assertEqual(resource_root(), Path(__file__).resolve().parents[1])

    def test_packaged_login_rejects_demo_administrator_fallback(self):
        class LoginDialogStub:
            accepted = False
            status = None
            buttons_enabled = None

            def show_status(self, message, error=False):
                self.status = (message, error)

            def set_buttons_enabled(self, enabled):
                self.buttons_enabled = enabled

            def accept(self):
                self.accepted = True

        dialog = LoginDialogStub()
        with patch("shadowtect_gui.dialogs.login.is_frozen", return_value=True):
            LoginDialog.handle_demo_login(dialog, "any-user", "any-password", True)

        self.assertFalse(dialog.accepted)
        self.assertEqual(dialog.buttons_enabled, True)
        self.assertTrue(dialog.status[1])

    def test_first_registered_user_is_admin_and_later_users_are_regular(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = SQLiteScannerDB(str(Path(temporary_directory) / "test.db"))
            auth = AuthService()
            password_hash = auth.hash_password("correct horse battery staple")

            first_id = database.create_user({
                "username": "first-user",
                "hashed_password": password_hash,
            })
            second_id = database.create_user({
                "username": "second-user",
                "hashed_password": password_hash,
            })

            self.assertEqual(database.get_user(first_id)["role"], "admin")
            self.assertEqual(database.get_user(second_id)["role"], "user")
            self.assertTrue(auth.verify_password(
                "correct horse battery staple",
                database.get_user(first_id)["hashed_password"],
            ))


if __name__ == "__main__":
    unittest.main()
