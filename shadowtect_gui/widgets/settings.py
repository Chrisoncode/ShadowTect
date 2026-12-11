"""
Settings Widget - Configuration and preferences (Local Version)
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QPushButton, QSpinBox, QComboBox,
                             QLineEdit, QCheckBox, QTabWidget, QFormLayout,
                             QMessageBox, QFileDialog, QDoubleSpinBox,
                             QApplication)
from PyQt6.QtCore import Qt, pyqtSignal, QSettings
from PyQt6.QtGui import QFont
import json
import os
from datetime import datetime
from app.paths import reports_dir


# Theme stylesheets defined at module level for reuse
THEMES = {
    "Dark (Default)": """
        QMainWindow, QWidget {
            background-color: #1a1a1a;
            color: #ffffff;
        }
        QTabWidget::pane {
            border: 1px solid #ff6b00;
            background-color: #1e1e1e;
        }
        QTabBar::tab {
            background-color: #2d2d2d;
            color: white;
            border: 1px solid #ff6b00;
            border-bottom: none;
            border-top-left-radius: 4px;
            border-top-right-radius: 4px;
            padding: 8px 16px;
            margin-right: 2px;
        }
        QTabBar::tab:selected {
            background-color: #ff6b00;
            color: white;
        }
        QTabBar::tab:hover:!selected {
            background-color: #404040;
        }
        QMenuBar {
            background-color: #1a1a1a;
            color: white;
            border-bottom: 1px solid #ff6b00;
        }
        QMenuBar::item:selected {
            background-color: #ff6b00;
        }
        QMenu {
            background-color: #2d2d2d;
            color: white;
            border: 1px solid #ff6b00;
        }
        QMenu::item:selected {
            background-color: #ff6b00;
        }
        QToolBar {
            background-color: #2d2d2d;
            border-bottom: 1px solid #ff6b00;
            spacing: 5px;
        }
        QStatusBar {
            background-color: #1a1a1a;
            color: #ff6b00;
            border-top: 1px solid #ff6b00;
        }
        QLabel {
            color: #ffffff;
        }
        QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox {
            background-color: #2d2d2d;
            color: white;
            border: 1px solid #3d3d3d;
            border-radius: 4px;
            padding: 4px;
        }
        QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {
            border: 1px solid #ff6b00;
        }
        QComboBox QAbstractItemView {
            background-color: #2d2d2d;
            color: white;
            selection-background-color: #ff6b00;
        }
        QCheckBox {
            color: white;
        }
        QCheckBox::indicator:checked {
            background-color: #ff6b00;
            border: 1px solid #ff6b00;
        }
        QGroupBox {
            color: #ff6b00;
            border: 1px solid #3d3d3d;
            border-radius: 4px;
            margin-top: 8px;
            padding-top: 8px;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 8px;
        }
        QTableWidget {
            background-color: #1e1e1e;
            color: white;
            border: 1px solid #ff6b00;
            gridline-color: #333333;
        }
        QTableWidget::item {
            padding: 5px;
            border-bottom: 1px solid #333333;
        }
        QTableWidget::item:selected {
            background-color: #ff6b00;
            color: white;
        }
        QHeaderView::section {
            background-color: #2d2d2d;
            color: #ff6b00;
            border: 1px solid #ff6b00;
            padding: 5px;
            font-weight: bold;
        }
        QTextEdit, QPlainTextEdit {
            background-color: #1a1a1a;
            color: #00ff00;
            border: 1px solid #ff6b00;
            border-radius: 3px;
        }
        QScrollBar:vertical {
            background-color: #2d2d2d;
            width: 10px;
        }
        QScrollBar::handle:vertical {
            background-color: #ff6b00;
            border-radius: 5px;
        }
        QPushButton {
            background-color: #2d2d2d;
            color: #ff6b00;
            border: 1px solid #ff6b00;
            border-radius: 4px;
            padding: 6px 12px;
            font-weight: bold;
        }
        QPushButton:hover {
            background-color: #404040;
        }
        QPushButton#success {
            background-color: #28a745;
            color: white;
            border: none;
        }
        QPushButton#success:hover {
            background-color: #218838;
        }
        QPushButton#danger {
            background-color: #dc3545;
            color: white;
            border: none;
        }
        QPushButton#loginButton {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #ff6b00, stop:1 #e05f00);
            color: white;
            border: none;
            border-radius: 8px;
            padding: 12px 24px;
            font-weight: bold;
        }
        QProgressBar {
            border: 2px solid #ff6b00;
            border-radius: 5px;
            text-align: center;
            color: white;
            background-color: #2d2d2d;
        }
        QProgressBar::chunk {
            background-color: #ff6b00;
            border-radius: 3px;
        }
        QSplitter::handle {
            background-color: #ff6b00;
        }
        QTreeWidget {
            background-color: #1e1e1e;
            color: white;
            border: 1px solid #ff6b00;
        }
        QTreeWidget::item:selected {
            background-color: #ff6b00;
        }
    """,

    "Light": """
        QMainWindow, QWidget {
            background-color: #f5f5f5;
            color: #1a1a1a;
        }
        QTabWidget::pane {
            border: 1px solid #e05f00;
            background-color: #ffffff;
        }
        QTabBar::tab {
            background-color: #e0e0e0;
            color: #1a1a1a;
            border: 1px solid #e05f00;
            border-bottom: none;
            border-top-left-radius: 4px;
            border-top-right-radius: 4px;
            padding: 8px 16px;
            margin-right: 2px;
        }
        QTabBar::tab:selected {
            background-color: #ff6b00;
            color: white;
        }
        QTabBar::tab:hover:!selected {
            background-color: #cccccc;
        }
        QMenuBar {
            background-color: #ffffff;
            color: #1a1a1a;
            border-bottom: 1px solid #ff6b00;
        }
        QMenuBar::item:selected {
            background-color: #ff6b00;
            color: white;
        }
        QMenu {
            background-color: #ffffff;
            color: #1a1a1a;
            border: 1px solid #ff6b00;
        }
        QMenu::item:selected {
            background-color: #ff6b00;
            color: white;
        }
        QToolBar {
            background-color: #eeeeee;
            border-bottom: 1px solid #ff6b00;
            spacing: 5px;
        }
        QStatusBar {
            background-color: #ffffff;
            color: #ff6b00;
            border-top: 1px solid #ff6b00;
        }
        QLabel {
            color: #1a1a1a;
        }
        QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox {
            background-color: #ffffff;
            color: #1a1a1a;
            border: 1px solid #bbbbbb;
            border-radius: 4px;
            padding: 4px;
        }
        QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {
            border: 1px solid #ff6b00;
        }
        QComboBox QAbstractItemView {
            background-color: #ffffff;
            color: #1a1a1a;
            selection-background-color: #ff6b00;
            selection-color: white;
        }
        QCheckBox {
            color: #1a1a1a;
        }
        QCheckBox::indicator:checked {
            background-color: #ff6b00;
            border: 1px solid #ff6b00;
        }
        QGroupBox {
            color: #ff6b00;
            border: 1px solid #bbbbbb;
            border-radius: 4px;
            margin-top: 8px;
            padding-top: 8px;
        }
        QTableWidget {
            background-color: #ffffff;
            color: #1a1a1a;
            border: 1px solid #ff6b00;
            gridline-color: #dddddd;
        }
        QTableWidget::item {
            padding: 5px;
            border-bottom: 1px solid #eeeeee;
        }
        QTableWidget::item:selected {
            background-color: #ff6b00;
            color: white;
        }
        QHeaderView::section {
            background-color: #eeeeee;
            color: #ff6b00;
            border: 1px solid #ff6b00;
            padding: 5px;
            font-weight: bold;
        }
        QTextEdit, QPlainTextEdit {
            background-color: #ffffff;
            color: #1a1a1a;
            border: 1px solid #bbbbbb;
            border-radius: 3px;
        }
        QScrollBar:vertical {
            background-color: #e0e0e0;
            width: 10px;
        }
        QScrollBar::handle:vertical {
            background-color: #ff6b00;
            border-radius: 5px;
        }
        QPushButton {
            background-color: #eeeeee;
            color: #ff6b00;
            border: 1px solid #ff6b00;
            border-radius: 4px;
            padding: 6px 12px;
            font-weight: bold;
        }
        QPushButton:hover {
            background-color: #dddddd;
        }
        QPushButton#success {
            background-color: #28a745;
            color: white;
            border: none;
        }
        QPushButton#success:hover {
            background-color: #218838;
        }
        QPushButton#danger {
            background-color: #dc3545;
            color: white;
            border: none;
        }
        QPushButton#loginButton {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #ff6b00, stop:1 #e05f00);
            color: white;
            border: none;
            border-radius: 8px;
            padding: 12px 24px;
            font-weight: bold;
        }
        QProgressBar {
            border: 2px solid #ff6b00;
            border-radius: 5px;
            text-align: center;
            color: #1a1a1a;
            background-color: #e0e0e0;
        }
        QProgressBar::chunk {
            background-color: #ff6b00;
            border-radius: 3px;
        }
        QSplitter::handle {
            background-color: #ff6b00;
        }
        QTreeWidget {
            background-color: #ffffff;
            color: #1a1a1a;
            border: 1px solid #ff6b00;
        }
        QTreeWidget::item:selected {
            background-color: #ff6b00;
            color: white;
        }
    """,

    "System": ""  # Empty string = use Qt system default (no override)
}


def apply_theme_to_app(theme_name: str):
    """Apply theme stylesheet to the entire QApplication"""
    app = QApplication.instance()
    if app is not None and isinstance(app, QApplication):
        stylesheet = THEMES.get(theme_name, THEMES["Dark (Default)"])
        app.setStyleSheet(stylesheet)


class SettingsWidget(QWidget):
    """Application settings widget - Local Version (No API)"""

    settings_changed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.settings = QSettings("ShadowTect", "Scanner")
        self.init_ui()
        self.load_settings()

    def init_ui(self):
        layout = QVBoxLayout()

        header = QLabel("Settings")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #ff6b00;")
        layout.addWidget(header)

        tabs = QTabWidget()

        # ── Scanner Tab ──────────────────────────────────────────────────────
        scanner_tab = QWidget()
        scanner_layout = QFormLayout(scanner_tab)

        self.max_pages = QSpinBox()
        self.max_pages.setRange(10, 1000)
        self.max_pages.setValue(50)
        scanner_layout.addRow("Max Pages to Crawl:", self.max_pages)

        self.request_delay = QDoubleSpinBox()
        self.request_delay.setRange(0, 10)
        self.request_delay.setValue(1.0)
        self.request_delay.setSuffix(" seconds")
        self.request_delay.setSingleStep(0.1)
        scanner_layout.addRow("Request Delay:", self.request_delay)

        self.timeout = QSpinBox()
        self.timeout.setRange(5, 60)
        self.timeout.setValue(10)
        self.timeout.setSuffix(" seconds")
        scanner_layout.addRow("Request Timeout:", self.timeout)

        self.user_agent = QLineEdit()
        self.user_agent.setText("ShadowTect-Scanner/2.0")
        scanner_layout.addRow("User Agent:", self.user_agent)

        self.follow_redirects = QCheckBox()
        self.follow_redirects.setChecked(True)
        scanner_layout.addRow("Follow Redirects:", self.follow_redirects)

        self.check_robots = QCheckBox()
        self.check_robots.setChecked(True)
        scanner_layout.addRow("Check robots.txt:", self.check_robots)

        tabs.addTab(scanner_tab, "Scanner")

        # ── Vulnerability Detection Tab ───────────────────────────────────────
        vuln_tab = QWidget()
        vuln_layout = QFormLayout(vuln_tab)

        self.check_xss = QCheckBox()
        self.check_xss.setChecked(True)
        vuln_layout.addRow("XSS Detection:", self.check_xss)

        self.check_sqli = QCheckBox()
        self.check_sqli.setChecked(True)
        vuln_layout.addRow("SQL Injection Detection:", self.check_sqli)

        self.check_lfi = QCheckBox()
        self.check_lfi.setChecked(True)
        vuln_layout.addRow("LFI Detection:", self.check_lfi)

        self.check_rfi = QCheckBox()
        self.check_rfi.setChecked(True)
        vuln_layout.addRow("RFI Detection:", self.check_rfi)

        self.check_command = QCheckBox()
        self.check_command.setChecked(True)
        vuln_layout.addRow("Command Injection:", self.check_command)

        self.check_idor = QCheckBox()
        self.check_idor.setChecked(True)
        vuln_layout.addRow("IDOR Detection:", self.check_idor)

        self.check_xxe = QCheckBox()
        self.check_xxe.setChecked(True)
        vuln_layout.addRow("XXE Detection:", self.check_xxe)

        self.check_ssrf = QCheckBox()
        self.check_ssrf.setChecked(True)
        vuln_layout.addRow("SSRF Detection:", self.check_ssrf)

        self.check_open_redirect = QCheckBox()
        self.check_open_redirect.setChecked(True)
        vuln_layout.addRow("Open Redirect:", self.check_open_redirect)

        self.check_csrf = QCheckBox()
        self.check_csrf.setChecked(True)
        vuln_layout.addRow("CSRF Detection:", self.check_csrf)

        self.check_admin = QCheckBox()
        self.check_admin.setChecked(True)
        vuln_layout.addRow("Admin Panel Detection:", self.check_admin)

        self.check_sensitive = QCheckBox()
        self.check_sensitive.setChecked(True)
        vuln_layout.addRow("Sensitive File Detection:", self.check_sensitive)

        tabs.addTab(vuln_tab, "Vulnerability Detection")

        # ── Performance Tab ───────────────────────────────────────────────────
        perf_tab = QWidget()
        perf_layout = QFormLayout(perf_tab)

        self.thread_count = QSpinBox()
        self.thread_count.setRange(1, 20)
        self.thread_count.setValue(5)
        perf_layout.addRow("Thread Count:", self.thread_count)

        self.max_concurrent = QSpinBox()
        self.max_concurrent.setRange(1, 50)
        self.max_concurrent.setValue(10)
        perf_layout.addRow("Max Concurrent Requests:", self.max_concurrent)

        self.cache_responses = QCheckBox()
        self.cache_responses.setChecked(True)
        perf_layout.addRow("Cache Responses:", self.cache_responses)

        self.cache_size = QSpinBox()
        self.cache_size.setRange(10, 500)
        self.cache_size.setValue(100)
        self.cache_size.setSuffix(" MB")
        perf_layout.addRow("Cache Size:", self.cache_size)

        tabs.addTab(perf_tab, "Performance")

        # ── UI Tab ────────────────────────────────────────────────────────────
        ui_tab = QWidget()
        ui_layout = QFormLayout(ui_tab)

        self.theme = QComboBox()
        self.theme.addItems(list(THEMES.keys()))
        ui_layout.addRow("Theme:", self.theme)

        # Live theme preview on selection change
        self.theme.currentTextChanged.connect(self._on_theme_changed)

        self.font_size = QSpinBox()
        self.font_size.setRange(8, 20)
        self.font_size.setValue(10)
        ui_layout.addRow("Font Size:", self.font_size)

        # Live font size preview
        self.font_size.valueChanged.connect(self._on_font_size_changed)

        self.confirm_exit = QCheckBox()
        self.confirm_exit.setChecked(True)
        ui_layout.addRow("Confirm on exit:", self.confirm_exit)

        self.show_tooltips = QCheckBox()
        self.show_tooltips.setChecked(True)
        ui_layout.addRow("Show tooltips:", self.show_tooltips)

        tabs.addTab(ui_tab, "UI")

        # ── Reports Tab ───────────────────────────────────────────────────────
        reports_tab = QWidget()
        reports_layout = QFormLayout(reports_tab)

        self.reports_dir = QLineEdit()
        default_reports_dir = str(reports_dir(gui_reports=True))
        self.reports_dir.setText(default_reports_dir)
        reports_layout.addRow("Reports Directory:", self.reports_dir)

        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self.browse_reports_dir)
        reports_layout.addRow("", browse_btn)

        self.auto_open_report = QCheckBox()
        self.auto_open_report.setChecked(False)
        reports_layout.addRow("Auto-open after generation:", self.auto_open_report)

        tabs.addTab(reports_tab, "Reports")

        layout.addWidget(tabs)

        # ── Action Buttons ────────────────────────────────────────────────────
        button_layout = QHBoxLayout()

        save_btn = QPushButton("Save Settings")
        save_btn.setObjectName("success")
        save_btn.clicked.connect(self.save_settings)
        button_layout.addWidget(save_btn)

        reset_btn = QPushButton("Reset to Default")
        reset_btn.setObjectName("secondary")
        reset_btn.clicked.connect(self.reset_settings)
        button_layout.addWidget(reset_btn)

        export_btn = QPushButton("Export Settings")
        export_btn.setObjectName("secondary")
        export_btn.clicked.connect(self.export_settings)
        button_layout.addWidget(export_btn)

        import_btn = QPushButton("Import Settings")
        import_btn.setObjectName("secondary")
        import_btn.clicked.connect(self.import_settings)
        button_layout.addWidget(import_btn)

        layout.addLayout(button_layout)
        layout.addStretch()

        self.setLayout(layout)

    # ── Theme and Font Handlers ───────────────────────────────────────────────

    def _on_theme_changed(self, theme_name: str):
        """Live theme preview when user changes the dropdown"""
        apply_theme_to_app(theme_name)

    def _on_font_size_changed(self, size: int):
        """Live font size preview"""
        app = QApplication.instance()
        if app is not None and isinstance(app, QApplication):
            font = QFont()
            font.setPointSize(size)
            app.setFont(font)

    # ── Settings Persistence ──────────────────────────────────────────────────

    def browse_reports_dir(self):
        directory = QFileDialog.getExistingDirectory(
            self, "Select Reports Directory", self.reports_dir.text()
        )
        if directory:
            self.reports_dir.setText(directory)

    def load_settings(self):
        """Load settings from QSettings and apply saved theme"""
        # Scanner
        self.max_pages.setValue(int(self.settings.value("scanner/max_pages", 50)))
        self.request_delay.setValue(float(self.settings.value("scanner/delay", 1.0)))
        self.timeout.setValue(int(self.settings.value("scanner/timeout", 10)))
        self.user_agent.setText(self.settings.value("scanner/user_agent", "ShadowTect-Scanner/2.0"))
        self.follow_redirects.setChecked(self.settings.value("scanner/follow_redirects", "true") == "true")
        self.check_robots.setChecked(self.settings.value("scanner/check_robots", "true") == "true")

        # Vulnerability
        self.check_xss.setChecked(self.settings.value("vuln/xss", "true") == "true")
        self.check_sqli.setChecked(self.settings.value("vuln/sqli", "true") == "true")
        self.check_lfi.setChecked(self.settings.value("vuln/lfi", "true") == "true")
        self.check_rfi.setChecked(self.settings.value("vuln/rfi", "true") == "true")
        self.check_command.setChecked(self.settings.value("vuln/command", "true") == "true")
        self.check_idor.setChecked(self.settings.value("vuln/idor", "true") == "true")
        self.check_xxe.setChecked(self.settings.value("vuln/xxe", "true") == "true")
        self.check_ssrf.setChecked(self.settings.value("vuln/ssrf", "true") == "true")
        self.check_open_redirect.setChecked(self.settings.value("vuln/open_redirect", "true") == "true")
        self.check_csrf.setChecked(self.settings.value("vuln/csrf", "true") == "true")
        self.check_admin.setChecked(self.settings.value("vuln/admin", "true") == "true")
        self.check_sensitive.setChecked(self.settings.value("vuln/sensitive", "true") == "true")

        # Performance
        self.thread_count.setValue(int(self.settings.value("perf/thread_count", 5)))
        self.max_concurrent.setValue(int(self.settings.value("perf/max_concurrent", 10)))
        self.cache_responses.setChecked(self.settings.value("perf/cache_responses", "true") == "true")
        self.cache_size.setValue(int(self.settings.value("perf/cache_size", 100)))

        # UI — Block signal during load to avoid redundant apply during startup
        saved_theme = self.settings.value("ui/theme", "Dark (Default)")
        self.theme.blockSignals(True)
        self.theme.setCurrentText(saved_theme)
        self.theme.blockSignals(False)
        apply_theme_to_app(saved_theme)  # Apply saved theme on startup

        saved_font = int(self.settings.value("ui/font_size", 10))
        self.font_size.blockSignals(True)
        self.font_size.setValue(saved_font)
        self.font_size.blockSignals(False)
        self._on_font_size_changed(saved_font)  # Apply saved font on startup

        self.confirm_exit.setChecked(self.settings.value("ui/confirm_exit", "true") == "true")
        self.show_tooltips.setChecked(self.settings.value("ui/show_tooltips", "true") == "true")

        # Reports
        default_reports_dir = str(reports_dir(gui_reports=True))
        self.reports_dir.setText(self.settings.value("reports/directory", default_reports_dir))
        self.auto_open_report.setChecked(self.settings.value("reports/auto_open", "false") == "true")

    def save_settings(self):
        """Save all settings to QSettings"""
        self.settings.setValue("scanner/max_pages", self.max_pages.value())
        self.settings.setValue("scanner/delay", self.request_delay.value())
        self.settings.setValue("scanner/timeout", self.timeout.value())
        self.settings.setValue("scanner/user_agent", self.user_agent.text())
        self.settings.setValue("scanner/follow_redirects", self.follow_redirects.isChecked())
        self.settings.setValue("scanner/check_robots", self.check_robots.isChecked())

        self.settings.setValue("vuln/xss", self.check_xss.isChecked())
        self.settings.setValue("vuln/sqli", self.check_sqli.isChecked())
        self.settings.setValue("vuln/lfi", self.check_lfi.isChecked())
        self.settings.setValue("vuln/rfi", self.check_rfi.isChecked())
        self.settings.setValue("vuln/command", self.check_command.isChecked())
        self.settings.setValue("vuln/idor", self.check_idor.isChecked())
        self.settings.setValue("vuln/xxe", self.check_xxe.isChecked())
        self.settings.setValue("vuln/ssrf", self.check_ssrf.isChecked())
        self.settings.setValue("vuln/open_redirect", self.check_open_redirect.isChecked())
        self.settings.setValue("vuln/csrf", self.check_csrf.isChecked())
        self.settings.setValue("vuln/admin", self.check_admin.isChecked())
        self.settings.setValue("vuln/sensitive", self.check_sensitive.isChecked())

        self.settings.setValue("perf/thread_count", self.thread_count.value())
        self.settings.setValue("perf/max_concurrent", self.max_concurrent.value())
        self.settings.setValue("perf/cache_responses", self.cache_responses.isChecked())
        self.settings.setValue("perf/cache_size", self.cache_size.value())

        self.settings.setValue("ui/theme", self.theme.currentText())
        self.settings.setValue("ui/font_size", self.font_size.value())
        self.settings.setValue("ui/confirm_exit", self.confirm_exit.isChecked())
        self.settings.setValue("ui/show_tooltips", self.show_tooltips.isChecked())

        self.settings.setValue("reports/directory", self.reports_dir.text())
        self.settings.setValue("reports/auto_open", self.auto_open_report.isChecked())

        self.settings.sync()

        QMessageBox.information(self, "Settings", "Settings saved successfully!")
        self.settings_changed.emit()

    def reset_settings(self):
        reply = QMessageBox.question(
            self, "Reset Settings",
            "Are you sure you want to reset all settings to defaults?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.settings.clear()
            self.load_settings()
            QMessageBox.information(self, "Settings", "Settings reset to defaults!")

    def export_settings(self):
        filename, _ = QFileDialog.getSaveFileName(
            self, "Export Settings",
            f"shadowtect_settings_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            "JSON Files (*.json);;All Files (*)"
        )
        if filename:
            try:
                settings_dict = {
                    "scanner": {
                        "max_pages": self.max_pages.value(),
                        "delay": self.request_delay.value(),
                        "timeout": self.timeout.value(),
                        "user_agent": self.user_agent.text(),
                        "follow_redirects": self.follow_redirects.isChecked(),
                        "check_robots": self.check_robots.isChecked()
                    },
                    "vulnerability": {
                        "xss": self.check_xss.isChecked(),
                        "sqli": self.check_sqli.isChecked(),
                        "lfi": self.check_lfi.isChecked(),
                        "rfi": self.check_rfi.isChecked(),
                        "command": self.check_command.isChecked(),
                        "idor": self.check_idor.isChecked(),
                        "xxe": self.check_xxe.isChecked(),
                        "ssrf": self.check_ssrf.isChecked(),
                        "open_redirect": self.check_open_redirect.isChecked(),
                        "csrf": self.check_csrf.isChecked(),
                        "admin": self.check_admin.isChecked(),
                        "sensitive": self.check_sensitive.isChecked()
                    },
                    "performance": {
                        "thread_count": self.thread_count.value(),
                        "max_concurrent": self.max_concurrent.value(),
                        "cache_responses": self.cache_responses.isChecked(),
                        "cache_size": self.cache_size.value()
                    },
                    "ui": {
                        "theme": self.theme.currentText(),
                        "font_size": self.font_size.value(),
                        "confirm_exit": self.confirm_exit.isChecked(),
                        "show_tooltips": self.show_tooltips.isChecked()
                    },
                    "reports": {
                        "directory": self.reports_dir.text(),
                        "auto_open": self.auto_open_report.isChecked()
                    }
                }
                with open(filename, 'w') as f:
                    json.dump(settings_dict, f, indent=2)
                QMessageBox.information(self, "Success", f"Settings exported to {filename}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to export settings: {str(e)}")

    def import_settings(self):
        filename, _ = QFileDialog.getOpenFileName(
            self, "Import Settings", "",
            "JSON Files (*.json);;All Files (*)"
        )
        if filename:
            try:
                with open(filename, 'r') as f:
                    settings_dict = json.load(f)

                scanner = settings_dict.get("scanner", {})
                self.max_pages.setValue(scanner.get("max_pages", 50))
                self.request_delay.setValue(scanner.get("delay", 1.0))
                self.timeout.setValue(scanner.get("timeout", 10))
                self.user_agent.setText(scanner.get("user_agent", "ShadowTect-Scanner/2.0"))
                self.follow_redirects.setChecked(scanner.get("follow_redirects", True))
                self.check_robots.setChecked(scanner.get("check_robots", True))

                vuln = settings_dict.get("vulnerability", {})
                self.check_xss.setChecked(vuln.get("xss", True))
                self.check_sqli.setChecked(vuln.get("sqli", True))
                self.check_lfi.setChecked(vuln.get("lfi", True))
                self.check_rfi.setChecked(vuln.get("rfi", True))
                self.check_command.setChecked(vuln.get("command", True))
                self.check_idor.setChecked(vuln.get("idor", True))
                self.check_xxe.setChecked(vuln.get("xxe", True))
                self.check_ssrf.setChecked(vuln.get("ssrf", True))
                self.check_open_redirect.setChecked(vuln.get("open_redirect", True))
                self.check_csrf.setChecked(vuln.get("csrf", True))
                self.check_admin.setChecked(vuln.get("admin", True))
                self.check_sensitive.setChecked(vuln.get("sensitive", True))

                perf = settings_dict.get("performance", {})
                self.thread_count.setValue(perf.get("thread_count", 5))
                self.max_concurrent.setValue(perf.get("max_concurrent", 10))
                self.cache_responses.setChecked(perf.get("cache_responses", True))
                self.cache_size.setValue(perf.get("cache_size", 100))

                ui = settings_dict.get("ui", {})
                self.theme.setCurrentText(ui.get("theme", "Dark (Default)"))
                self.font_size.setValue(ui.get("font_size", 10))
                self.confirm_exit.setChecked(ui.get("confirm_exit", True))
                self.show_tooltips.setChecked(ui.get("show_tooltips", True))

                reports = settings_dict.get("reports", {})
                self.reports_dir.setText(reports.get("directory", self.reports_dir.text()))
                self.auto_open_report.setChecked(reports.get("auto_open", False))

                QMessageBox.information(self, "Success", "Settings imported successfully!")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to import settings: {str(e)}")