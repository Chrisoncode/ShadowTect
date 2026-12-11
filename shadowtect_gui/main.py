"""
ShadowTect Scanner - Main Application
"""
import sys
import os
from datetime import datetime
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                             QHBoxLayout, QTabWidget, QMenuBar, QMenu,
                             QStatusBar, QToolBar, QMessageBox, QLabel,
                             QPushButton, QSizePolicy, QStackedWidget, QDialog)
from PyQt6.QtCore import Qt, QTimer, QSize, QRect
from PyQt6.QtGui import QAction, QIcon, QFont, QScreen

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.paths import database_path as app_database_path
from app.paths import resource_root

def resource_path(relative_path):
    """Get absolute path to resource, works for dev and for PyInstaller"""
    return os.path.join(resource_root(), relative_path)


def get_database_path():
    """Get the correct database path for both development and executable"""
    return str(app_database_path())


# Import local modules directly
from app.database.models import SQLiteScannerDB
from app.scanner.all_in_scanner import ScannerEngine, URLValidator
from app.logs.log_manager import LogManager
from app.auth.auth_service import AuthService

# Import GUI widgets
from shadowtect_gui.widgets.dashboard import DashboardWidget
from shadowtect_gui.widgets.target import TargetWidget
from shadowtect_gui.widgets.results import ResultsWidget
from shadowtect_gui.widgets.vulnerabilities import VulnerabilitiesWidget
from shadowtect_gui.widgets.report import ReportWidget
from shadowtect_gui.widgets.logger import LogViewer
from shadowtect_gui.widgets.settings import SettingsWidget
from shadowtect_gui.widgets.admin_panel import AdminPanelWidget
from shadowtect_gui.dialogs.login import LoginDialog
from shadowtect_gui.widgets.port_scanner import PortScannerWidget


class ShadowTectLocalMainWindow(QMainWindow):
    """Main window for local-only operation with proper scaling"""
    
    def __init__(self, username=None, user_id=None, is_admin=False):
        super().__init__()
        
        # Get correct database path
        db_path = get_database_path()
        
        # Initialize local services directly
        self.db = SQLiteScannerDB(db_path)
        self.log_manager = LogManager()
        self.auth_service = AuthService()
        self.current_user = {
            'username': username,
            'id': user_id,
            'role': 'admin' if is_admin else 'user'
        } if username else None
        self.is_fullscreen = False
        self.admin_panel = None
        self.tabs = {}
        
        self.setWindowTitle("ShadowTect Security Scanner")
        
        # Set default window size (NORMAL MODE - not full screen)
        self.default_width = 1400
        self.default_height = 900
        
        # Set minimum size
        self.setMinimumSize(1024, 768)
        
        # Set window icon
        self.set_window_icon()
        
        # Create main content widget
        self.main_content = QWidget()
        self.init_main_ui()
        self.setCentralWidget(self.main_content)
        
        # Center the window after creation
        self.center_window()
        
        # If user is already logged in, set up user info
        if self.current_user:
            self.setup_user_ui()
    
    def center_window(self):
        """Center the main window on the screen"""
        screen = QApplication.primaryScreen()
        
        if screen is not None:
            screen_geometry = screen.availableGeometry()
            x = (screen_geometry.width() - self.default_width) // 2
            y = (screen_geometry.height() - self.default_height) // 2
            self.setGeometry(x, y, self.default_width, self.default_height)
        else:
            self.setGeometry(100, 100, self.default_width, self.default_height)
    
    def move_to_screen_center(self):
        """Move window to center of current screen"""
        screen = self.screen()
        if screen is None:
            screen = QApplication.primaryScreen()
        
        if screen is not None:
            screen_geometry = screen.availableGeometry()
            window_geometry = self.geometry()
            x = screen_geometry.x() + (screen_geometry.width() - window_geometry.width()) // 2
            y = screen_geometry.y() + (screen_geometry.height() - window_geometry.height()) // 2
            self.move(x, y)
    
    def showEvent(self, event):
        """Handle show event to ensure window is properly positioned"""
        super().showEvent(event)
        self.move_to_screen_center()
    
    def set_window_icon(self):
        """Set the application window icon"""
        icon_paths = [
            resource_path(os.path.join("shadowtect_gui", "resources", "icons", "app.png")),
            resource_path(os.path.join("shadowtect_gui", "resources", "icons", "shield.png")),
            resource_path("shadowtect.ico"),
        ]
        
        for icon_path in icon_paths:
            if os.path.exists(icon_path):
                self.setWindowIcon(QIcon(icon_path))
                break
    
    def setup_user_ui(self):
        """Setup UI after user login"""
        if not self.current_user:
            return
            
        username = self.current_user.get('username', 'Unknown')
        role = self.current_user.get('role', 'user')
        is_admin = role == 'admin'
        
        if hasattr(self, 'user_label'):
            self.user_label.setText(f"Logged in as: {username} ({role})")
        if hasattr(self, 'status_label'):
            self.status_label.setText(f"Welcome, {username}!")
        
        # Show/hide admin features based on role
        if hasattr(self, 'admin_menu'):
            self.admin_menu.setVisible(is_admin)
        if hasattr(self, 'admin_btn'):
            self.admin_btn.setVisible(is_admin)
        
        # Add admin tab if admin user
        if is_admin and self.admin_panel is None:
            self.admin_panel = AdminPanelWidget(api_client=None, parent=self)
            self.tabs['admin'] = self.tab_widget.addTab(self.admin_panel, "Admin")
            print(f"Admin user detected: {username} - Admin tab added")
        
        # Refresh all data after login
        self.refresh_all_data()
    
    def init_main_ui(self):
        """Initialize the main application UI"""
        main_layout = QVBoxLayout(self.main_content)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # Create menu bar
        menubar = self.menuBar()
        if menubar:
            self.create_menu_bar(menubar)
        
        # Create toolbar
        self.create_toolbar()
        
        # Tab widget
        self.tab_widget = QTabWidget()
        self.tab_widget.setDocumentMode(True)
        self.tab_widget.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        
        # Icons directory - FIXED for PyInstaller
        icons_dir = resource_path(os.path.join("shadowtect_gui", "resources", "icons"))
        
        def add_tab(widget, title, icon_name):
            icon_path = os.path.join(icons_dir, icon_name) if icon_name else None
            if icon_path and os.path.exists(icon_path):
                return self.tab_widget.addTab(widget, QIcon(icon_path), title)
            else:
                return self.tab_widget.addTab(widget, title)
        
        # Dashboard tab
        self.dashboard = DashboardWidget(db=self.db)
        self.tabs['dashboard'] = add_tab(self.dashboard, "Dashboard", "app.png")
        
        # Target tab
        self.target = TargetWidget(db=self.db, scanner_class=ScannerEngine)
        self.tabs['target'] = add_tab(self.target, "Target", "scanner.png")
        
        # Results tab
        self.results = ResultsWidget(db=self.db)
        self.tabs['results'] = add_tab(self.results, "Results", "report.png")
        
        # Vulnerabilities tab
        self.vulns = VulnerabilitiesWidget(db=self.db)
        self.tabs['vulns'] = add_tab(self.vulns, "Vulnerabilities", "vulnerability.png")
        
        # Reports tab
        self.reports = ReportWidget(db=self.db)
        self.tabs['reports'] = add_tab(self.reports, "Reports", "report.png")
        
        # Logger tab
        self.logger = LogViewer(log_manager=self.log_manager)
        self.tabs['logger'] = add_tab(self.logger, "Logger", "log.png")
        
        # Settings tab
        self.settings = SettingsWidget()
        self.tabs['settings'] = add_tab(self.settings, "Settings", "settings.png")
        
        # Port Scanner tab
        self.port_scanner = PortScannerWidget()
        self.tabs['port_scanner'] = add_tab(self.port_scanner, "Port Scanner", "port.png")
        
        # Admin tab - will be added dynamically for admin users
        self.tabs['admin'] = None
        
        # Connect scan_finished signal
        self.target.scan_finished.connect(self.on_scan_finished)
        
        main_layout.addWidget(self.tab_widget)
        
        # Connect tab change signal
        self.tab_widget.currentChanged.connect(self.on_tab_changed)
        
        # Status bar
        self.create_status_bar()
    
    def create_menu_bar(self, menubar):
        """Create the menu bar"""
        # File menu
        file_menu = menubar.addMenu("&File")
        
        # Full Screen toggle (optional)
        fullscreen_action = QAction("Toggle Full Screen (F11)", self)
        fullscreen_action.setShortcut("F11")
        fullscreen_action.triggered.connect(self.toggle_fullscreen)
        file_menu.addAction(fullscreen_action)
        
        file_menu.addSeparator()
        
        logout_action = QAction("Logout", self)
        logout_action.triggered.connect(self.logout)
        file_menu.addAction(logout_action)
        
        file_menu.addSeparator()
        
        exit_action = QAction("Exit", self)
        exit_action.setShortcut("Ctrl+Q")
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # View menu
        view_menu = menubar.addMenu("&View")
        
        fullscreen_action2 = QAction("Toggle Full Screen", self)
        fullscreen_action2.setShortcut("F11")
        fullscreen_action2.triggered.connect(self.toggle_fullscreen)
        view_menu.addAction(fullscreen_action2)
        
        view_menu.addSeparator()
        
        # Show/Hide toolbar
        toolbar_action = QAction("Show Toolbar", self)
        toolbar_action.setCheckable(True)
        toolbar_action.setChecked(True)
        toolbar_action.triggered.connect(self.toggle_toolbar)
        view_menu.addAction(toolbar_action)
        
        # Admin menu (only visible for admin users)
        self.admin_menu = menubar.addMenu("&Admin")
        self.admin_menu.setVisible(False)
        
        manage_users_action = QAction("Manage Users", self)
        manage_users_action.triggered.connect(self.show_admin_panel)
        self.admin_menu.addAction(manage_users_action)
        
        system_stats_action = QAction("System Statistics", self)
        system_stats_action.triggered.connect(self.show_admin_panel)
        self.admin_menu.addAction(system_stats_action)
        
        audit_log_action = QAction("Audit Log", self)
        audit_log_action.triggered.connect(self.show_admin_panel)
        self.admin_menu.addAction(audit_log_action)
        
        # Help menu
        help_menu = menubar.addMenu("&Help")
        
        about_action = QAction("About", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)
        
        shortcuts_action = QAction("Keyboard Shortcuts", self)
        shortcuts_action.triggered.connect(self.show_shortcuts)
        help_menu.addAction(shortcuts_action)
    
    def create_toolbar(self):
        """Create the toolbar"""
        toolbar = QToolBar("Main Toolbar")
        toolbar.setMovable(False)
        toolbar.setIconSize(QSize(24, 24))
        self.addToolBar(toolbar)
        
        # Icons directory - FIXED for PyInstaller
        icons_dir = resource_path(os.path.join("shadowtect_gui", "resources", "icons"))
        
        def create_action(text, icon_name, callback):
            action = QAction(text, self)
            icon_path = os.path.join(icons_dir, icon_name)
            if os.path.exists(icon_path):
                action.setIcon(QIcon(icon_path))
            action.triggered.connect(callback)
            return action
        
        # Add toolbar buttons
        toolbar.addAction(create_action("Dashboard", "app.png", 
                                       lambda: self.tab_widget.setCurrentIndex(self.tabs['dashboard'])))
        toolbar.addAction(create_action("Target", "scanner.png", 
                                       lambda: self.tab_widget.setCurrentIndex(self.tabs['target'])))
        toolbar.addAction(create_action("Results", "report.png", 
                                       lambda: self.tab_widget.setCurrentIndex(self.tabs['results'])))
        
        toolbar.addSeparator()
        
        # Scan control buttons
        self.start_scan_btn = create_action("Start Scan", "play.png", self.start_scan)
        toolbar.addAction(self.start_scan_btn)
        
        self.stop_scan_btn = create_action("Stop Scan", "stop.png", self.stop_scan)
        self.stop_scan_btn.setEnabled(False)
        toolbar.addAction(self.stop_scan_btn)
        
        toolbar.addSeparator()
        
        toolbar.addAction(create_action("Refresh", "refresh.png", self.refresh_data))
        
        # Full Screen button
        fullscreen_icon_path = os.path.join(icons_dir, "fullscreen.png")
        if os.path.exists(fullscreen_icon_path):
            fullscreen_btn = create_action("Full Screen", "fullscreen.png", self.toggle_fullscreen)
        else:
            fullscreen_btn = QAction("Full Screen", self)
            fullscreen_btn.triggered.connect(self.toggle_fullscreen)
        toolbar.addAction(fullscreen_btn)
        
        toolbar.addSeparator()
        
        toolbar.addAction(create_action("Settings", "settings.png", 
                                       lambda: self.tab_widget.setCurrentIndex(self.tabs['settings'])))
        
        toolbar.addSeparator()
        
        # Admin button (only visible for admin users)
        self.admin_btn = create_action("Admin Panel", "admin.png", self.show_admin_panel)
        self.admin_btn.setVisible(False)
        toolbar.addAction(self.admin_btn)
        
        toolbar.addSeparator()
        
        toolbar.addAction(create_action("Logout", "logout.png", self.logout))
    
    def create_status_bar(self):
        """Create the status bar"""
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        
        self.status_label = QLabel("Ready")
        self.status_bar.addWidget(self.status_label, 1)
        
        self.user_label = QLabel("Not logged in")
        self.user_label.setStyleSheet("color: #ff6b00; padding-right: 10px;")
        self.status_bar.addPermanentWidget(self.user_label)
        
        self.fullscreen_indicator = QLabel("")
        self.fullscreen_indicator.setStyleSheet("color: #6c757d; padding-right: 5px;")
        self.status_bar.addPermanentWidget(self.fullscreen_indicator)
        
        self.version_label = QLabel("v2.0.0")
        self.version_label.setStyleSheet("color: #6c757d; padding-right: 10px;")
        self.status_bar.addPermanentWidget(self.version_label)
    
    def toggle_fullscreen(self):
        """Toggle full screen mode"""
        if self.is_fullscreen:
            self.showNormal()
            self.is_fullscreen = False
            self.fullscreen_indicator.setText("")
            self.move_to_screen_center()
        else:
            self.showFullScreen()
            self.is_fullscreen = True
            self.fullscreen_indicator.setText("Full Screen")
    
    def toggle_toolbar(self, checked):
        """Toggle toolbar visibility"""
        toolbar = self.findChild(QToolBar, "Main Toolbar")
        if toolbar:
            toolbar.setVisible(checked)
    
    def on_tab_changed(self, index):
        """Handle tab change events"""
        tab_keys = {v: k for k, v in self.tabs.items() if v is not None}
        if index in tab_keys:
            tab_name = tab_keys[index]
            
            if tab_name == 'vulns':
                if hasattr(self.vulns, 'load_latest_scan'):
                    self.vulns.load_latest_scan()
            elif tab_name == 'dashboard':
                if hasattr(self.dashboard, 'refresh_data'):
                    self.dashboard.refresh_data()
            elif tab_name == 'results':
                if hasattr(self.results, 'load_scan_list'):
                    self.results.load_scan_list()
            elif tab_name == 'reports':
                if hasattr(self.reports, 'load_reports'):
                    self.reports.load_reports()
            elif tab_name == 'admin':
                if self.admin_panel and hasattr(self.admin_panel, 'load_data'):
                    self.admin_panel.load_data()
    
    def show_admin_panel(self):
        """Show the admin panel"""
        if self.current_user and self.current_user.get('role') == 'admin':
            if self.tabs.get('admin') is not None:
                self.tab_widget.setCurrentIndex(self.tabs['admin'])
            else:
                QMessageBox.warning(self, "Admin Panel", "Admin panel not available")
        else:
            QMessageBox.warning(self, "Access Denied", "Admin privileges required.")
    
    def refresh_all_data(self):
        """Refresh all widgets with fresh data"""
        try:
            if hasattr(self.dashboard, 'refresh_data'):
                self.dashboard.refresh_data()
            if hasattr(self.results, 'load_scan_list'):
                self.results.load_scan_list()
            if hasattr(self.reports, 'load_reports'):
                self.reports.load_reports()
            if self.admin_panel and hasattr(self.admin_panel, 'load_data'):
                self.admin_panel.load_data()
            self.status_label.setText("Data refreshed")
        except Exception as e:
            self.status_label.setText(f"Refresh failed: {str(e)}")
    
    def refresh_data(self):
        """Refresh current tab data"""
        current_index = self.tab_widget.currentIndex()
        
        if current_index == self.tabs.get('dashboard', -1):
            if hasattr(self.dashboard, 'refresh_data'):
                self.dashboard.refresh_data()
        elif current_index == self.tabs.get('results', -1):
            if hasattr(self.results, 'load_scan_list'):
                self.results.load_scan_list()
        elif current_index == self.tabs.get('vulns', -1):
            if hasattr(self.vulns, 'load_latest_scan'):
                self.vulns.load_latest_scan()
        elif current_index == self.tabs.get('admin', -1):
            if self.admin_panel and hasattr(self.admin_panel, 'load_data'):
                self.admin_panel.load_data()
        
        self.status_label.setText("Data refreshed")
    
    def on_scan_finished(self, scan_id: str):
        """Called when scan completes"""
        try:
            print(f"Scan finished with scan_id: {scan_id}")
            
            if hasattr(self.vulns, 'load_vulnerabilities'):
                self.vulns.load_vulnerabilities(scan_id)
            
            if hasattr(self.results, 'load_scan_list'):
                self.results.load_scan_list()
            
            if hasattr(self.dashboard, 'refresh_data'):
                self.dashboard.refresh_data()
            
            self.tab_widget.setCurrentIndex(self.tabs['vulns'])
            self.status_label.setText("Scan complete!")
            
        except Exception as e:
            print(f"Error: {e}")
            self.status_label.setText("Scan complete — error loading results")
    
    def start_scan(self):
        """Start a new scan"""
        self.tab_widget.setCurrentIndex(self.tabs['target'])
        if hasattr(self.target, 'start_scan'):
            self.target.start_scan()
            self.start_scan_btn.setEnabled(False)
            self.stop_scan_btn.setEnabled(True)
    
    def stop_scan(self):
        """Stop current scan"""
        if hasattr(self.target, 'stop_scan'):
            self.target.stop_scan()
            self.start_scan_btn.setEnabled(True)
            self.stop_scan_btn.setEnabled(False)
    
    def logout(self):
        """Logout current user"""
        reply = QMessageBox.question(
            self,
            "Logout",
            "Are you sure you want to logout?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            self.close()
    
    def show_about(self):
        """Show about dialog"""
        QMessageBox.about(
            self,
            "About ShadowTect",
            "<h2>ShadowTect Security Scanner</h2>"
            "<p><b>Version 2.0.0</b></p>"
            "<p>A professional web vulnerability scanner.</p>"
            "<p><b>Features:</b></p>"
            "<ul>"
            "<li>XSS Detection</li>"
            "<li>SQL Injection Detection</li>"
            "<li>Admin Panel Discovery</li>"
            "<li>Port Scanning</li>"
            "<li>Full Screen Mode (F11)</li>"
            "</ul>"
            "<p>2026 ShadowTect Team</p>"
        )
    
    def show_shortcuts(self):
        """Show keyboard shortcuts dialog"""
        shortcuts = """
        <h3>Keyboard Shortcuts</h3>
        <table style="width: 100%;">
          <tr><td><b>F11</b></td><td>Toggle Full Screen</td></tr>
          <tr><td><b>Ctrl+Q</b></td><td>Exit Application</td></tr>
        </table>
        """
        QMessageBox.information(self, "Keyboard Shortcuts", shortcuts)
    
    def closeEvent(self, event):
        """Handle window close event"""
        if hasattr(self.target, 'scan_worker') and self.target.scan_worker and self.target.scan_worker.isRunning():
            reply = QMessageBox.question(
                self,
                "Exit",
                "A scan is still running. Exit anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            
            if reply == QMessageBox.StandardButton.Yes:
                self.target.stop_scan()
                event.accept()
            else:
                event.ignore()
        else:
            event.accept()


def main():
    """Main entry point - shows login dialog first, then main window"""
    app = QApplication(sys.argv)
    app.setApplicationName("ShadowTect Local")
    app.setApplicationVersion("2.0.0")
    
    # Set application font
    font = QFont("Segoe UI", 9)
    app.setFont(font)
    
    # Load stylesheet - FIXED for PyInstaller
    stylesheet_path = resource_path(os.path.join("shadowtect_gui", "styles", "theme.qss"))
    if os.path.exists(stylesheet_path):
        with open(stylesheet_path, "r") as f:
            app.setStyleSheet(f.read())
    
    # Create database and auth service - FIXED for PyInstaller
    db_path = get_database_path()
    db = SQLiteScannerDB(db_path)
    auth_service = AuthService()
    
    # Show login dialog FIRST (before creating main window)
    login_dialog = LoginDialog(db, auth_service)
    
    # Check if login was successful and get user data
    result = login_dialog.exec()
    
    if result == QDialog.DialogCode.Accepted:
        # Login successful - get user data
        user_data = login_dialog.get_user_data()
        
        # Safely get user data with defaults
        if user_data is not None:
            username = user_data.get('username', 'Unknown')
            user_id = user_data.get('id', 1)
            is_admin = user_data.get('role') == 'admin'
        else:
            # Fallback to default values if user_data is None
            username = "admin"
            user_id = 1
            is_admin = True
        
        # Create main window with user data
        window = ShadowTectLocalMainWindow(username, user_id, is_admin)
        window.show()
        
        sys.exit(app.exec())
    else:
        # Login cancelled or failed
        sys.exit(0)


if __name__ == "__main__":
    main()