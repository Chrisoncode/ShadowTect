"""
Login Dialog - Beautiful and professional login interface with password strength checker
"""
from PyQt6.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QLabel,
                             QLineEdit, QPushButton, QMessageBox, QFrame,
                             QSpacerItem, QSizePolicy, QProgressBar, QCheckBox,
                             QComboBox, QApplication)
from PyQt6.QtCore import Qt, pyqtSignal, QTimer
from PyQt6.QtGui import QPixmap, QFont, QIcon, QAction, QPalette, QColor
import os
import re
import sys

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.paths import is_frozen
from app.database.models import SQLiteScannerDB
from app.auth.auth_service import AuthService


class PasswordStrengthChecker:
    """Password strength checking utility"""
    
    @staticmethod
    def check_strength(password):
        """Check password strength and return score and feedback"""
        score = 0
        feedback = []
        
        if len(password) >= 8:
            score += 1
        else:
            feedback.append("At least 8 characters")
        
        if re.search(r"[A-Z]", password):
            score += 1
        else:
            feedback.append("At least one uppercase letter")
        
        if re.search(r"[a-z]", password):
            score += 1
        else:
            feedback.append("At least one lowercase letter")
        
        if re.search(r"\d", password):
            score += 1
        else:
            feedback.append("At least one number")
        
        if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            score += 1
        else:
            feedback.append("At least one special character")
        
        return score, feedback


class LoginDialog(QDialog):
    """Beautiful login dialog with password visibility toggle and admin selector"""
    
    login_successful = pyqtSignal(dict)
    
    def __init__(self, db=None, auth_service=None, parent=None):
        super().__init__(parent)
        self.db = db
        self.auth_service = auth_service
        self.is_register_mode = False
        self.user_id = None  # Store user ID after successful login
        self.username = None  # Store username after successful login
        self.is_admin = False  # Store admin status after successful login
        
        self.setWindowTitle("ShadowTect WAV Scanner - Login")
        self.setModal(True)
        self.setFixedSize(500, 700)
        
        # Set window flags to show title bar with minimize/maximize/close buttons
        self.setWindowFlags(Qt.WindowType.Dialog | 
                           Qt.WindowType.WindowCloseButtonHint | 
                           Qt.WindowType.WindowMinimizeButtonHint | 
                           Qt.WindowType.WindowMaximizeButtonHint)
        
        # Set background color and styling
        self.setStyleSheet("""
            QDialog {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                    stop:0 #1a1a1a, stop:1 #2d2d2d);
                border: 2px solid #ff6b00;
                border-radius: 10px;
            }
            QLabel {
                color: #ffffff;
            }
            QLabel#title {
                font-size: 32px;
                font-weight: bold;
                color: #ff6b00;
                letter-spacing: 1px;
            }
            QLabel#subtitle {
                font-size: 14px;
                color: #b0b0b0;
                letter-spacing: 0.5px;
            }
            QLabel#fieldLabel {
                font-size: 13px;
                font-weight: bold;
                color: #ff6b00;
                padding-left: 5px;
            }
            QLineEdit {
                background-color: #2d2d2d;
                color: #ffffff;
                border: 2px solid #3d3d3d;
                border-radius: 8px;
                padding: 12px;
                font-size: 13px;
                selection-background-color: #ff6b00;
            }
            QLineEdit:focus {
                border: 2px solid #ff6b00;
            }
            QLineEdit:hover {
                border: 2px solid #ff8533;
            }
            QComboBox {
                background-color: #2d2d2d;
                color: #ffffff;
                border: 2px solid #3d3d3d;
                border-radius: 8px;
                padding: 8px;
                font-size: 13px;
            }
            QComboBox:focus {
                border: 2px solid #ff6b00;
            }
            QComboBox::drop-down {
                border: none;
            }
            QComboBox::down-arrow {
                image: none;
                border-left: 5px solid transparent;
                border-right: 5px solid transparent;
                border-top: 5px solid #ff6b00;
                margin-right: 5px;
            }
            QComboBox QAbstractItemView {
                background-color: #2d2d2d;
                color: white;
                selection-background-color: #ff6b00;
            }
            QCheckBox {
                color: #ffffff;
                spacing: 8px;
            }
            QCheckBox::indicator {
                width: 18px;
                height: 18px;
                border: 2px solid #ff6b00;
                border-radius: 3px;
                background-color: #2d2d2d;
            }
            QCheckBox::indicator:checked {
                background-color: #ff6b00;
            }
            QProgressBar {
                border: none;
                border-radius: 5px;
                background-color: #3d3d3d;
                height: 8px;
                text-align: center;
            }
            QProgressBar::chunk {
                border-radius: 5px;
            }
            QProgressBar#weak::chunk {
                background-color: #dc3545;
            }
            QProgressBar#fair::chunk {
                background-color: #ffc107;
            }
            QProgressBar#good::chunk {
                background-color: #17a2b8;
            }
            QProgressBar#strong::chunk {
                background-color: #28a745;
            }
            QPushButton {
                border: none;
                border-radius: 8px;
                padding: 12px 24px;
                font-weight: bold;
                font-size: 13px;
                min-width: 120px;
            }
            QPushButton#loginButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #ff6b00, stop:1 #e05f00);
                color: white;
            }
            QPushButton#loginButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #ff8533, stop:1 #ff6b00);
            }
            QPushButton#registerButton {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 2px solid #ff6b00;
            }
            QPushButton#registerButton:hover {
                background-color: #3d3d3d;
            }
            QPushButton#cancelButton {
                background-color: #dc3545;
                color: white;
            }
            QPushButton#cancelButton:hover {
                background-color: #c82333;
            }
            QFrame#line {
                background-color: #ff6b00;
                max-height: 2px;
                min-height: 2px;
                margin: 10px 0px;
            }
        """)
        
        self.init_ui()
        self.center_dialog()
    
    def center_dialog(self):
        """Center the dialog on the screen"""
        screen = QApplication.primaryScreen()
        if screen is not None:
            screen_geometry = screen.availableGeometry()
            x = (screen_geometry.width() - self.width()) // 2
            y = (screen_geometry.height() - self.height()) // 2
            self.move(x, y)
    
    def init_ui(self):
        """Initialize the user interface"""
        # Main layout with proper spacing
        main_layout = QVBoxLayout()
        main_layout.setContentsMargins(40, 30, 40, 30)
        main_layout.setSpacing(20)
        
        # Logo and Title Section
        title_layout = QVBoxLayout()
        title_layout.setSpacing(10)
        title_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        # Try to load app icon
        icon_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "resources", "icons", "app.png")
        if os.path.exists(icon_path):
            icon_label = QLabel()
            icon_pixmap = QIcon(icon_path).pixmap(70, 70)
            icon_label.setPixmap(icon_pixmap)
            icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            title_layout.addWidget(icon_label)
        
        # Main Title
        self.title_label = QLabel("ShadowTect")
        self.title_label.setObjectName("title")
        self.title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title_layout.addWidget(self.title_label)
        
        # Subtitle
        self.subtitle_label = QLabel("Web Application Vulnerability Scanner")
        self.subtitle_label.setObjectName("subtitle")
        self.subtitle_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title_layout.addWidget(self.subtitle_label)
        
        # Decorative line
        line = QFrame()
        line.setObjectName("line")
        line.setFrameShape(QFrame.Shape.HLine)
        title_layout.addWidget(line)
        
        main_layout.addLayout(title_layout)
        
        # Login Mode Selector
        mode_layout = QHBoxLayout()
        mode_layout.setSpacing(10)
        mode_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        mode_label = QLabel("Login Mode:")
        mode_label.setStyleSheet("color: #ff6b00; font-weight: bold;")
        mode_layout.addWidget(mode_label)
        
        self.login_mode = QComboBox()
        self.login_mode.addItems(["Regular User", "Administrator"])
        self.login_mode.setMinimumWidth(150)
        self.login_mode.currentTextChanged.connect(self.on_mode_changed)
        mode_layout.addWidget(self.login_mode)
        
        mode_layout.addStretch()
        main_layout.addLayout(mode_layout)
        
        # Form Section
        self.form_layout = QVBoxLayout()
        self.form_layout.setSpacing(15)
        
        # Username field
        self.username_label = QLabel("Username")
        self.username_label.setObjectName("fieldLabel")
        self.form_layout.addWidget(self.username_label)
        
        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("Enter your username")
        self.username_input.setMinimumHeight(45)
        self.form_layout.addWidget(self.username_input)
        
        # Password field with visibility toggle
        self.password_label = QLabel("Password")
        self.password_label.setObjectName("fieldLabel")
        self.form_layout.addWidget(self.password_label)
        
        # Password container for input and toggle
        password_layout = QHBoxLayout()
        
        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Enter your password")
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_input.setMinimumHeight(45)
        password_layout.addWidget(self.password_input, 1)
        
        # Password visibility toggle checkbox
        self.show_password = QCheckBox("👁️")
        self.show_password.setToolTip("Show/Hide Password")
        self.show_password.setMaximumWidth(50)
        self.show_password.setStyleSheet("""
            QCheckBox {
                color: #ff6b00;
                font-size: 16px;
            }
            QCheckBox::indicator {
                width: 20px;
                height: 20px;
            }
        """)
        self.show_password.toggled.connect(self.toggle_password_visibility)
        password_layout.addWidget(self.show_password)
        
        self.form_layout.addLayout(password_layout)
        
        # Password strength indicator (hidden by default)
        self.strength_frame = QFrame()
        strength_layout = QVBoxLayout(self.strength_frame)
        strength_layout.setContentsMargins(0, 0, 0, 0)
        strength_layout.setSpacing(5)
        
        self.strength_bar = QProgressBar()
        self.strength_bar.setRange(0, 5)
        self.strength_bar.setValue(0)
        self.strength_bar.setTextVisible(False)
        self.strength_bar.setFixedHeight(8)
        strength_layout.addWidget(self.strength_bar)
        
        self.strength_label = QLabel("Password strength: Not entered")
        self.strength_label.setStyleSheet("color: #b0b0b0; font-size: 11px;")
        strength_layout.addWidget(self.strength_label)
        
        self.feedback_label = QLabel("")
        self.feedback_label.setStyleSheet("color: #dc3545; font-size: 11px;")
        self.feedback_label.setWordWrap(True)
        strength_layout.addWidget(self.feedback_label)
        
        self.strength_frame.setVisible(False)
        self.form_layout.addWidget(self.strength_frame)
        
        main_layout.addLayout(self.form_layout)
        
        # Admin info label
        self.admin_info = QLabel("🔐 Administrator login gives access to user management and system statistics")
        self.admin_info.setStyleSheet("color: #ff6b00; font-size: 11px; background-color: rgba(255, 107, 0, 0.1); padding: 8px; border-radius: 5px;")
        self.admin_info.setWordWrap(True)
        self.admin_info.setVisible(False)
        main_layout.addWidget(self.admin_info)
        
        # Status label
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("""
            color: #ff6b00;
            font-size: 12px;
            min-height: 30px;
            padding: 8px;
            background-color: rgba(255, 107, 0, 0.1);
            border-radius: 5px;
        """)
        self.status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_label.setVisible(False)
        self.status_label.setWordWrap(True)
        main_layout.addWidget(self.status_label)
        
        # Add stretch to push buttons to bottom
        main_layout.addStretch()
        
        # Button Section
        button_layout = QHBoxLayout()
        button_layout.setSpacing(20)
        button_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        # Login button
        self.login_btn = QPushButton("Login")
        self.login_btn.setObjectName("loginButton")
        self.login_btn.setMinimumWidth(130)
        self.login_btn.setMinimumHeight(45)
        self.login_btn.clicked.connect(self.attempt_login)
        button_layout.addWidget(self.login_btn)
        
        # Register button
        self.register_btn = QPushButton("Register")
        self.register_btn.setObjectName("registerButton")
        self.register_btn.setMinimumWidth(130)
        self.register_btn.setMinimumHeight(45)
        self.register_btn.clicked.connect(self.toggle_register_mode)
        button_layout.addWidget(self.register_btn)
        
        # Cancel button
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setObjectName("cancelButton")
        self.cancel_btn.setMinimumWidth(130)
        self.cancel_btn.setMinimumHeight(45)
        self.cancel_btn.clicked.connect(self.reject)
        button_layout.addWidget(self.cancel_btn)
        
        main_layout.addLayout(button_layout)
        
        # Demo credentials note
        """demo_note = QLabel("💡 Demo Mode: Use any credentials or 'admin' for admin access")
        demo_note.setStyleSheet("color: #6c757d; font-size: 10px; margin-top: 10px;")
        demo_note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        main_layout.addWidget(demo_note)"""
        
        # Add bottom spacing
        main_layout.addSpacerItem(QSpacerItem(20, 10, QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed))
        
        self.setLayout(main_layout)
        
        # Connect password input for strength checking
        self.password_input.textChanged.connect(self.on_password_changed)
    
    def on_mode_changed(self, mode):
        """Handle login mode change"""
        if mode == "Administrator":
            self.admin_info.setVisible(True)
            self.username_input.setPlaceholderText("Enter admin username (default: admin)")
            # Pre-fill admin username for convenience
            if self.username_input.text() == "":
                self.username_input.setText("admin")
        else:
            self.admin_info.setVisible(False)
            self.username_input.setPlaceholderText("Enter your username")
    
    def toggle_password_visibility(self, checked):
        """Toggle password visibility"""
        if checked:
            self.password_input.setEchoMode(QLineEdit.EchoMode.Normal)
            self.show_password.setText("🙈")
        else:
            self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
            self.show_password.setText("👁️")
    
    def on_password_changed(self, text):
        """Handle password changes and update strength indicator"""
        if self.is_register_mode and text:
            self.strength_frame.setVisible(True)
            score, feedback = PasswordStrengthChecker.check_strength(text)
            
            self.strength_bar.setValue(score)
            
            # Update progress bar color based on score
            if score <= 2:
                self.strength_bar.setProperty("id", "weak")
                self.strength_label.setText(f"Password strength: Weak ({score}/5)")
                self.strength_label.setStyleSheet("color: #dc3545; font-size: 11px;")
            elif score <= 3:
                self.strength_bar.setProperty("id", "fair")
                self.strength_label.setText(f"Password strength: Fair ({score}/5)")
                self.strength_label.setStyleSheet("color: #ffc107; font-size: 11px;")
            elif score <= 4:
                self.strength_bar.setProperty("id", "good")
                self.strength_label.setText(f"Password strength: Good ({score}/5)")
                self.strength_label.setStyleSheet("color: #17a2b8; font-size: 11px;")
            else:
                self.strength_bar.setProperty("id", "strong")
                self.strength_label.setText(f"Password strength: Strong ({score}/5)")
                self.strength_label.setStyleSheet("color: #28a745; font-size: 11px;")
            
            # Update feedback
            if feedback:
                feedback_text = "• " + "\n• ".join(feedback)
                self.feedback_label.setText(feedback_text)
                self.feedback_label.setVisible(True)
            else:
                self.feedback_label.setVisible(False)
            
            # Refresh style
            style = self.strength_bar.style()
            if style is not None:
                style.polish(self.strength_bar)
        elif not self.is_register_mode:
            self.strength_frame.setVisible(False)
    
    def toggle_register_mode(self):
        """Toggle between login and register modes"""
        self.is_register_mode = not self.is_register_mode
        
        if self.is_register_mode:
            self.title_label.setText("Create Account")
            self.subtitle_label.setText("Join ShadowTect WAV Scanner")
            self.login_btn.setText("Register")
            self.login_btn.clicked.disconnect()
            self.login_btn.clicked.connect(self.attempt_register)
            self.register_btn.setText("Back to Login")
            self.register_btn.clicked.disconnect()
            self.register_btn.clicked.connect(self.back_to_login)
            # Hide admin selector in register mode
            self.login_mode.setVisible(False)
            self.admin_info.setVisible(False)
            self.clear_inputs()
        else:
            self.title_label.setText("ShadowTect")
            self.subtitle_label.setText("Web Application Vulnerability Scanner")
            self.login_btn.setText("Login")
            self.login_btn.clicked.disconnect()
            self.login_btn.clicked.connect(self.attempt_login)
            self.register_btn.setText("Register")
            self.register_btn.clicked.disconnect()
            self.register_btn.clicked.connect(self.toggle_register_mode)
            self.strength_frame.setVisible(False)
            self.login_mode.setVisible(True)
            self.clear_inputs()
    
    def clear_inputs(self):
        """Clear all input fields"""
        self.username_input.clear()
        self.password_input.clear()
        self.status_label.setVisible(False)
    
    def attempt_login(self):
        """Attempt to login with username and password"""
        username = self.username_input.text().strip()
        password = self.password_input.text()
        is_admin_mode = self.login_mode.currentText() == "Administrator"
        
        if not username or not password:
            self.show_status("Please enter username and password", error=True)
            return
        
        self.set_buttons_enabled(False)
        self.show_status("Logging in...", loading=True)
        
        try:
            if self.db and self.auth_service:
                try:
                    # Try to get user from database
                    user = self.db.get_user_by_username(username)
                    
                    if user and self.auth_service.verify_password(password, user.get('hashed_password', '')):
                        # Check if admin mode is selected but user is not admin
                        if is_admin_mode and user.get('role') != 'admin':
                            self.show_status("This user does not have admin privileges", error=True)
                            self.set_buttons_enabled(True)
                            return
                        
                        # Store user data
                        self.username = username
                        self.user_id = user.get('id', 1)
                        self.is_admin = user.get('role') == 'admin'
                        
                        self.show_status("Login successful!", success=True)
                        self.login_successful.emit({'user': user})
                        self.accept()
                        return
                    else:
                        # User not found or invalid password - try demo mode
                        self.handle_demo_login(username, password, is_admin_mode)
                except Exception as e:
                    print(f"Database error: {e}")
                    self.handle_demo_login(username, password, is_admin_mode)
            else:
                self.handle_demo_login(username, password, is_admin_mode)
                
        except Exception as e:
            self.show_status(f"Login failed: {str(e)}", error=True)
            self.set_buttons_enabled(True)
    
    def handle_demo_login(self, username, password, is_admin_mode):
        """Handle demo mode login"""
        if is_frozen():
            self.show_status(
                "Demo login is disabled in the packaged application. Use a database account.",
                error=True
            )
            self.set_buttons_enabled(True)
            return

        # Demo mode - accept any credentials
        if is_admin_mode:
            # For admin mode, require 'admin' username or treat as admin
            if username.lower() == 'admin' or is_admin_mode:
                self.username = username
                self.user_id = 1
                self.is_admin = True
                self.show_status("Admin login successful (demo mode)!", success=True)
                self.login_successful.emit({'user': {
                    'username': username, 
                    'role': 'admin', 
                    'id': 1
                }})
                self.accept()
            else:
                self.show_status("Admin login requires admin privileges", error=True)
                self.set_buttons_enabled(True)
        else:
            # Regular user mode
            self.username = username
            self.user_id = 2
            self.is_admin = False
            self.show_status("Login successful (demo mode)!", success=True)
            self.login_successful.emit({'user': {
                'username': username, 
                'role': 'user', 
                'id': 2
            }})
            self.accept()
    
    def attempt_register(self):
        """Attempt to register a new user"""
        username = self.username_input.text().strip()
        password = self.password_input.text()
        
        if not username or not password:
            self.show_status("Please enter username and password", error=True)
            return
        
        score, feedback = PasswordStrengthChecker.check_strength(password)
        if score < 3:
            self.show_status("Password is too weak. Please use a stronger password.", error=True)
            return
        
        self.set_buttons_enabled(False)
        self.show_status("Registering...", loading=True)
        
        try:
            if self.db and self.auth_service:
                try:
                    # Check if user exists
                    existing = self.db.get_user_by_username(username)
                    if existing:
                        self.show_status("Username already exists", error=True)
                        self.set_buttons_enabled(True)
                        return
                except ValueError:
                    pass
                
                # Create new user
                hashed = self.auth_service.hash_password(password)
                user_id = self.db.create_user({
                    'username': username,
                    'hashed_password': hashed
                })
                
                if user_id:
                    user = self.db.get_user(user_id)
                    self.username = username
                    self.user_id = user_id
                    self.is_admin = user.get('role') == 'admin'
                    status = (
                        "Administrator account created! Logging in..."
                        if self.is_admin
                        else "Registration successful! Logging in..."
                    )
                    self.show_status(status, success=True)
                    self.login_successful.emit({'user': user})
                    self.accept()
                else:
                    self.show_status("Registration failed: Could not create user", error=True)
                    self.set_buttons_enabled(True)
            else:
                if is_frozen():
                    self.show_status(
                        "Registration is unavailable because the local database is not ready.",
                        error=True
                    )
                    self.set_buttons_enabled(True)
                    return

                # Demo mode registration
                self.username = username
                self.user_id = 2
                self.is_admin = False
                self.show_status("Registration successful (demo mode)!", success=True)
                self.login_successful.emit({'user': {
                    'username': username, 
                    'role': 'user', 
                    'id': 2
                }})
                self.accept()
                
        except Exception as e:
            self.show_status(f"Registration failed: {str(e)}", error=True)
            self.set_buttons_enabled(True)
    
    def back_to_login(self):
        """Return to login mode"""
        self.is_register_mode = False
        self.username_input.clear()
        self.password_input.clear()
        self.status_label.setVisible(False)
        
        self.title_label.setText("ShadowTect")
        self.subtitle_label.setText("Web Application Vulnerability Scanner")
        self.login_btn.setText("Login")
        self.login_btn.clicked.disconnect()
        self.login_btn.clicked.connect(self.attempt_login)
        self.register_btn.setText("Register")
        self.register_btn.clicked.disconnect()
        self.register_btn.clicked.connect(self.toggle_register_mode)
        
        self.strength_frame.setVisible(False)
        self.login_mode.setVisible(True)
        self.set_buttons_enabled(True)
    
    def show_status(self, message: str, error=False, success=False, loading=False):
        """Show status message with appropriate styling"""
        self.status_label.setText(message)
        self.status_label.setVisible(True)
        
        if error:
            self.status_label.setStyleSheet("""
                color: #dc3545;
                font-size: 12px;
                padding: 8px;
                background-color: rgba(220, 53, 69, 0.1);
                border-radius: 5px;
            """)
        elif success:
            self.status_label.setStyleSheet("""
                color: #28a745;
                font-size: 12px;
                padding: 8px;
                background-color: rgba(40, 167, 69, 0.1);
                border-radius: 5px;
            """)
        elif loading:
            self.status_label.setStyleSheet("""
                color: #ff6b00;
                font-size: 12px;
                padding: 8px;
                background-color: rgba(255, 107, 0, 0.1);
                border-radius: 5px;
            """)
        else:
            self.status_label.setStyleSheet("""
                color: #17a2b8;
                font-size: 12px;
                padding: 8px;
                background-color: rgba(23, 162, 184, 0.1);
                border-radius: 5px;
            """)
        
        # Auto-hide status after 3 seconds for non-error messages
        if not error:
            QTimer.singleShot(3000, lambda: self.status_label.setVisible(False))
    
    def set_buttons_enabled(self, enabled: bool):
        """Enable or disable buttons"""
        self.login_btn.setEnabled(enabled)
        self.register_btn.setEnabled(enabled)
        self.cancel_btn.setEnabled(enabled)
        self.login_mode.setEnabled(enabled)
    
    def get_user_data(self):
        """Return the logged in user data"""
        return {
            'username': self.username if self.username else self.username_input.text().strip(),
            'id': self.user_id if self.user_id else 1,
            'role': 'admin' if self.is_admin else 'user'
        }
    
    def keyPressEvent(self, event):
        """Handle Enter key press for login/register"""
        if event.key() == Qt.Key.Key_Return or event.key() == Qt.Key.Key_Enter:
            if self.is_register_mode:
                self.attempt_register()
            else:
                self.attempt_login()
        else:
            super().keyPressEvent(event)


def main():
    """Test function for login dialog"""
    import sys
    from PyQt6.QtWidgets import QApplication
    
    app = QApplication(sys.argv)
    
    # Apply dark theme
    app.setStyle("Fusion")
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(30, 30, 30))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(255, 255, 255))
    palette.setColor(QPalette.ColorRole.Base, QColor(25, 25, 25))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(45, 45, 45))
    palette.setColor(QPalette.ColorRole.Text, QColor(255, 255, 255))
    palette.setColor(QPalette.ColorRole.Button, QColor(45, 45, 45))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(255, 255, 255))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(255, 107, 0))
    app.setPalette(palette)
    
    # Create database and auth service for testing
    db = SQLiteScannerDB()
    auth_service = AuthService()
    
    dialog = LoginDialog(db, auth_service)
    if dialog.exec():
        user_data = dialog.get_user_data()
        print(f"Logged in as: {user_data['username']} (Admin: {user_data['role'] == 'admin'})")
    
    sys.exit(0)


if __name__ == "__main__":
    main()