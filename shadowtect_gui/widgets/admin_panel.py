"""
Admin Panel Widget - Complete admin interface for local mode
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QPushButton, QTableWidget, QTableWidgetItem,
                             QTabWidget, QTextEdit, QHeaderView, QMessageBox,
                             QComboBox, QSpinBox, QFrame)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor, QBrush, QFont, QIcon
from datetime import datetime
import os
import sys
import sqlite3
from app.paths import app_data_path, database_path

class AdminPanelWidget(QWidget):
    """Admin panel widget for local mode (no API)"""
    
    def __init__(self, api_client=None, parent=None):
        super().__init__(parent)
        # In local mode, api_client is None, so we'll use the database directly
        self.api_client = api_client
        self.db = None
        self.current_tab = 0
        
        # Try to get database from parent
        if parent and hasattr(parent, 'db'):
            self.db = parent.db
        else:
            # Import here to avoid circular imports
            try:
                from app.database.models import SQLiteScannerDB
                self.db = SQLiteScannerDB()
            except:
                pass
        
        self.current_page = 1
        self.total_pages = 1
        self.users = []
        self.init_ui()
        self.load_data()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setContentsMargins(15, 15, 15, 15)
        layout.setSpacing(15)
        
        # Header with icon
        header_layout = QHBoxLayout()
        
        # Try to load admin icon
        icons_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "resources", "icons")
        admin_icon_path = os.path.join(icons_dir, "admin.png")
        if os.path.exists(admin_icon_path):
            icon_label = QLabel()
            icon_label.setPixmap(QIcon(admin_icon_path).pixmap(32, 32))
            header_layout.addWidget(icon_label)
        
        header = QLabel("Administration Panel")
        header.setStyleSheet("font-size: 22px; font-weight: bold; color: #ff6b00;")
        header_layout.addWidget(header)
        header_layout.addStretch()
        
        layout.addLayout(header_layout)
        
        # Tab widget with improved styling
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 2px solid #ff6b00;
                background-color: #1e1e1e;
                border-radius: 5px;
                margin-top: -1px;
            }
            QTabBar::tab {
                background-color: #2d2d2d;
                color: #ffffff;
                border: 1px solid #ff6b00;
                border-bottom: none;
                border-top-left-radius: 5px;
                border-top-right-radius: 5px;
                padding: 10px 20px;
                margin-right: 3px;
                font-weight: bold;
            }
            QTabBar::tab:selected {
                background-color: #ff6b00;
                color: white;
            }
            QTabBar::tab:hover:!selected {
                background-color: #404040;
            }
        """)
        
        # Users tab
        users_tab = self.create_users_tab()
        self.tabs.addTab(users_tab, "👥 Users")
        
        # System tab
        system_tab = self.create_system_tab()
        self.tabs.addTab(system_tab, "💻 System")
        
        # Logs tab
        logs_tab = self.create_logs_tab()
        self.tabs.addTab(logs_tab, "📋 Logs")
        
        # Connect tab change signal
        self.tabs.currentChanged.connect(self.on_tab_changed)
        
        layout.addWidget(self.tabs)
        
        self.setLayout(layout)
    
    def on_tab_changed(self, index):
        """Handle tab change"""
        self.current_tab = index
        if index == 1:  # System tab
            self.load_system_stats()
        elif index == 2:  # Logs tab
            self.load_logs()
    
    def create_users_tab(self):
        """Create users management tab"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setSpacing(10)
        
        # Controls
        controls_layout = QHBoxLayout()
        
        controls_layout.addWidget(QLabel("Users per page:"))
        self.per_page = QSpinBox()
        self.per_page.setRange(10, 100)
        self.per_page.setValue(20)
        self.per_page.valueChanged.connect(self.load_users)
        self.per_page.setStyleSheet("""
            QSpinBox {
                background-color: #2d2d2d;
                color: white;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 3px;
            }
        """)
        controls_layout.addWidget(self.per_page)
        
        controls_layout.addStretch()
        
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.setObjectName("secondary")
        self.refresh_btn.setMinimumWidth(100)
        self.refresh_btn.clicked.connect(self.load_users)
        self.refresh_btn.setStyleSheet("""
            QPushButton#secondary {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 2px solid #ff6b00;
                border-radius: 5px;
                padding: 5px 15px;
                font-weight: bold;
            }
            QPushButton#secondary:hover {
                background-color: #404040;
            }
        """)
        controls_layout.addWidget(self.refresh_btn)
        
        layout.addLayout(controls_layout)
        
        # Users table - UNIFORM COLOR (no alternating white)
        self.users_table = QTableWidget()
        self.users_table.setColumnCount(6)
        self.users_table.setHorizontalHeaderLabels([
            "ID", "Username", "Role", "Status", "Scans", "Actions"
        ])
        
        header = self.users_table.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        
        # Uniform background color - NO alternating colors
        self.users_table.setAlternatingRowColors(False)
        self.users_table.setStyleSheet("""
            QTableWidget {
                background-color: #1e1e1e;
                color: #ffffff;
                border: 2px solid #ff6b00;
                border-radius: 5px;
                gridline-color: #333333;
                selection-background-color: #ff6b00;
            }
            QTableWidget::item {
                padding: 8px;
                border-bottom: 1px solid #333333;
                background-color: #1e1e1e;
            }
            QTableWidget::item:selected {
                background-color: #ff6b00;
                color: white;
            }
            QHeaderView::section {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 1px solid #ff6b00;
                padding: 8px;
                font-weight: bold;
                font-size: 12px;
            }
        """)
        layout.addWidget(self.users_table)
        
        # Pagination
        pagination_layout = QHBoxLayout()
        pagination_layout.setSpacing(10)
        
        self.prev_btn = QPushButton("← Previous")
        self.prev_btn.setObjectName("secondary")
        self.prev_btn.clicked.connect(self.prev_page)
        self.prev_btn.setStyleSheet("""
            QPushButton#secondary {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 2px solid #ff6b00;
                border-radius: 5px;
                padding: 5px 15px;
                font-weight: bold;
            }
            QPushButton#secondary:hover {
                background-color: #404040;
            }
        """)
        pagination_layout.addWidget(self.prev_btn)
        
        self.page_label = QLabel("Page 1")
        self.page_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.page_label.setStyleSheet("color: #ff6b00; padding: 5px; font-weight: bold;")
        pagination_layout.addWidget(self.page_label)
        
        self.next_btn = QPushButton("Next →")
        self.next_btn.setObjectName("secondary")
        self.next_btn.clicked.connect(self.next_page)
        self.next_btn.setStyleSheet("""
            QPushButton#secondary {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 2px solid #ff6b00;
                border-radius: 5px;
                padding: 5px 15px;
                font-weight: bold;
            }
            QPushButton#secondary:hover {
                background-color: #404040;
            }
        """)
        pagination_layout.addWidget(self.next_btn)
        
        pagination_layout.addStretch()
        layout.addLayout(pagination_layout)
        
        return widget
    
    def create_system_tab(self):
        """Create system statistics tab"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # Stats display with improved styling
        self.stats_text = QTextEdit()
        self.stats_text.setReadOnly(True)
        self.stats_text.setFontFamily("Consolas, Monaco, monospace")
        self.stats_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #00ff00;
                border: 2px solid #ff6b00;
                border-radius: 5px;
                padding: 10px;
                font-size: 11px;
            }
        """)
        layout.addWidget(self.stats_text)
        
        # Button layout
        button_layout = QHBoxLayout()
        button_layout.addStretch()
        
        # Refresh button
        refresh_btn = QPushButton("🔄 Refresh Statistics")
        refresh_btn.setObjectName("secondary")
        refresh_btn.clicked.connect(self.load_system_stats)
        refresh_btn.setMinimumWidth(150)
        refresh_btn.setStyleSheet("""
            QPushButton#secondary {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 2px solid #ff6b00;
                border-radius: 5px;
                padding: 8px 20px;
                font-weight: bold;
            }
            QPushButton#secondary:hover {
                background-color: #404040;
            }
        """)
        button_layout.addWidget(refresh_btn)
        
        layout.addLayout(button_layout)
        
        return widget
    
    def create_logs_tab(self):
        """Create logs viewer tab"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # Controls
        controls_layout = QHBoxLayout()
        
        controls_layout.addWidget(QLabel("Lines:"))
        self.log_lines = QSpinBox()
        self.log_lines.setRange(10, 500)
        self.log_lines.setValue(100)
        self.log_lines.setStyleSheet("""
            QSpinBox {
                background-color: #2d2d2d;
                color: white;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 3px;
            }
        """)
        controls_layout.addWidget(self.log_lines)
        
        controls_layout.addStretch()
        
        refresh_btn = QPushButton("🔄 Refresh Logs")
        refresh_btn.setObjectName("secondary")
        refresh_btn.clicked.connect(self.load_logs)
        refresh_btn.setMinimumWidth(150)
        refresh_btn.setStyleSheet("""
            QPushButton#secondary {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 2px solid #ff6b00;
                border-radius: 5px;
                padding: 8px 20px;
                font-weight: bold;
            }
            QPushButton#secondary:hover {
                background-color: #404040;
            }
        """)
        controls_layout.addWidget(refresh_btn)
        
        layout.addLayout(controls_layout)
        
        # Log display
        self.logs_text = QTextEdit()
        self.logs_text.setReadOnly(True)
        self.logs_text.setFontFamily("Consolas, Monaco, monospace")
        self.logs_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #00ff00;
                border: 2px solid #ff6b00;
                border-radius: 5px;
                padding: 10px;
                font-size: 11px;
            }
        """)
        layout.addWidget(self.logs_text)
        
        return widget
    
    def showEvent(self, event):
        """Handle show event to load data when tab becomes visible"""
        super().showEvent(event)
        self.load_data()
    
    def load_data(self):
        """Load all admin data"""
        self.load_users()
        if self.current_tab == 1:
            self.load_system_stats()
        elif self.current_tab == 2:
            self.load_logs()
    
    def load_users(self):
        """Load users list from database"""
        try:
            if self.db is None:
                self.show_error("Database not available")
                return
            
            # Get users from database
            users = []
            try:
                conn = self.db._get_connection()
                cursor = conn.cursor()
                
                # Check if users table exists
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
                if cursor.fetchone():
                    cursor.execute("SELECT id, username, role, is_active FROM users")
                    db_users = cursor.fetchall()
                    
                    for user in db_users:
                        # Get scan count for user
                        cursor.execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (user[0],))
                        scan_count = cursor.fetchone()[0]
                        users.append({
                            'id': user[0],
                            'username': user[1],
                            'role': user[2] if user[2] else 'user',
                            'is_active': bool(user[3]),
                            'scans': scan_count
                        })
                conn.close()
            except Exception as e:
                print(f"Could not fetch users: {e}")
            
            # If no users found, show demo data
            if not users:
                users = [
                    {'id': 1, 'username': 'admin', 'role': 'admin', 'is_active': True, 'scans': 5},
                    {'id': 2, 'username': 'testuser', 'role': 'user', 'is_active': True, 'scans': 3},
                    {'id': 3, 'username': 'demo', 'role': 'user', 'is_active': True, 'scans': 1},
                ]
            
            # Update table
            self.users_table.setRowCount(len(users))
            
            for i, user in enumerate(users):
                # ID
                id_item = QTableWidgetItem(str(user['id']))
                id_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.users_table.setItem(i, 0, id_item)
                
                # Username
                username_item = QTableWidgetItem(user['username'])
                self.users_table.setItem(i, 1, username_item)
                
                # Role - with color
                role_item = QTableWidgetItem(user['role'].upper())
                if user['role'] == 'admin':
                    role_item.setForeground(QBrush(QColor("#ff6b00")))
                    role_item.setFont(QFont("", -1, QFont.Weight.Bold))
                self.users_table.setItem(i, 2, role_item)
                
                # Status - with color
                status = "Active" if user['is_active'] else "Inactive"
                status_item = QTableWidgetItem(status)
                if user['is_active']:
                    status_item.setForeground(QBrush(QColor("#28a745")))
                else:
                    status_item.setForeground(QBrush(QColor("#dc3545")))
                self.users_table.setItem(i, 3, status_item)
                
                # Scans count
                scans_item = QTableWidgetItem(str(user['scans']))
                scans_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.users_table.setItem(i, 4, scans_item)
                
                # Actions - IMPROVED VISIBILITY
                actions_widget = QWidget()
                actions_layout = QHBoxLayout()
                actions_layout.setContentsMargins(5, 2, 5, 2)
                actions_layout.setSpacing(8)
                
                # Edit Role Button
                edit_btn = QPushButton("✏️ Edit")
                edit_btn.setToolTip("Change user role")
                edit_btn.setMinimumWidth(60)
                edit_btn.setStyleSheet("""
                    QPushButton {
                        background-color: #17a2b8;
                        color: white;
                        border: none;
                        border-radius: 4px;
                        padding: 5px 8px;
                        font-weight: bold;
                        font-size: 11px;
                    }
                    QPushButton:hover {
                        background-color: #138496;
                    }
                """)
                edit_btn.clicked.connect(lambda checked, u=user: self.edit_user_role(u))
                actions_layout.addWidget(edit_btn)
                
                # Toggle Status Button
                toggle_text = "🔴 Suspend" if user['is_active'] else "🟢 Activate"
                toggle_btn = QPushButton(toggle_text)
                toggle_btn.setToolTip("Suspend/Activate user account")
                toggle_btn.setMinimumWidth(70)
                toggle_btn.setStyleSheet("""
                    QPushButton {
                        background-color: #ffc107;
                        color: #1e1e1e;
                        border: none;
                        border-radius: 4px;
                        padding: 5px 8px;
                        font-weight: bold;
                        font-size: 11px;
                    }
                    QPushButton:hover {
                        background-color: #e0a800;
                    }
                """)
                toggle_btn.clicked.connect(lambda checked, u=user: self.toggle_user_status(u))
                actions_layout.addWidget(toggle_btn)
                
                # Delete Button
                delete_btn = QPushButton("🗑️ Delete")
                delete_btn.setToolTip("Delete user account")
                delete_btn.setMinimumWidth(60)
                delete_btn.setStyleSheet("""
                    QPushButton {
                        background-color: #dc3545;
                        color: white;
                        border: none;
                        border-radius: 4px;
                        padding: 5px 8px;
                        font-weight: bold;
                        font-size: 11px;
                    }
                    QPushButton:hover {
                        background-color: #c82333;
                    }
                """)
                delete_btn.clicked.connect(lambda checked, u=user: self.delete_user(u))
                actions_layout.addWidget(delete_btn)
                
                actions_widget.setLayout(actions_layout)
                self.users_table.setCellWidget(i, 5, actions_widget)
            
            self.page_label.setText(f"Page {self.current_page} of {self.total_pages}")
            
        except Exception as e:
            print(f"Error loading users: {e}")
            self.show_error(f"Failed to load users: {str(e)}")
    
    def edit_user_role(self, user):
        """Edit user role"""
        from PyQt6.QtWidgets import QInputDialog
        
        roles = ["user", "admin"]
        current_role = user['role']
        
        role, ok = QInputDialog.getItem(
            self, 
            "Edit User Role", 
            f"Select new role for user '{user['username']}':",
            roles,
            roles.index(current_role) if current_role in roles else 0,
            False
        )
        
        if ok and role:
            # Update role in database
            try:
                if self.db:
                    conn = self.db._get_connection()
                    cursor = conn.cursor()
                    cursor.execute("UPDATE users SET role = ? WHERE id = ?", (role, user['id']))
                    conn.commit()
                    conn.close()
                    QMessageBox.information(self, "Success", f"User '{user['username']}' role updated to '{role}'")
                    self.load_users()
                else:
                    QMessageBox.information(self, "Demo Mode", f"Would update user '{user['username']}' role to '{role}'")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to update role: {str(e)}")
    
    def toggle_user_status(self, user):
        """Toggle user active status"""
        new_status = not user['is_active']
        status_text = "activate" if new_status else "suspend"
        
        reply = QMessageBox.question(
            self,
            "Confirm Action",
            f"Are you sure you want to {status_text} user '{user['username']}'?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            try:
                if self.db:
                    conn = self.db._get_connection()
                    cursor = conn.cursor()
                    cursor.execute("UPDATE users SET is_active = ? WHERE id = ?", (1 if new_status else 0, user['id']))
                    conn.commit()
                    conn.close()
                    QMessageBox.information(self, "Success", f"User '{user['username']}' {status_text}d")
                    self.load_users()
                else:
                    QMessageBox.information(self, "Demo Mode", f"Would {status_text} user '{user['username']}'")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to update status: {str(e)}")
    
    def delete_user(self, user):
        """Delete a user"""
        reply = QMessageBox.question(
            self,
            "Confirm Delete",
            f"Are you sure you want to DELETE user '{user['username']}'?\nThis action cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            try:
                if self.db:
                    conn = self.db._get_connection()
                    cursor = conn.cursor()
                    cursor.execute("DELETE FROM users WHERE id = ?", (user['id'],))
                    conn.commit()
                    conn.close()
                    QMessageBox.information(self, "Success", f"User '{user['username']}' deleted")
                    self.load_users()
                else:
                    QMessageBox.information(self, "Demo Mode", f"Would delete user '{user['username']}'")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to delete user: {str(e)}")
    
    def load_system_stats(self):
        """Load system statistics"""
        try:
            if self.db is None:
                self.stats_text.setText("Database not available")
                return
            
            # Get statistics
            stats = self.db.get_scan_statistics()
            
            # Get additional stats
            conn = self.db._get_connection()
            cursor = conn.cursor()
            
            # Get user count
            cursor.execute("SELECT COUNT(*) FROM users")
            total_users = cursor.fetchone()[0]
            
            # Get admin count
            cursor.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'")
            admin_count = cursor.fetchone()[0]
            
            # Get scan count by type
            cursor.execute("SELECT status, COUNT(*) FROM scans GROUP BY status")
            scan_status = cursor.fetchall()
            
            # Get vulnerability count by type
            cursor.execute("SELECT vulnerability_type, COUNT(*) FROM vulnerabilities GROUP BY vulnerability_type LIMIT 10")
            vuln_types = cursor.fetchall()
            
            conn.close()
            
            stats_text = f"""
╔══════════════════════════════════════════════════════════════════════════════════╗
║                              SYSTEM STATISTICS                                   ║
╚══════════════════════════════════════════════════════════════════════════════════╝

📊 USER STATISTICS
{'─'*70}
  👥 Total Users: {total_users}
  👑 Administrators: {admin_count}
  👤 Regular Users: {total_users - admin_count}

🔍 SCAN STATISTICS
{'─'*70}
  📈 Total Scans: {stats.get('total_scans', 0)}
  ✅ Completed: {stats.get('completed_scans', 0)}
  🏃 Running: {stats.get('running_scans', 0)}
  ❌ Failed: {stats.get('failed_scans', 0)}
  📊 Success Rate: {stats.get('success_rate', 0):.1f}%

  📋 Status Breakdown:
"""
            for status, count in scan_status:
                stats_text += f"     • {status.capitalize()}: {count}\n"
            
            stats_text += f"""
🐞 VULNERABILITY STATISTICS
{'─'*70}
  🐛 Total Vulnerabilities: {stats.get('total_vulnerabilities', 0)}
  
  🔴 By Severity:
     • Critical: {stats.get('severity_breakdown', {}).get('critical', 0)}
     • High: {stats.get('severity_breakdown', {}).get('high', 0)}
     • Medium: {stats.get('severity_breakdown', {}).get('medium', 0)}
     • Low: {stats.get('severity_breakdown', {}).get('low', 0)}
     • Info: {stats.get('severity_breakdown', {}).get('info', 0)}

  📝 Top Vulnerability Types:
"""
            for vuln_type, count in vuln_types[:5]:
                stats_text += f"     • {vuln_type}: {count}\n"
            
            stats_text += f"""
📁 DATABASE INFO
{'─'*70}
  💾 Database Size: {self.get_db_size()}
  🕐 Last Updated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

🖥️ SYSTEM INFO
{'─'*70}
  🐍 Python Version: {sys.version.split()[0]}
  📦 PyQt6: Installed
  🗄️ SQLite: {sqlite3.sqlite_version}
"""
            self.stats_text.setText(stats_text)
            
        except Exception as e:
            print(f"Error loading system stats: {e}")
            self.stats_text.setText(f"Error loading statistics: {str(e)}")
    
    def load_logs(self):
        """Load system logs"""
        try:
            logs_dir = str(app_data_path("logs"))
            if not os.path.exists(logs_dir):
                self.logs_text.setText("📁 Logs directory not found")
                return
            
            # Get all log files
            log_files = [f for f in os.listdir(logs_dir) if f.endswith('.log')]
            if not log_files:
                self.logs_text.setText("📄 No log files found")
                return
            
            # Get the most recent log file
            log_files.sort(reverse=True)
            latest_log = os.path.join(logs_dir, log_files[0])
            
            # Read last N lines
            lines = []
            with open(latest_log, 'r', encoding='utf-8') as f:
                all_lines = f.readlines()
                lines = all_lines[-self.log_lines.value():]
            
            log_text = f"📋 Log file: {log_files[0]}\n"
            log_text += "="*70 + "\n\n"
            log_text += "".join(lines)
            
            self.logs_text.setText(log_text)
            
        except Exception as e:
            self.logs_text.setText(f"❌ Error loading logs: {str(e)}")
    
    def get_db_size(self):
        """Get database file size"""
        try:
            import os
            db_path = str(database_path())
            if os.path.exists(db_path):
                size = os.path.getsize(db_path)
                if size < 1024:
                    return f"{size} bytes"
                elif size < 1024 * 1024:
                    return f"{size / 1024:.1f} KB"
                else:
                    return f"{size / (1024 * 1024):.1f} MB"
            return "N/A"
        except:
            return "N/A"
    
    def prev_page(self):
        """Go to previous page"""
        if self.current_page > 1:
            self.current_page -= 1
            self.load_users()
    
    def next_page(self):
        """Go to next page"""
        if self.current_page < self.total_pages:
            self.current_page += 1
            self.load_users()
    
    def show_error(self, message):
        """Show error message in stats panel"""
        self.stats_text.setText(f"❌ ERROR: {message}")