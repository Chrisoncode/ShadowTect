"""
Logger Widget - Real-time log viewer
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QTextEdit,
                             QPushButton, QLabel, QComboBox, QCheckBox,
                             QFileDialog, QGroupBox, QMessageBox)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QDateTime
from PyQt6.QtGui import QTextCursor, QColor, QTextCharFormat
from datetime import datetime
from app.paths import app_data_path
import os

class LogViewer(QWidget):
    """Real-time log viewer widget"""
    
    log_updated = pyqtSignal(str)
    
    def __init__(self, log_manager=None, parent=None):
        super().__init__(parent)
        self.log_manager = log_manager
        self.log_buffer = []
        self.filter_level = "ALL"
        self.auto_scroll = True
        self.log_file_path = None
        self.init_ui()
        
        # Update timer
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.refresh_logs)
        self.update_timer.start(2000)  # Update every 2 seconds
    
    def init_ui(self):
        layout = QVBoxLayout()
        
        # Controls
        controls_layout = QHBoxLayout()
        
        # Log level filter
        filter_label = QLabel("Filter:")
        controls_layout.addWidget(filter_label)
        
        self.level_filter = QComboBox()
        self.level_filter.addItems(["ALL", "INFO", "WARNING", "ERROR"])
        self.level_filter.currentTextChanged.connect(self.change_filter)
        controls_layout.addWidget(self.level_filter)
        
        controls_layout.addStretch()
        
        # Auto-scroll checkbox
        self.auto_scroll_cb = QCheckBox("Auto-scroll")
        self.auto_scroll_cb.setChecked(True)
        self.auto_scroll_cb.stateChanged.connect(self.toggle_auto_scroll)
        controls_layout.addWidget(self.auto_scroll_cb)
        
        # Clear button
        clear_btn = QPushButton("Clear")
        clear_btn.setObjectName("secondary")
        clear_btn.clicked.connect(self.clear_logs)
        controls_layout.addWidget(clear_btn)
        
        # Export button
        export_btn = QPushButton("Export")
        export_btn.setObjectName("secondary")
        export_btn.clicked.connect(self.export_logs)
        controls_layout.addWidget(export_btn)
        
        layout.addLayout(controls_layout)
        
        # Log display
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setFontFamily("Consolas, Monaco, monospace")
        layout.addWidget(self.log_text)
        
        # Statistics
        stats_group = QGroupBox("Statistics")
        stats_group.setStyleSheet("QGroupBox { color: #ff6b00; }")
        stats_layout = QHBoxLayout()
        
        self.info_count = QLabel("INFO: 0")
        self.info_count.setStyleSheet("color: #17a2b8;")
        stats_layout.addWidget(self.info_count)
        
        self.warning_count = QLabel("WARN: 0")
        self.warning_count.setStyleSheet("color: #ffc107;")
        stats_layout.addWidget(self.warning_count)
        
        self.error_count = QLabel("ERROR: 0")
        self.error_count.setStyleSheet("color: #dc3545;")
        stats_layout.addWidget(self.error_count)
        
        stats_layout.addStretch()
        
        stats_group.setLayout(stats_layout)
        layout.addWidget(stats_group)
        
        self.setLayout(layout)
        
        # Find the most recent log file
        self.find_log_file()
    
    def find_log_file(self):
        """Find the most recent log file"""
        logs_dir = str(app_data_path("logs"))
        if os.path.exists(logs_dir):
            log_files = [f for f in os.listdir(logs_dir) if f.endswith('.log')]
            if log_files:
                # Get the most recent log file
                log_files.sort(reverse=True)
                self.log_file_path = os.path.join(logs_dir, log_files[0])
    
    def refresh_logs(self):
        """Refresh logs from file"""
        if self.log_file_path and os.path.exists(self.log_file_path):
            try:
                with open(self.log_file_path, 'r') as f:
                    lines = f.readlines()
                    # Get last 100 lines
                    for line in lines[-100:]:
                        self.add_log_entry(line.strip())
            except Exception as e:
                # Add local timestamp if file read fails
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.add_log_entry(f"[{timestamp}] [WARNING] Failed to read log file: {str(e)}")
    
    def add_log_entry(self, line):
        """Add a log entry with proper formatting"""
        # Skip empty lines
        if not line:
            return
        
        # Determine log level
        level = "INFO"
        if "WARNING" in line or "WARN" in line:
            level = "WARNING"
        elif "ERROR" in line:
            level = "ERROR"
        
        # Apply filter
        if self.filter_level != "ALL" and level != self.filter_level:
            return
        
        # Format the line
        formatted_line = line.strip()
        
        # Add to buffer
        self.log_buffer.append((formatted_line, level))
        
        # Keep buffer size reasonable
        if len(self.log_buffer) > 1000:
            self.log_buffer = self.log_buffer[-1000:]
        
        # Update display
        self.update_display()
        
        # Update statistics
        self.update_statistics()
    
    def update_display(self):
        """Update the log display"""
        # Get scrollbar and check if it exists
        scrollbar = self.log_text.verticalScrollBar()
        
        # Check if scrollbar exists before using it
        at_bottom = False
        if scrollbar is not None:
            at_bottom = scrollbar.value() == scrollbar.maximum()
        
        # Clear and rebuild
        self.log_text.clear()
        
        for line, level in self.log_buffer:
            # Set format
            format = QTextCharFormat()
            if level == "INFO":
                format.setForeground(QColor("#17a2b8"))
            elif level == "WARNING":
                format.setForeground(QColor("#ffc107"))
            elif level == "ERROR":
                format.setForeground(QColor("#dc3545"))
            else:
                format.setForeground(QColor("#ffffff"))
            
            # Insert text
            cursor = self.log_text.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.End)
            cursor.insertText(line + "\n", format)
        
        # Auto-scroll if enabled and scrollbar exists
        if self.auto_scroll and at_bottom and scrollbar is not None:
            self.log_text.moveCursor(QTextCursor.MoveOperation.End)
    
    def update_statistics(self):
        """Update statistics counters"""
        info_count = sum(1 for _, level in self.log_buffer if level == "INFO")
        warning_count = sum(1 for _, level in self.log_buffer if level == "WARNING")
        error_count = sum(1 for _, level in self.log_buffer if level == "ERROR")
        
        self.info_count.setText(f"INFO: {info_count}")
        self.warning_count.setText(f"WARN: {warning_count}")
        self.error_count.setText(f"ERROR: {error_count}")
    
    def change_filter(self, level):
        """Change the log level filter"""
        self.filter_level = level
        self.update_display()
    
    def toggle_auto_scroll(self, state):
        """Toggle auto-scroll"""
        self.auto_scroll = state == Qt.CheckState.Checked.value
    
    def clear_logs(self):
        """Clear all logs"""
        self.log_buffer = []
        self.log_text.clear()
        self.update_statistics()
        self.log_updated.emit("Logs cleared")
    
    def export_logs(self):
        """Export logs to file"""
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Export Logs",
            f"shadowtect_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            "Text Files (*.txt);;All Files (*)"
        )
        
        if filename:
            try:
                with open(filename, 'w') as f:
                    for line, _ in self.log_buffer:
                        f.write(line + "\n")
                
                self.log_updated.emit(f"Logs exported to {filename}")
                QMessageBox.information(self, "Success", f"Logs exported to {filename}")
            except Exception as e:
                self.log_updated.emit(f"Failed to export logs: {str(e)}")
                QMessageBox.critical(self, "Error", f"Failed to export logs: {str(e)}")