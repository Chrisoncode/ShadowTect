"""
Report Preview Dialog
"""
from PyQt6.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QLabel,
                             QPushButton, QTextEdit, QMessageBox)
from PyQt6.QtCore import Qt
from datetime import datetime

class ReportPreviewDialog(QDialog):
    """Dialog for previewing reports"""
    
    def __init__(self, report_info, report_data, parent=None):
        super().__init__(parent)
        self.report_info = report_info
        self.report_data = report_data
        self.setWindowTitle(f"Report Preview - {report_info.get('id', 'Unknown')}")
        self.setModal(True)
        self.resize(800, 600)
        self.init_ui()
    
    def init_ui(self):
        layout = QVBoxLayout()
        
        # Header
        header = QLabel(f"Report: {self.report_info.get('id', 'Unknown')}")
        header.setStyleSheet("font-size: 14px; font-weight: bold; color: #ff6b00;")
        layout.addWidget(header)
        
        # Info
        info_text = QLabel(
            f"Target: {self.report_info.get('target', 'N/A')}\n"
            f"Format: {self.report_info.get('format', 'N/A').upper()}\n"
            f"Generated: {self.report_info.get('created_at', 'N/A')}"
        )
        info_text.setStyleSheet("padding: 5px; background-color: #2d2d2d; border-radius: 3px;")
        layout.addWidget(info_text)
        
        # Preview area
        if self.report_info.get('format') in ['html', 'txt', 'json']:
            self.preview_text = QTextEdit()
            try:
                content = self.report_data.decode('utf-8')
                
                # Truncate if too long
                if len(content) > 10000:
                    content = content[:10000] + "\n\n... (content truncated for preview)"
                
                self.preview_text.setText(content)
            except:
                self.preview_text.setText("Binary content - cannot display preview")
            self.preview_text.setReadOnly(True)
            layout.addWidget(self.preview_text)
        else:
            # For PDF, show placeholder
            placeholder = QLabel(
                "PDF Preview not available in this dialog.\n"
                "Use 'Download' to view the full PDF with an external viewer."
            )
            placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
            placeholder.setStyleSheet("border: 1px solid #ff6b00; padding: 20px;")
            layout.addWidget(placeholder)
        
        # Buttons
        btn_layout = QHBoxLayout()
        
        download_btn = QPushButton("Download")
        download_btn.setObjectName("success")
        download_btn.clicked.connect(self.download_report)
        btn_layout.addWidget(download_btn)
        
        close_btn = QPushButton("Close")
        close_btn.setObjectName("secondary")
        close_btn.clicked.connect(self.accept)
        btn_layout.addWidget(close_btn)
        
        layout.addLayout(btn_layout)
        
        self.setLayout(layout)
    
    def download_report(self):
        """Download the report"""
        from PyQt6.QtWidgets import QFileDialog
        
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Save Report",
            f"shadowtect_report_{self.report_info.get('id', 'unknown')}.{self.report_info.get('format', 'txt')}",
            f"{self.report_info.get('format', 'TXT').upper()} Files (*.{self.report_info.get('format', 'txt')});;All Files (*)"
        )
        
        if filename:
            try:
                with open(filename, 'wb') as f:
                    f.write(self.report_data)
                QMessageBox.information(self, "Success", f"Report saved to {filename}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to save report: {str(e)}")