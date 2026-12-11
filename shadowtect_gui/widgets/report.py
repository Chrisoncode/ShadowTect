"""
Report Widget - Report generation and management
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QPushButton, QTableWidget, QTableWidgetItem,
                             QComboBox, QGroupBox, QMessageBox, QFileDialog,
                             QProgressBar, QHeaderView, QFrame)
from PyQt6.QtCore import Qt, pyqtSignal, QThread, QSize
from PyQt6.QtGui import QColor, QBrush, QFont, QIcon
import os
import json
import shutil
from datetime import datetime
from app.paths import reports_dir


class ReportGenerationThread(QThread):
    """Background thread for report generation"""
    
    progress_updated = pyqtSignal(int)
    report_ready = pyqtSignal(str)
    error_occurred = pyqtSignal(str)
    
    def __init__(self, db, scan_id, format, reports_dir):
        super().__init__()
        self.db = db
        self.scan_id = scan_id
        self.format = format
        self.reports_dir = reports_dir
    
    def run(self):
        try:
            self.progress_updated.emit(20)
            
            if self.db is None:
                self.error_occurred.emit("Database not available")
                return
            
            scan = self.db.get_scan_by_scan_id(self.scan_id)
            self.progress_updated.emit(40)
            
            vulnerabilities = self.db.get_vulnerabilities(scan['id'])
            self.progress_updated.emit(60)
            
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"report_{self.scan_id}_{timestamp}.{self.format}"
            filepath = os.path.join(self.reports_dir, filename)
            
            if self.format == 'json':
                report_data = {
                    "scan": scan,
                    "vulnerabilities": vulnerabilities,
                    "generated_at": datetime.now().isoformat()
                }
                with open(filepath, 'w') as f:
                    json.dump(report_data, f, indent=2)
                    
            elif self.format == 'html':
                html = self._generate_html_report(scan, vulnerabilities)
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(html)
            else:
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(self._generate_text_report(scan, vulnerabilities))
            
            self.progress_updated.emit(100)
            self.report_ready.emit(filename)
            
        except ValueError as e:
            self.error_occurred.emit(f"Scan not found: {str(e)}")
        except Exception as e:
            self.error_occurred.emit(str(e))
    
    def _generate_html_report(self, scan, vulnerabilities):
        """Generate HTML report"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Scan Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .header {{ background: #ff6b00; color: white; padding: 20px; border-radius: 5px; }}
        .vuln {{ margin: 10px 0; padding: 15px; border-left: 4px solid #ff6b00; background: white; border-radius: 3px; }}
        .critical {{ border-color: #dc3545; }}
        .high {{ border-color: #ff6b00; }}
        .medium {{ border-color: #ffc107; }}
        .low {{ border-color: #17a2b8; }}
        .info {{ border-color: #6c757d; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background-color: #ff6b00; color: white; }}
    </style>
</head>
<body>
    <div class="header">
        <h1> ShadowTect Scan Report</h1>
        <p>Target: {scan.get('target_url', 'N/A')}</p>
        <p>Scan ID: {self.scan_id}</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
    
    <h2> Summary</h2>
    <table>
        <tr><th>Total Vulnerabilities</th><td>{len(vulnerabilities)}</td></tr>
        <tr><th>URLs Discovered</th><td>{scan.get('total_urls_discovered', 0)}</td></tr>
        <tr><th>Vulnerabilities Found</th><td>{scan.get('vulnerabilities_found', 0)}</td></tr>
        <tr><th>Scan Duration</th><td>{scan.get('scan_duration', 'N/A')} seconds</td></tr>
        <tr><th>Status</th><td>{scan.get('status', 'N/A')}</td></tr>
     </table>
    
    <h2>Vulnerabilities Found ({len(vulnerabilities)})</h2>
"""
        if not vulnerabilities:
            html += "<p>No vulnerabilities found.</p>"
        else:
            for v in vulnerabilities:
                severity = v.get('severity', 'info')
                vuln_type = v.get('vulnerability_type', v.get('type', 'Unknown'))
                html += f"""
    <div class="vuln {severity}">
        <h3>{vuln_type} <span style="color: #ff6b00;">({severity.upper()})</span></h3>
        <p><strong>URL:</strong> {v.get('url', 'N/A')}</p>
        <p><strong>Parameter:</strong> {v.get('parameter', 'N/A')}</p>
        <p><strong>Method:</strong> {v.get('http_method', 'N/A')}</p>
        <p><strong>Description:</strong> {v.get('description', 'N/A')}</p>
        <p><strong>Confidence:</strong> {v.get('confidence', 'medium')}</p>
    </div>
"""
        html += "</body></html>"
        return html
    
    def _generate_text_report(self, scan, vulnerabilities):
        """Generate text report"""
        text = f"""
{'='*60}
SHADOWTECT SCAN REPORT
{'='*60}

Target: {scan.get('target_url', 'N/A')}
Scan ID: {self.scan_id}
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

 SUMMARY
{'-'*40}
Total Vulnerabilities: {len(vulnerabilities)}
URLs Discovered: {scan.get('total_urls_discovered', 0)}
Vulnerabilities Found: {scan.get('vulnerabilities_found', 0)}
Scan Duration: {scan.get('scan_duration', 'N/A')} seconds
Status: {scan.get('status', 'N/A')}

 VULNERABILITIES FOUND
{'-'*40}
"""
        if not vulnerabilities:
            text += "\n No vulnerabilities found.\n"
        else:
            for i, v in enumerate(vulnerabilities, 1):
                vuln_type = v.get('vulnerability_type', v.get('type', 'Unknown'))
                text += f"""
{i}. {vuln_type} ({v.get('severity', 'info').upper()})
   URL: {v.get('url', 'N/A')}
   Parameter: {v.get('parameter', 'N/A')}
   Method: {v.get('http_method', 'N/A')}
   Description: {v.get('description', 'N/A')}
   Confidence: {v.get('confidence', 'medium')}
"""
        return text


class ReportWidget(QWidget):
    """Report generation and management widget"""
    
    def __init__(self, db=None, parent=None):
        super().__init__(parent)
        self.db = db
        self.current_report_id = None
        self.reports_dir = str(reports_dir(gui_reports=True))
        
        # Create reports directory if it doesn't exist
        try:
            os.makedirs(self.reports_dir, exist_ok=True)
        except Exception as e:
            print(f"⚠️ Could not create reports directory: {e}")
        
        self.init_ui()
        
        if self.db is not None:
            self.load_scans()
        else:
            print("⚠️ Report widget initialized without database")
            self.scan_combo.addItem("No database connection", None)
        
        self.load_reports()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(15)
        layout.setContentsMargins(15, 15, 15, 15)
        
        # Header
        header = QLabel(" Report Generator")
        header.setStyleSheet("font-size: 20px; font-weight: bold; color: #ff6b00; padding: 10px 0;")
        layout.addWidget(header)
        
        # Report generation section
        gen_group = QGroupBox("Generate New Report")
        gen_group.setStyleSheet("""
            QGroupBox {
                color: #ff6b00;
                font-weight: bold;
                border: 2px solid #ff6b00;
                border-radius: 8px;
                margin-top: 10px;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 10px;
            }
        """)
        gen_layout = QVBoxLayout()
        gen_layout.setSpacing(15)
        
        # Scan selection
        scan_layout = QHBoxLayout()
        scan_layout.setSpacing(10)
        scan_layout.addWidget(QLabel("Select Scan:"))
        
        self.scan_combo = QComboBox()
        self.scan_combo.setMinimumWidth(400)
        self.scan_combo.setStyleSheet("""
            QComboBox {
                background-color: #2d2d2d;
                color: white;
                border: 1px solid #ff6b00;
                border-radius: 4px;
                padding: 8px;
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
        """)
        scan_layout.addWidget(self.scan_combo)
        
        self.refresh_scans_btn = QPushButton("Refresh")
        self.refresh_scans_btn.setMinimumWidth(100)
        self.refresh_scans_btn.clicked.connect(self.load_scans)
        self.refresh_scans_btn.setStyleSheet("""
            QPushButton {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 1px solid #ff6b00;
                border-radius: 4px;
                padding: 8px 15px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #3d3d3d;
            }
        """)
        scan_layout.addWidget(self.refresh_scans_btn)
        
        gen_layout.addLayout(scan_layout)
        
        # Format selection
        format_layout = QHBoxLayout()
        format_layout.setSpacing(10)
        format_layout.addWidget(QLabel("Report Format:"))
        
        self.format_combo = QComboBox()
        self.format_combo.addItems(["html", "json", "txt"])
        self.format_combo.setMinimumWidth(150)
        self.format_combo.setStyleSheet("""
            QComboBox {
                background-color: #2d2d2d;
                color: white;
                border: 1px solid #ff6b00;
                border-radius: 4px;
                padding: 8px;
            }
        """)
        format_layout.addWidget(self.format_combo)
        format_layout.addStretch()
        
        gen_layout.addLayout(format_layout)
        
        # Generate button and progress
        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(10)
        
        self.generate_btn = QPushButton("Generate Report")
        self.generate_btn.setMinimumHeight(40)
        self.generate_btn.setMinimumWidth(150)
        self.generate_btn.clicked.connect(self.generate_report)
        self.generate_btn.setStyleSheet("""
            QPushButton {
                background-color: #ff6b00;
                color: white;
                border: none;
                border-radius: 6px;
                padding: 10px 20px;
                font-weight: bold;
                font-size: 13px;
            }
            QPushButton:hover {
                background-color: #ff8533;
            }
            QPushButton:disabled {
                background-color: #6c757d;
            }
        """)
        btn_layout.addWidget(self.generate_btn)
        
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setFixedHeight(30)
        self.progress_bar.setStyleSheet("""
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
        """)
        btn_layout.addWidget(self.progress_bar)
        
        gen_layout.addLayout(btn_layout)
        
        gen_group.setLayout(gen_layout)
        layout.addWidget(gen_group)
        
        # Reports list section
        list_group = QGroupBox("Generated Reports")
        list_group.setStyleSheet("""
            QGroupBox {
                color: #ff6b00;
                font-weight: bold;
                border: 2px solid #ff6b00;
                border-radius: 8px;
                margin-top: 10px;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 10px;
            }
        """)
        list_layout = QVBoxLayout()
        list_layout.setSpacing(10)
        
        # Reports table - Disabled alternating row colors
        self.reports_table = QTableWidget()
        self.reports_table.setColumnCount(5)
        self.reports_table.setHorizontalHeaderLabels([
            "Report ID", "Scan Target", "Format", "Generated", "Actions"
        ])
        
        # Disable alternating row colors to prevent white lines
        self.reports_table.setAlternatingRowColors(False)
        self.reports_table.setShowGrid(False)
        self.reports_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        
        # Set table properties
        self.reports_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.reports_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        
        # Set column widths
        header = self.reports_table.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
            header.resizeSection(4, 220)  # Fixed width for actions column
        
        # Table styling - Dark theme with no white lines
        self.reports_table.setStyleSheet("""
            QTableWidget {
                background-color: #1e1e1e;
                color: #ffffff;
                border: 1px solid #ff6b00;
                border-radius: 5px;
                gridline-color: #333333;
                selection-background-color: #ff6b00;
            }
            QTableWidget::item {
                padding: 10px 8px;
                border-bottom: 1px solid #333333;
                background-color: #1e1e1e;
                color: #ffffff;
            }
            QTableWidget::item:selected {
                background-color: #ff6b00;
                color: white;
            }
            QHeaderView::section {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 1px solid #ff6b00;
                padding: 10px;
                font-weight: bold;
                font-size: 12px;
            }
        """)
        
        list_layout.addWidget(self.reports_table)
        
        # Refresh button
        refresh_btn = QPushButton("🔄 Refresh List")
        refresh_btn.setMinimumWidth(120)
        refresh_btn.setMinimumHeight(35)
        refresh_btn.clicked.connect(self.load_reports)
        refresh_btn.setStyleSheet("""
            QPushButton {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 1px solid #ff6b00;
                border-radius: 4px;
                padding: 8px 15px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #3d3d3d;
            }
        """)
        
        button_layout = QHBoxLayout()
        button_layout.addStretch()
        button_layout.addWidget(refresh_btn)
        list_layout.addLayout(button_layout)
        
        list_group.setLayout(list_layout)
        layout.addWidget(list_group)
        
        self.setLayout(layout)
    
    def load_scans(self):
        """Load completed scans into combo box"""
        if self.db is None:
            print("⚠️ Cannot load scans: Database not available")
            self.scan_combo.clear()
            self.scan_combo.addItem("Database not connected", None)
            return
        
        try:
            scans = self.db.get_scans_by_status("completed", user_id=1)
            
            self.scan_combo.clear()
            if not scans:
                self.scan_combo.addItem("No completed scans found", None)
            else:
                for scan in scans:
                    target = scan.get('target_url', 'Unknown')
                    created = scan.get('created_at', 'Unknown')
                    if created and len(created) > 19:
                        created = created[:19]
                    display_text = f"{target} - {created}"
                    self.scan_combo.addItem(display_text, scan.get('scan_id'))
                    
        except AttributeError as e:
            print(f" Database method error: {e}")
            self.scan_combo.clear()
            self.scan_combo.addItem("Database error", None)
        except Exception as e:
            print(f"Failed to load scans: {e}")
            self.scan_combo.clear()
            self.scan_combo.addItem("Failed to load scans", None)
    
    def load_reports(self):
        """Load generated reports from reports directory"""
        try:
            reports = []
            if os.path.exists(self.reports_dir):
                for filename in os.listdir(self.reports_dir):
                    if filename.startswith('report_') and filename.endswith(('.html', '.json', '.txt')):
                        filepath = os.path.join(self.reports_dir, filename)
                        file_stats = os.stat(filepath)
                        
                        target = "Unknown"
                        parts = filename.split('_')
                        if len(parts) > 2 and self.db is not None:
                            scan_id = parts[1]
                            try:
                                scan = self.db.get_scan_by_scan_id(scan_id)
                                if scan:
                                    target = scan.get('target_url', 'Unknown')
                            except:
                                pass
                        
                        reports.append({
                            'id': filename,
                            'target': target,
                            'format': filename.split('.')[-1],
                            'created_at': datetime.fromtimestamp(file_stats.st_ctime).isoformat(),
                            'size': file_stats.st_size
                        })
            
            reports.sort(key=lambda x: x['created_at'], reverse=True)
            
            self.reports_table.setRowCount(len(reports))
            
            for i, report in enumerate(reports):
                # Report ID (truncated for display)
                report_id = report['id']
                if len(report_id) > 40:
                    report_id = report_id[:37] + "..."
                id_item = QTableWidgetItem(report_id)
                id_item.setToolTip(report['id'])
                self.reports_table.setItem(i, 0, id_item)
                
                # Scan Target
                target_item = QTableWidgetItem(report['target'])
                self.reports_table.setItem(i, 1, target_item)
                
                # Format
                format_item = QTableWidgetItem(report['format'].upper())
                if report['format'] == 'html':
                    format_item.setForeground(QBrush(QColor("#ff6b00")))
                    format_item.setFont(QFont("", -1, QFont.Weight.Bold))
                elif report['format'] == 'json':
                    format_item.setForeground(QBrush(QColor("#17a2b8")))
                else:
                    format_item.setForeground(QBrush(QColor("#6c757d")))
                format_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.reports_table.setItem(i, 2, format_item)
                
                # Generated date
                created = report['created_at'][:19].replace('T', ' ')
                date_item = QTableWidgetItem(created)
                self.reports_table.setItem(i, 3, date_item)
                
                # Actions - Fixed with proper buttons
                actions_widget = QWidget()
                actions_layout = QHBoxLayout()
                actions_layout.setContentsMargins(5, 5, 5, 5)
                actions_layout.setSpacing(8)
                
                # Download button
                download_btn = QPushButton("Download")
                download_btn.setMinimumWidth(85)
                download_btn.setMinimumHeight(32)
                download_btn.setCursor(Qt.CursorShape.PointingHandCursor)
                download_btn.clicked.connect(lambda checked, r=report: self.download_report(r))
                download_btn.setStyleSheet("""
                    QPushButton {
                        background-color: #28a745;
                        color: white;
                        border: none;
                        border-radius: 4px;
                        padding: 6px 12px;
                        font-weight: bold;
                        font-size: 11px;
                    }
                    QPushButton:hover {
                        background-color: #34ce57;
                    }
                """)
                actions_layout.addWidget(download_btn)
                
                # Preview button
                preview_btn = QPushButton("Preview")
                preview_btn.setMinimumWidth(75)
                preview_btn.setMinimumHeight(32)
                preview_btn.setCursor(Qt.CursorShape.PointingHandCursor)
                preview_btn.clicked.connect(lambda checked, r=report: self.preview_report(r))
                preview_btn.setStyleSheet("""
                    QPushButton {
                        background-color: #17a2b8;
                        color: white;
                        border: none;
                        border-radius: 4px;
                        padding: 6px 12px;
                        font-weight: bold;
                        font-size: 11px;
                    }
                    QPushButton:hover {
                        background-color: #1fc8e0;
                    }
                """)
                actions_layout.addWidget(preview_btn)
                
                # Delete button
                delete_btn = QPushButton("Delete")
                delete_btn.setMinimumWidth(70)
                delete_btn.setMinimumHeight(32)
                delete_btn.setCursor(Qt.CursorShape.PointingHandCursor)
                delete_btn.clicked.connect(lambda checked, r=report: self.delete_report(r))
                delete_btn.setStyleSheet("""
                    QPushButton {
                        background-color: #dc3545;
                        color: white;
                        border: none;
                        border-radius: 4px;
                        padding: 6px 12px;
                        font-weight: bold;
                        font-size: 11px;
                    }
                    QPushButton:hover {
                        background-color: #e05a6a;
                    }
                """)
                actions_layout.addWidget(delete_btn)
                
                actions_layout.addStretch()
                actions_widget.setLayout(actions_layout)
                self.reports_table.setCellWidget(i, 4, actions_widget)
            
            # FIXED: Set row heights for each row individually
            for row in range(self.reports_table.rowCount()):
                self.reports_table.setRowHeight(row, 58)
                
        except Exception as e:
            print(f"❌ Failed to load reports: {e}")
    
    def generate_report(self):
        """Generate a new report"""
        if self.db is None:
            QMessageBox.warning(self, "Error", "Database not available")
            return
        
        scan_id = self.scan_combo.currentData()
        if not scan_id:
            QMessageBox.warning(self, "Error", "Please select a scan")
            return
        
        format = self.format_combo.currentText().lower()
        
        self.generate_btn.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        
        self.gen_thread = ReportGenerationThread(self.db, scan_id, format, self.reports_dir)
        self.gen_thread.progress_updated.connect(self.progress_bar.setValue)
        self.gen_thread.report_ready.connect(self.on_report_ready)
        self.gen_thread.error_occurred.connect(self.on_report_error)
        self.gen_thread.start()
    
    def on_report_ready(self, report_id):
        """Handle successful report generation"""
        self.progress_bar.setVisible(False)
        self.generate_btn.setEnabled(True)
        
        QMessageBox.information(self, "Success", f"Report generated successfully!\nSaved as: {report_id}")
        self.load_reports()
    
    def on_report_error(self, error):
        """Handle report generation error"""
        self.progress_bar.setVisible(False)
        self.generate_btn.setEnabled(True)
        
        QMessageBox.critical(self, "Error", f"Report generation failed: {error}")
    
    def download_report(self, report):
        """Download a report"""
        try:
            source_path = os.path.join(self.reports_dir, report['id'])
            
            if not os.path.exists(source_path):
                QMessageBox.critical(self, "Error", "Report file not found")
                return
            
            filename, _ = QFileDialog.getSaveFileName(
                self,
                "Save Report",
                report['id'],
                f"{report['format'].upper()} Files (*.{report['format']});;All Files (*)"
            )
            
            if filename:
                shutil.copy2(source_path, filename)
                QMessageBox.information(self, "Success", f"Report saved to {filename}")
                
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to download report: {str(e)}")
    
    def preview_report(self, report):
        """Preview report in dialog"""
        try:
            from shadowtect_gui.dialogs.report_preview import ReportPreviewDialog
        except ImportError:
            QMessageBox.critical(self, "Error", "Report preview module not found")
            return
        
        try:
            filepath = os.path.join(self.reports_dir, report['id'])
            
            if not os.path.exists(filepath):
                QMessageBox.critical(self, "Error", "Report file not found")
                return
            
            with open(filepath, 'rb') as f:
                data = f.read()
            
            dialog = ReportPreviewDialog(report, data, self)
            dialog.exec()
            
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to preview report: {str(e)}")
    
    def delete_report(self, report):
        """Delete a report"""
        reply = QMessageBox.question(
            self,
            "Delete Report",
            f"Are you sure you want to delete report {report.get('id')}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            try:
                filepath = os.path.join(self.reports_dir, report['id'])
                if os.path.exists(filepath):
                    os.remove(filepath)
                    QMessageBox.information(self, "Success", "Report deleted successfully")
                    self.load_reports()
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to delete report: {str(e)}")