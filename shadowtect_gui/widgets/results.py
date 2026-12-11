"""
Results Widget - Display scan results
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QTableWidget,
                             QTableWidgetItem, QPushButton, QHeaderView,
                             QComboBox, QLabel, QTabWidget, QTextEdit,
                             QSplitter, QMessageBox, QFileDialog, QMenu,
                             QAbstractItemView, QApplication)
from PyQt6.QtCore import Qt, pyqtSignal, QPoint
from PyQt6.QtGui import QColor, QBrush, QFont, QAction
from datetime import datetime
import json
import csv
import webbrowser
import traceback

class ResultsWidget(QWidget):
    """Scan results display widget"""

    vulnerability_selected = pyqtSignal(dict)

    def __init__(self, db=None, parent=None):
        super().__init__(parent)
        self.db = db
        self.current_scan_id = None
        self.scans = []
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        # Header with controls
        header_layout = QHBoxLayout()

        header_label = QLabel("Scan Results")
        header_label.setStyleSheet("font-size: 18px; font-weight: bold; color: #ff6b00;")
        header_layout.addWidget(header_label)

        header_layout.addStretch()

        self.scan_selector = QComboBox()
        self.scan_selector.setMinimumWidth(400)
        self.scan_selector.currentIndexChanged.connect(self.load_scan_results)
        self.scan_selector.setStyleSheet("""
            QComboBox {
                background-color: #2d2d2d;
                color: white;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 5px;
                min-height: 30px;
            }
            QComboBox::drop-down { border: none; }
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
        """)
        header_layout.addWidget(self.scan_selector)

        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.setObjectName("secondary")
        self.refresh_btn.setMinimumWidth(100)
        self.refresh_btn.setMinimumHeight(30)
        self.refresh_btn.setStyleSheet("""
            QPushButton#secondary {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 5px;
                font-weight: bold;
            }
            QPushButton#secondary:hover { background-color: #404040; }
        """)
        self.refresh_btn.clicked.connect(self.load_scan_list)
        header_layout.addWidget(self.refresh_btn)

        layout.addLayout(header_layout)

        # Main splitter
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setStyleSheet("QSplitter::handle { background-color: #ff6b00; }")

        # Top — Vulnerability table
        vuln_widget = QWidget()
        vuln_layout = QVBoxLayout(vuln_widget)
        vuln_layout.setContentsMargins(0, 0, 0, 0)

        vuln_header = QLabel("Vulnerabilities")
        vuln_header.setStyleSheet("font-weight: bold; color: #ff6b00; font-size: 14px; padding: 5px;")
        vuln_layout.addWidget(vuln_header)

        self.vuln_table = QTableWidget()
        self.vuln_table.setColumnCount(7)
        self.vuln_table.setHorizontalHeaderLabels([
            "Severity", "Type", "URL", "Description", "Confidence", "Actions", "More"
        ])

        # ✅ Removed setAlternatingRowColors(True) — no more orange/dark alternating rows
        self.vuln_table.setAlternatingRowColors(False)
        self.vuln_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.vuln_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.vuln_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.vuln_table.customContextMenuRequested.connect(self.show_vuln_context_menu)

        header = self.vuln_table.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)

        self.vuln_table.setStyleSheet("""
            QTableWidget {
                background-color: #1e1e1e;
                color: #ffffff;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                gridline-color: #333333;
            }
            QTableWidget::item {
                padding: 5px;
                border-bottom: 1px solid #333333;
                background-color: #1e1e1e;
            }
            QTableWidget::item:selected {
                background-color: #ff6b00;
                color: white;
            }
            QTableWidget::item:hover {
                background-color: #2a2a2a;
            }
            QHeaderView::section {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 1px solid #ff6b00;
                padding: 5px;
                font-weight: bold;
            }
        """)

        self.vuln_table.itemDoubleClicked.connect(self.on_vulnerability_double_click)
        vuln_layout.addWidget(self.vuln_table)

        splitter.addWidget(vuln_widget)

        # Bottom — Detail tabs
        bottom_widget = QWidget()
        bottom_layout = QVBoxLayout(bottom_widget)
        bottom_layout.setContentsMargins(0, 0, 0, 0)

        self.detail_tabs = QTabWidget()
        self.detail_tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #ff6b00;
                background-color: #1e1e1e;
                border-radius: 3px;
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
            QTabBar::tab:hover:!selected { background-color: #404040; }
        """)

        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setFontFamily("Consolas, Monaco, monospace")
        self.detail_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #00ff00;
                border: none;
                padding: 10px;
                font-size: 11px;
            }
        """)
        self.detail_tabs.addTab(self.detail_text, "Vulnerability Details")

        self.urls_table = QTableWidget()
        self.urls_table.setColumnCount(4)
        self.urls_table.setHorizontalHeaderLabels(["URL", "Status", "Content Type", "Vulnerable"])

        urls_header = self.urls_table.horizontalHeader()
        if urls_header is not None:
            urls_header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            urls_header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            urls_header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            urls_header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)

        self.urls_table.setStyleSheet("""
            QTableWidget {
                background-color: #1e1e1e;
                color: white;
                border: none;
                gridline-color: #333333;
            }
            QTableWidget::item {
                padding: 5px;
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
                padding: 5px;
            }
        """)
        self.detail_tabs.addTab(self.urls_table, "Discovered URLs")

        self.stats_text = QTextEdit()
        self.stats_text.setReadOnly(True)
        self.stats_text.setFontFamily("Consolas, Monaco, monospace")
        self.stats_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #00ff00;
                border: none;
                padding: 10px;
                font-size: 11px;
            }
        """)
        self.detail_tabs.addTab(self.stats_text, "Statistics")

        bottom_layout.addWidget(self.detail_tabs)
        splitter.addWidget(bottom_widget)
        splitter.setSizes([500, 300])

        layout.addWidget(splitter)
        self.setLayout(layout)

        self.load_scan_list()

    def load_scan_list(self):
        if not self.db:
            self.show_error("Database not available")
            return
        try:
            self.scans = self.db.get_user_scans(1, limit=100, offset=0)
            self.scan_selector.clear()
            for scan in self.scans:
                display_text = f"{scan.get('target_url')} - {scan.get('created_at')} ({scan.get('status')})"
                self.scan_selector.addItem(display_text, scan.get('scan_id'))
            print(f"📋 Loaded {len(self.scans)} scans into selector")
        except Exception as e:
            print(f"❌ Failed to load scans: {e}")
            self.show_error(f"Failed to load scans: {str(e)}")

    def load_scan_results(self):
        scan_id = self.scan_selector.currentData()
        if not scan_id:
            return
        self.current_scan_id = scan_id
        if not self.db:
            self.show_error("Database not available")
            return
        try:
            scan = self.db.get_scan_by_scan_id(scan_id)
            vulnerabilities = self.db.get_vulnerabilities(scan['id'])
            urls = self.db.get_discovered_urls(scan['id'])
            self.update_vulnerability_table(vulnerabilities)
            self.update_urls_table(urls)
            self.update_statistics(scan)
            self.detail_text.clear()
            self.vulnerability_selected.emit({'scan_id': scan_id, 'count': len(vulnerabilities)})
        except ValueError as e:
            self.show_error(f"Scan {scan_id} not found")
        except Exception as e:
            traceback.print_exc()
            self.show_error(f"Failed to load results: {str(e)}")

    def update_vulnerability_table(self, vulnerabilities):
        self.vuln_table.setRowCount(len(vulnerabilities))

        severity_colors = {
            'critical': '#dc3545',
            'high': '#ff6b00',
            'medium': '#ffc107',
            'low': '#17a2b8',
            'info': '#6c757d'
        }

        for i, vuln in enumerate(vulnerabilities):
            # Severity
            severity = vuln.get('severity', 'info').lower()
            severity_item = QTableWidgetItem(severity.upper())
            severity_item.setForeground(QBrush(QColor(severity_colors.get(severity, '#ffffff'))))
            severity_item.setFont(QFont("", -1, QFont.Weight.Bold))
            severity_item.setData(Qt.ItemDataRole.UserRole, vuln)
            self.vuln_table.setItem(i, 0, severity_item)

            # Type
            vuln_type = vuln.get('vulnerability_type', vuln.get('type', ''))
            self.vuln_table.setItem(i, 1, QTableWidgetItem(vuln_type))

            # URL
            url = vuln.get('url', '')
            display_url = url[:60] + "..." if len(url) > 60 else url
            url_item = QTableWidgetItem(display_url)
            url_item.setToolTip(url)
            self.vuln_table.setItem(i, 2, url_item)

            # Description
            desc = vuln.get('description', '')
            display_desc = desc[:60] + "..." if len(desc) > 60 else desc
            desc_item = QTableWidgetItem(display_desc)
            desc_item.setToolTip(desc)
            self.vuln_table.setItem(i, 3, desc_item)

            # Confidence
            confidence = vuln.get('confidence', 'medium')
            conf_item = QTableWidgetItem(confidence.capitalize())
            if confidence == 'high':
                conf_item.setForeground(QBrush(QColor("#28a745")))
            elif confidence == 'medium':
                conf_item.setForeground(QBrush(QColor("#ffc107")))
            else:
                conf_item.setForeground(QBrush(QColor("#6c757d")))
            self.vuln_table.setItem(i, 4, conf_item)

            # View button
            view_btn = QPushButton("View")
            view_btn.setMinimumWidth(60)
            view_btn.setMaximumWidth(80)
            view_btn.setMinimumHeight(25)
            view_btn.setStyleSheet("""
                QPushButton {
                    background-color: #ff6b00;
                    color: white;
                    border: none;
                    border-radius: 3px;
                    padding: 3px 8px;
                    font-weight: bold;
                    font-size: 11px;
                }
                QPushButton:hover { background-color: #ff8533; }
            """)
            view_btn.clicked.connect(lambda checked, v=vuln: self.show_vulnerability_details(v))
            self.vuln_table.setCellWidget(i, 5, view_btn)

            # More button
            more_btn = QPushButton("⋮")
            more_btn.setMinimumWidth(30)
            more_btn.setMaximumWidth(40)
            more_btn.setMinimumHeight(25)
            more_btn.setStyleSheet("""
                QPushButton {
                    background-color: #2d2d2d;
                    color: #ff6b00;
                    border: 1px solid #ff6b00;
                    border-radius: 3px;
                    padding: 3px;
                    font-weight: bold;
                    font-size: 14px;
                }
                QPushButton:hover { background-color: #404040; }
            """)
            more_btn.clicked.connect(lambda checked, v=vuln, r=i: self.show_vuln_actions_menu(v, r))
            self.vuln_table.setCellWidget(i, 6, more_btn)

    def show_vuln_actions_menu(self, vuln, row):
        menu = QMenu()
        menu.setStyleSheet("""
            QMenu {
                background-color: #2d2d2d;
                color: white;
                border: 1px solid #ff6b00;
            }
            QMenu::item { padding: 5px 20px; }
            QMenu::item:selected { background-color: #ff6b00; }
            QMenu::separator { height: 1px; background-color: #ff6b00; margin: 5px 0px; }
        """)

        view_action = QAction("View Details", self)
        view_action.triggered.connect(lambda: self.show_vulnerability_details(vuln))
        menu.addAction(view_action)

        copy_url_action = QAction("Copy URL", self)
        copy_url_action.triggered.connect(lambda: self.copy_vuln_url(vuln))
        menu.addAction(copy_url_action)

        copy_desc_action = QAction("Copy Description", self)
        copy_desc_action.triggered.connect(lambda: self.copy_vuln_description(vuln))
        menu.addAction(copy_desc_action)

        menu.addSeparator()

        open_url_action = QAction("Open in Browser", self)
        open_url_action.triggered.connect(lambda: self.open_vuln_url(vuln))
        menu.addAction(open_url_action)

        menu.addSeparator()

        export_action = QAction("Export This Vulnerability", self)
        export_action.triggered.connect(lambda: self.export_single_vuln(vuln))
        menu.addAction(export_action)

        btn = self.vuln_table.cellWidget(row, 6)
        if btn:
            menu.exec(btn.mapToGlobal(btn.rect().bottomLeft()))

    def show_vuln_context_menu(self, position: QPoint):
        selected = self.vuln_table.selectedItems()
        if not selected:
            return
        row = selected[0].row()
        vuln_item = self.vuln_table.item(row, 0)
        if not vuln_item:
            return
        vuln = vuln_item.data(Qt.ItemDataRole.UserRole)
        if not vuln:
            return

        menu = QMenu()
        menu.setStyleSheet("""
            QMenu {
                background-color: #2d2d2d;
                color: white;
                border: 1px solid #ff6b00;
            }
            QMenu::item { padding: 5px 20px; }
            QMenu::item:selected { background-color: #ff6b00; }
        """)

        view_action = QAction("View Details", self)
        view_action.triggered.connect(lambda: self.show_vulnerability_details(vuln))
        menu.addAction(view_action)

        copy_url_action = QAction("Copy URL", self)
        copy_url_action.triggered.connect(lambda: self.copy_vuln_url(vuln))
        menu.addAction(copy_url_action)

        open_url_action = QAction("Open in Browser", self)
        open_url_action.triggered.connect(lambda: self.open_vuln_url(vuln))
        menu.addAction(open_url_action)

        menu.addSeparator()

        export_action = QAction("Export", self)
        export_action.triggered.connect(lambda: self.export_single_vuln(vuln))
        menu.addAction(export_action)

        menu.exec(self.vuln_table.mapToGlobal(position))

    def copy_vuln_url(self, vuln):
        url = vuln.get('url', '')
        clipboard = QApplication.clipboard()
        if clipboard:
            clipboard.setText(url)
            QMessageBox.information(self, "Success", "URL copied to clipboard")

    def copy_vuln_description(self, vuln):
        desc = vuln.get('description', '')
        clipboard = QApplication.clipboard()
        if clipboard:
            clipboard.setText(desc)
            QMessageBox.information(self, "Success", "Description copied to clipboard")

    def open_vuln_url(self, vuln):
        webbrowser.open(vuln.get('url', ''))

    def export_single_vuln(self, vuln):
        filename, _ = QFileDialog.getSaveFileName(
            self, "Export Vulnerability",
            f"vulnerability_{vuln.get('vulnerability_type', vuln.get('type', 'unknown'))}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            "JSON Files (*.json)"
        )
        if filename:
            try:
                with open(filename, 'w') as f:
                    json.dump(vuln, f, indent=2)
                QMessageBox.information(self, "Success", f"Vulnerability exported to {filename}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Export failed: {str(e)}")

    def update_urls_table(self, urls):
        self.urls_table.setRowCount(len(urls))
        for i, url in enumerate(urls):
            url_item = QTableWidgetItem(url.get('url', ''))
            url_item.setToolTip(url.get('url', ''))
            self.urls_table.setItem(i, 0, url_item)

            status_code = url.get('status_code')
            if status_code is None:
                status_item = QTableWidgetItem("N/A")
                status_item.setForeground(QBrush(QColor("#6c757d")))
            else:
                status_item = QTableWidgetItem(str(status_code))
                if status_code == 200:
                    status_item.setForeground(QBrush(QColor("#28a745")))
                elif 400 <= status_code < 500:
                    status_item.setForeground(QBrush(QColor("#ffc107")))
                elif status_code >= 500:
                    status_item.setForeground(QBrush(QColor("#dc3545")))
            self.urls_table.setItem(i, 1, status_item)

            content_type = url.get('content_type', '')
            self.urls_table.setItem(i, 2, QTableWidgetItem(content_type[:30] if content_type else ''))

            vulnerable = "Yes" if url.get('is_vulnerable') else "No"
            vuln_item = QTableWidgetItem(vulnerable)
            if url.get('is_vulnerable'):
                vuln_item.setForeground(QBrush(QColor("#dc3545")))
            self.urls_table.setItem(i, 3, vuln_item)

    def update_statistics(self, scan):
        stats_text = f"""
{'='*60}
 SCAN STATISTICS
{'='*60}

TARGET INFORMATION:
{'─'*40}
Target URL: {scan.get('target_url', 'N/A')}
Scan ID: {scan.get('scan_id', 'N/A')}
Status: {scan.get('status', 'N/A')}
Start Time: {scan.get('start_time', 'N/A')}
End Time: {scan.get('end_time', 'N/A')}
Duration: {scan.get('scan_duration', 'N/A')} seconds

SCAN RESULTS:
{'─'*40}
URLs Discovered: {scan.get('total_urls_discovered', 0)}
Vulnerabilities Found: {scan.get('vulnerabilities_found', 0)}

SCAN CONFIGURATION:
{'─'*40}
Max Pages: {scan.get('statistics', {}).get('max_pages', 'N/A')}
Delay: {scan.get('statistics', {}).get('delay', 'N/A')} seconds
        """
        self.stats_text.setText(stats_text)

    def show_vulnerability_details(self, vuln):
        details = f"""
{'='*60}
 VULNERABILITY DETAILS
{'='*60}

Type: {vuln.get('vulnerability_type', vuln.get('type', 'N/A'))}
Severity: {vuln.get('severity', 'N/A').upper()}
Confidence: {vuln.get('confidence', 'N/A')}

URL: {vuln.get('url', 'N/A')}
Parameter: {vuln.get('parameter', 'N/A')}
Method: {vuln.get('http_method', 'N/A')}

DESCRIPTION:
{vuln.get('description', 'N/A')}

PAYLOAD:
{vuln.get('payload', 'N/A')}

PROOF:
{vuln.get('proof', 'N/A')}
        """
        self.detail_text.setText(details)
        self.detail_tabs.setCurrentIndex(0)
        self.vulnerability_selected.emit(vuln)

    def on_vulnerability_double_click(self, item):
        if item is None:
            return
        row = item.row()
        vuln_item = self.vuln_table.item(row, 0)
        if vuln_item:
            vuln = vuln_item.data(Qt.ItemDataRole.UserRole)
            if vuln:
                self.show_vulnerability_details(vuln)

    def show_error(self, message):
        self.detail_text.setText(f"ERROR: {message}")
        QMessageBox.warning(self, "Error", message)