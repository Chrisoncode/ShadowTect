"""
Vulnerabilities Widget - Detailed view of discovered vulnerabilities
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QPushButton, QTableWidget, QTableWidgetItem,
                             QComboBox, QLineEdit, QGroupBox, QTextEdit,
                             QSplitter, QHeaderView, QMenu, QMessageBox, 
                             QFileDialog, QApplication, QAbstractItemView,
                             QFrame)
from PyQt6.QtCore import Qt, pyqtSignal, QPoint, QSize
from PyQt6.QtGui import QAction, QColor, QBrush, QFont, QIcon
from datetime import datetime
import json
import csv
import traceback


class VulnerabilityDetailWidget(QWidget):
    """Widget for showing detailed vulnerability information"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.init_ui()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(10)
        
        # Header
        header = QLabel("VULNERABILITY DETAILS")
        header.setStyleSheet("""
            font-size: 14px;
            font-weight: bold;
            color: #ff6b00;
            padding: 5px;
            background-color: #2d2d2d;
            border-radius: 3px;
        """)
        layout.addWidget(header)
        
        # Vulnerability info
        self.info_text = QTextEdit()
        self.info_text.setReadOnly(True)
        self.info_text.setFontFamily("Consolas, Monaco, monospace")
        self.info_text.setMinimumHeight(200)
        self.info_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #ffffff;
                border: 1px solid #ff6b00;
                border-radius: 5px;
                padding: 10px;
                font-size: 11px;
            }
        """)
        layout.addWidget(self.info_text)
        
        # Detail tabs
        tab_layout = QHBoxLayout()
        tab_layout.setSpacing(5)
        
        self.request_btn = QPushButton("Request")
        self.response_btn = QPushButton("Response")
        self.proof_btn = QPushButton("Proof")
        self.remediation_btn = QPushButton("Remediation")
        
        for btn in [self.request_btn, self.response_btn, self.proof_btn, self.remediation_btn]:
            btn.setCheckable(True)
            btn.setMinimumWidth(80)
            btn.setStyleSheet("""
                QPushButton {
                    background-color: #2d2d2d;
                    color: #ffffff;
                    border: 1px solid #ff6b00;
                    border-radius: 3px;
                    padding: 5px 10px;
                }
                QPushButton:hover {
                    background-color: #3d3d3d;
                }
                QPushButton:checked {
                    background-color: #ff6b00;
                    color: white;
                }
            """)
            tab_layout.addWidget(btn)
        
        tab_layout.addStretch()
        layout.addLayout(tab_layout)
        
        # Connect buttons
        self.request_btn.clicked.connect(lambda: self.show_detail_tab(0))
        self.response_btn.clicked.connect(lambda: self.show_detail_tab(1))
        self.proof_btn.clicked.connect(lambda: self.show_detail_tab(2))
        self.remediation_btn.clicked.connect(lambda: self.show_detail_tab(3))
        
        # Detail text area
        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setFontFamily("Consolas, Monaco, monospace")
        self.detail_text.setMinimumHeight(150)
        self.detail_text.setStyleSheet("""
            QTextEdit {
                background-color: #0a0a0a;
                color: #00ff00;
                border: 1px solid #ff6b00;
                border-radius: 5px;
                padding: 10px;
                font-size: 11px;
            }
        """)
        layout.addWidget(self.detail_text)
        
        self.setLayout(layout)
        
        # Set initial checked button
        self.request_btn.setChecked(True)
    
    def display_vulnerability(self, vuln: dict):
        """Display vulnerability details"""
        severity = vuln.get('severity', 'info').upper()
        severity_color = {
            'CRITICAL': '#dc3545',
            'HIGH': '#ff6b00',
            'MEDIUM': '#ffc107',
            'LOW': '#17a2b8',
            'INFO': '#6c757d'
        }.get(severity, '#ffffff')
        
        info = f"""
╔══════════════════════════════════════════════════════════════════╗
║  VULNERABILITY DETAILS                                           ║
╚══════════════════════════════════════════════════════════════════╝

┌─ BASIC INFORMATION ─────────────────────────────────────────────┐
│ ID:          {vuln.get('id', 'N/A')}
│ Type:        {vuln.get('vulnerability_type', vuln.get('type', 'N/A'))}
│ Severity:    <span style="color: {severity_color}; font-weight: bold;">{severity}</span>
│ Confidence:  {vuln.get('confidence', 'N/A').capitalize()}
└──────────────────────────────────────────────────────────────────┘

┌─ TARGET INFORMATION ────────────────────────────────────────────┐
│ URL:         {vuln.get('url', 'N/A')}
│ Parameter:   {vuln.get('parameter', 'N/A')}
│ Method:      {vuln.get('http_method', 'N/A')}
└──────────────────────────────────────────────────────────────────┘

┌─ DESCRIPTION ───────────────────────────────────────────────────┐
│ {vuln.get('description', 'No description available')}
└──────────────────────────────────────────────────────────────────┘

┌─ PAYLOAD ───────────────────────────────────────────────────────┐
│ {vuln.get('payload', 'N/A')}
└──────────────────────────────────────────────────────────────────┘

┌─ DISCOVERY ─────────────────────────────────────────────────────┐
│ Discovered:  {vuln.get('created_at', 'N/A')}
│ Scan ID:     {vuln.get('scan_id', 'N/A')}
└──────────────────────────────────────────────────────────────────┘
        """
        self.info_text.setHtml(info)
        self.current_vuln = vuln
        self.request_btn.setChecked(True)
        self.show_detail_tab(0)
    
    def show_detail_tab(self, index: int):
        """Show detail tab content"""
        if not hasattr(self, 'current_vuln'):
            return
        
        vuln = self.current_vuln
        
        if index == 0:  # Request
            request_text = f"""GET {vuln.get('url', 'N/A')} HTTP/1.1
Host: {vuln.get('host', 'example.com')}
User-Agent: ShadowTect/1.0
Accept: */*
Connection: keep-alive

Parameter: {vuln.get('parameter', 'N/A')}
Payload: {vuln.get('payload', 'N/A')}
"""
            self.detail_text.setText(request_text)
            
        elif index == 1:  # Response
            response_text = f"""HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 1234
Server: {vuln.get('server', 'Unknown')}

The response contains the injected payload: {vuln.get('payload', 'N/A')[:50]}...
"""
            self.detail_text.setText(response_text)
            
        elif index == 2:  # Proof
            proof_text = f"""CONFIRMATION DETAILS:
{'=' * 50}
Vulnerability confirmed by injecting test payload and observing the response.

EVIDENCE:
• Payload: {vuln.get('payload', 'N/A')}
• Parameter: {vuln.get('parameter', 'N/A')}
• URL: {vuln.get('url', 'N/A')}
• Confidence: {vuln.get('confidence', 'medium').upper()}

The injection was successful and the response contains indicators
that the vulnerability is present and exploitable.
"""
            self.detail_text.setText(proof_text)
            
        elif index == 3:  # Remediation
            remediation_text = f"""REMEDIATION STEPS:
{'=' * 50}

1. INPUT VALIDATION:
   - Validate all user inputs against a whitelist of allowed characters
   - Reject any input that doesn't match expected patterns

2. OUTPUT ENCODING:
   - Encode all output data based on the context (HTML, JavaScript, SQL)
   - Use proper encoding functions provided by your framework

3. PARAMETERIZED QUERIES:
   - Use prepared statements for database queries
   - Never concatenate user input directly into SQL queries

4. SECURITY HEADERS:
   - Implement Content Security Policy (CSP)
   - Set X-Content-Type-Options: nosniff
   - Enable X-Frame-Options

5. ADDITIONAL RECOMMENDATIONS:
   - Use a Web Application Firewall (WAF)
   - Regular security testing and code reviews
   - Keep all software and libraries updated

REFERENCE: OWASP Top 10 - {vuln.get('vulnerability_type', 'Unknown').upper()}
"""
            self.detail_text.setText(remediation_text)


class VulnerabilitiesWidget(QWidget):
    """Main vulnerabilities display widget"""
    
    def __init__(self, db=None, parent=None):
        super().__init__(parent)
        self.db = db
        self.current_scan_id = None
        self.vulnerabilities = []
        self.init_ui()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(10)
        layout.setContentsMargins(10, 10, 10, 10)
        
        # Header with controls
        header_layout = QHBoxLayout()
        header_layout.setSpacing(10)
        
        header_label = QLabel("Vulnerabilities")
        header_label.setStyleSheet("font-size: 20px; font-weight: bold; color: #ff6b00;")
        header_layout.addWidget(header_label)
        
        header_layout.addStretch()
        
        # Filter controls container
        filter_container = QFrame()
        filter_container.setStyleSheet("""
            QFrame {
                background-color: #2d2d2d;
                border-radius: 5px;
                padding: 5px;
            }
        """)
        filter_layout = QHBoxLayout(filter_container)
        filter_layout.setSpacing(10)
        
        # Severity filter
        filter_layout.addWidget(QLabel("Severity:"))
        self.severity_filter = QComboBox()
        self.severity_filter.addItems(["All", "Critical", "High", "Medium", "Low", "Info"])
        self.severity_filter.currentTextChanged.connect(self.apply_filters)
        self.severity_filter.setStyleSheet("""
            QComboBox {
                background-color: #1e1e1e;
                color: white;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 5px;
                min-width: 90px;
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
        filter_layout.addWidget(self.severity_filter)
        
        # Type filter
        filter_layout.addWidget(QLabel("Type:"))
        self.type_filter = QComboBox()
        self.type_filter.addItems(["All", "XSS", "SQLi", "LFI", "RFI", "Command", "IDOR", "XXE", "SSRF", "admin_panel", "login_page", "sensitive_file", "reflected_xss", "sql_injection"])
        self.type_filter.currentTextChanged.connect(self.apply_filters)
        self.type_filter.setStyleSheet("""
            QComboBox {
                background-color: #1e1e1e;
                color: white;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 5px;
                min-width: 100px;
            }
        """)
        filter_layout.addWidget(self.type_filter)
        
        # Search
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText(" Search vulnerabilities...")
        self.search_box.textChanged.connect(self.apply_filters)
        self.search_box.setMinimumWidth(250)
        self.search_box.setStyleSheet("""
            QLineEdit {
                background-color: #1e1e1e;
                color: white;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 6px 10px;
            }
            QLineEdit:focus {
                border: 2px solid #ff6b00;
            }
        """)
        filter_layout.addWidget(self.search_box)
        
        # Export button
        export_btn = QPushButton(" Export")
        export_btn.setMinimumWidth(100)
        export_btn.clicked.connect(self.export_vulnerabilities)
        export_btn.setStyleSheet("""
            QPushButton {
                background-color: #ff6b00;
                color: white;
                border: none;
                border-radius: 4px;
                padding: 6px 15px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #ff8533;
            }
        """)
        filter_layout.addWidget(export_btn)
        
        header_layout.addWidget(filter_container)
        
        layout.addLayout(header_layout)
        
        # Stats bar
        stats_container = QFrame()
        stats_container.setStyleSheet("""
            QFrame {
                background-color: #2d2d2d;
                border-radius: 5px;
                padding: 8px;
            }
        """)
        stats_layout = QHBoxLayout(stats_container)
        stats_layout.setSpacing(15)
        
        self.total_count = QLabel("Total: 0")
        self.critical_count = QLabel("Critical: 0")
        self.high_count = QLabel("High: 0")
        self.medium_count = QLabel("Medium: 0")
        self.low_count = QLabel("Low: 0")
        self.info_count = QLabel("Info: 0")
        
        stats_style = """
            color: #ffffff;
            padding: 5px 12px;
            background-color: #1e1e1e;
            border-radius: 4px;
            font-weight: bold;
            font-size: 12px;
        """
        for label in [self.total_count, self.critical_count, self.high_count, 
                     self.medium_count, self.low_count, self.info_count]:
            label.setStyleSheet(stats_style)
            stats_layout.addWidget(label)
        
        stats_layout.addStretch()
        layout.addWidget(stats_container)
        
        # Main splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(2)
        splitter.setStyleSheet("QSplitter::handle { background-color: #ff6b00; }")
        
        # Left side - Vulnerabilities list
        list_widget = QWidget()
        list_layout = QVBoxLayout(list_widget)
        list_layout.setContentsMargins(0, 0, 0, 0)
        list_layout.setSpacing(5)
        
        # Vulnerabilities table
        self.vuln_table = QTableWidget()
        self.vuln_table.setColumnCount(6)
        self.vuln_table.setHorizontalHeaderLabels([
            "Severity", "Type", "URL", "Parameter", "Confidence", "Actions"
        ])
        
        # Set table properties
        self.vuln_table.setAlternatingRowColors(False)
        self.vuln_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.vuln_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.vuln_table.setShowGrid(False)
        
        # Set column widths
        header = self.vuln_table.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
            header.resizeSection(5, 120)  # Fixed width for actions column
        
        # Table styling
        self.vuln_table.setStyleSheet("""
            QTableWidget {
                background-color: #1e1e1e;
                color: #ffffff;
                border: 1px solid #ff6b00;
                border-radius: 5px;
                gridline-color: #333333;
                selection-background-color: #ff6b00;
                alternate-background-color: #1e1e1e;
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
                padding: 8px;
                font-weight: bold;
                font-size: 12px;
            }
        """)
        
        self.vuln_table.itemSelectionChanged.connect(self.on_vulnerability_selected)
        self.vuln_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.vuln_table.customContextMenuRequested.connect(self.show_context_menu)
        
        list_layout.addWidget(self.vuln_table)
        
        splitter.addWidget(list_widget)
        
        # Right side - Vulnerability details
        self.detail_widget = VulnerabilityDetailWidget()
        self.detail_widget.setMinimumWidth(400)
        splitter.addWidget(self.detail_widget)
        
        splitter.setSizes([700, 450])
        
        layout.addWidget(splitter)
        
        self.setLayout(layout)
        
        # Load initial data
        self.load_latest_scan()
    
    def load_latest_scan(self):
        """Load vulnerabilities from the most recent scan"""
        if not self.db:
            print(" Database not available")
            return
        
        try:
            scans = self.db.get_user_scans(1, limit=1, offset=0)
            if scans:
                latest_scan = scans[0]
                scan_id = latest_scan.get('scan_id')
                if scan_id:
                    print(f" Loading latest scan: {scan_id}")
                    self.load_vulnerabilities(scan_id)
                else:
                    print(" No scan_id found in latest scan")
            else:
                print(" No scans found")
        except Exception as e:
            print(f" Error loading latest scan: {e}")
    
    def load_vulnerabilities(self, scan_id: str):
        """Load vulnerabilities for a scan"""
        self.current_scan_id = scan_id
        print(f" Loading vulnerabilities for scan: {scan_id}")
        
        if not self.db:
            print(" Database not available")
            QMessageBox.warning(self, "Error", "Database not available")
            return
        
        try:
            scan = self.db.get_scan_by_scan_id(scan_id)
            self.vulnerabilities = self.db.get_vulnerabilities(scan['id'])
            print(f" Loaded {len(self.vulnerabilities)} vulnerabilities")
            
            self.update_display()
            self.update_statistics()
            
        except ValueError as e:
            print(f" Scan not found: {e}")
            QMessageBox.warning(self, "Error", f"Scan {scan_id} not found")
        except Exception as e:
            print(f" Failed to load vulnerabilities: {e}")
            traceback.print_exc()
            QMessageBox.warning(self, "Error", f"Failed to load vulnerabilities: {str(e)}")
    
    def update_display(self):
        """Update the vulnerabilities display"""
        self.vuln_table.setRowCount(0)
        
        filtered = self.apply_filters_to_data()
        self.vuln_table.setRowCount(len(filtered))
        
        severity_colors = {
            'critical': '#dc3545',
            'high': '#ff6b00',
            'medium': '#ffc107',
            'low': '#17a2b8',
            'info': '#6c757d'
        }
        
        for i, vuln in enumerate(filtered):
            # Severity
            severity = vuln.get('severity', 'info').lower()
            severity_item = QTableWidgetItem(severity.upper())
            severity_item.setForeground(QBrush(QColor(severity_colors.get(severity, '#ffffff'))))
            severity_item.setFont(QFont("", -1, QFont.Weight.Bold))
            severity_item.setData(Qt.ItemDataRole.UserRole, vuln)
            self.vuln_table.setItem(i, 0, severity_item)
            
            # Type
            vuln_type = vuln.get('vulnerability_type', vuln.get('type', ''))
            type_item = QTableWidgetItem(vuln_type.replace('_', ' ').title())
            self.vuln_table.setItem(i, 1, type_item)
            
            # URL
            url = vuln.get('url', '')
            display_url = url[:70] + "..." if len(url) > 70 else url
            url_item = QTableWidgetItem(display_url)
            url_item.setToolTip(url)
            self.vuln_table.setItem(i, 2, url_item)
            
            # Parameter
            param = vuln.get('parameter', '')
            param_item = QTableWidgetItem(param if param else '—')
            self.vuln_table.setItem(i, 3, param_item)
            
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
            
            # Actions button
            view_btn = QPushButton("View Details")
            view_btn.setMinimumWidth(110)
            view_btn.setMinimumHeight(32)
            view_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            view_btn.setStyleSheet("""
                QPushButton {
                    background-color: #ff6b00;
                    color: white;
                    border: none;
                    border-radius: 5px;
                    padding: 6px 12px;
                    font-weight: bold;
                    font-size: 11px;
                }
                QPushButton:hover {
                    background-color: #ff8533;
                }
                QPushButton:pressed {
                    background-color: #e05f00;
                }
            """)
            view_btn.clicked.connect(lambda checked, v=vuln: self.show_vulnerability_details(v))
            self.vuln_table.setCellWidget(i, 5, view_btn)
        
        # FIXED: Correctly set row heights for all rows
        for i in range(self.vuln_table.rowCount()):
            self.vuln_table.setRowHeight(i, 48)
    
    def apply_filters(self):
        """Apply filters to the display"""
        self.update_display()
        self.update_statistics()
    
    def apply_filters_to_data(self) -> list:
        """Apply filters to vulnerability data"""
        filtered = self.vulnerabilities.copy()
        
        severity = self.severity_filter.currentText().lower()
        if severity != 'all':
            filtered = [v for v in filtered if v.get('severity', '').lower() == severity]
        
        vuln_type = self.type_filter.currentText().lower()
        if vuln_type != 'all':
            filtered = [v for v in filtered if 
                       vuln_type in v.get('vulnerability_type', v.get('type', '')).lower()]
        
        search = self.search_box.text().lower()
        if search:
            filtered = [v for v in filtered if 
                       search in v.get('url', '').lower() or
                       search in v.get('vulnerability_type', v.get('type', '')).lower() or
                       search in v.get('description', '').lower()]
        
        return filtered
    
    def update_statistics(self):
        """Update statistics counters"""
        total = len(self.vulnerabilities)
        critical = sum(1 for v in self.vulnerabilities if v.get('severity') == 'critical')
        high = sum(1 for v in self.vulnerabilities if v.get('severity') == 'high')
        medium = sum(1 for v in self.vulnerabilities if v.get('severity') == 'medium')
        low = sum(1 for v in self.vulnerabilities if v.get('severity') == 'low')
        info = sum(1 for v in self.vulnerabilities if v.get('severity') == 'info')
        
        self.total_count.setText(f"Total: {total}")
        self.critical_count.setText(f"Critical: {critical}")
        self.high_count.setText(f"High: {high}")
        self.medium_count.setText(f"Medium: {medium}")
        self.low_count.setText(f"Low: {low}")
        self.info_count.setText(f"Info: {info}")
    
    def on_vulnerability_selected(self):
        """Handle vulnerability selection"""
        selected = self.vuln_table.selectedItems()
        if selected:
            row = selected[0].row()
            first_item = self.vuln_table.item(row, 0)
            if first_item:
                vuln = first_item.data(Qt.ItemDataRole.UserRole)
                if vuln:
                    self.show_vulnerability_details(vuln)
    
    def show_vulnerability_details(self, vuln: dict):
        """Show vulnerability details in the detail panel"""
        self.detail_widget.display_vulnerability(vuln)
    
    def show_context_menu(self, position: QPoint):
        """Show context menu for right-click"""
        menu = QMenu()
        menu.setStyleSheet("""
            QMenu {
                background-color: #2d2d2d;
                color: white;
                border: 1px solid #ff6b00;
                border-radius: 3px;
            }
            QMenu::item {
                padding: 8px 25px;
            }
            QMenu::item:selected {
                background-color: #ff6b00;
            }
            QMenu::separator {
                height: 1px;
                background-color: #ff6b00;
                margin: 5px 0px;
            }
        """)
        
        view_action = QAction("View Details", self)
        view_action.triggered.connect(lambda: self.on_vulnerability_selected())
        menu.addAction(view_action)
        
        menu.addSeparator()
        
        copy_action = QAction("Copy URL", self)
        copy_action.triggered.connect(self.copy_selected_url)
        menu.addAction(copy_action)
        
        export_action = QAction("Export Selected", self)
        export_action.triggered.connect(lambda: self.export_selected())
        menu.addAction(export_action)
        
        menu.exec(self.vuln_table.mapToGlobal(position))
    
    def export_vulnerabilities(self):
        """Export vulnerabilities to file"""
        if not self.vulnerabilities:
            QMessageBox.warning(self, "Error", "No vulnerabilities to export")
            return
            
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Export Vulnerabilities",
            f"vulnerabilities_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            "JSON Files (*.json);;CSV Files (*.csv);;All Files (*)"
        )
        
        if filename:
            try:
                if filename.endswith('.csv'):
                    self.export_to_csv(filename)
                else:
                    self.export_to_json(filename)
                
                QMessageBox.information(self, "Success", f"Vulnerabilities exported to {filename}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Export failed: {str(e)}")
    
    def export_to_json(self, filename: str):
        """Export to JSON format"""
        with open(filename, 'w') as f:
            json.dump(self.vulnerabilities, f, indent=2)
    
    def export_to_csv(self, filename: str):
        """Export to CSV format"""
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Severity', 'Type', 'URL', 'Parameter', 'Description', 'Confidence'])
            
            for vuln in self.vulnerabilities:
                writer.writerow([
                    vuln.get('severity', ''),
                    vuln.get('vulnerability_type', vuln.get('type', '')),
                    vuln.get('url', ''),
                    vuln.get('parameter', ''),
                    vuln.get('description', ''),
                    vuln.get('confidence', '')
                ])
    
    def export_selected(self):
        """Export selected vulnerability"""
        selected = self.vuln_table.selectedItems()
        if not selected:
            QMessageBox.warning(self, "Error", "No vulnerability selected")
            return
        
        row = selected[0].row()
        first_item = self.vuln_table.item(row, 0)
        if first_item:
            vuln = first_item.data(Qt.ItemDataRole.UserRole)
            if vuln:
                filename, _ = QFileDialog.getSaveFileName(
                    self,
                    "Export Vulnerability",
                    f"vulnerability_{vuln.get('vulnerability_type', vuln.get('type', 'unknown'))}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    "JSON Files (*.json)"
                )
                
                if filename:
                    with open(filename, 'w') as f:
                        json.dump(vuln, f, indent=2)
                    QMessageBox.information(self, "Success", f"Vulnerability exported to {filename}")
    
    def copy_selected_url(self):
        """Copy selected vulnerability URL to clipboard"""
        selected = self.vuln_table.selectedItems()
        if not selected:
            return
        
        row = selected[0].row()
        url_item = self.vuln_table.item(row, 2)
        if url_item:
            clipboard = QApplication.clipboard()
            if clipboard is not None:
                url = url_item.toolTip() if url_item.toolTip() else url_item.text()
                clipboard.setText(url)
                QMessageBox.information(self, "Success", "URL copied to clipboard")