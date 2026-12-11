"""
Target Input Widget - Like BurpSuite's Target tab
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, 
                             QLineEdit, QPushButton, QTreeWidget, QTreeWidgetItem,
                             QSplitter, QTextEdit, QComboBox, QSpinBox,
                             QGroupBox, QCheckBox, QProgressBar, QMessageBox,
                             QHeaderView, QApplication)
from PyQt6.QtCore import Qt, pyqtSignal, QThread, QTimer
from PyQt6.QtGui import QColor, QBrush, QFont, QPalette
from urllib.parse import urlparse
import time
from datetime import datetime

class ScanWorker(QThread):
    """Background scan worker thread with proper progress"""
    
    progress_updated = pyqtSignal(int, str)
    log_message = pyqtSignal(str)
    scan_completed = pyqtSignal(object)  # Emits ScanResult object
    
    def __init__(self, scanner_class, target_url, options, db=None):
        super().__init__()
        self.scanner_class = scanner_class
        self.target_url = target_url
        self.options = options
        self.db = db
        self.scanner = None
        self.is_running = True
        self.current_progress = 0
    
    def run(self):
        """This runs in a separate thread"""
        try:
            # Step 1: Initialization (0-10%)
            self.log_message.emit(f"[*] Initializing scanner for: {self.target_url}")
            self.update_progress_signal(5, "Initializing scanner...")
            
            # Import scanner here to avoid circular imports
            from app.scanner.all_in_scanner import ScannerEngine, URLValidator
            
            # Step 2: URL Validation (10-20%)
            self.log_message.emit("[*] Validating target URL...")
            self.update_progress_signal(10, "Validating URL...")
            
            validator = URLValidator()
            validation = validator.validate(self.target_url, check_reachable=True)
            
            if not validation.get('valid', False):
                self.log_message.emit(f"[!] Validation failed: {validation.get('reason', 'Unknown error')}")
                self.update_progress_signal(100, "Validation failed")
                return
            
            self.log_message.emit("[+] Target validated successfully")
            self.update_progress_signal(20, "Target validated")
            
            # Step 3: Create Scanner (20-25%)
            self.update_progress_signal(22, "Creating scanner instance...")
            
            self.scanner = self.scanner_class(
                target_url=self.target_url,
                max_pages=self.options.get('max_pages', 30),
                delay=self.options.get('delay', 0.5)
            )
            
            self.log_message.emit(f"[*] Starting scan with max pages: {self.options.get('max_pages', 30)}")
            self.update_progress_signal(25, "Starting scan...")
            
            # Step 4: Run the actual scan
            self.update_progress_signal(30, "Running vulnerability tests...")
            result = self.scanner.scan()
            
            # Step 5: Save to database (95-100%)
            self.update_progress_signal(95, "Saving results...")
            
            if self.db is not None:
                try:
                    user_id = 1
                    result_dict = result.to_dict()
                    saved_id = self.db.save_scan_result(result_dict, user_id)
                    self.log_message.emit(f"[+] Results saved to database (ID: {saved_id})")
                except Exception as e:
                    self.log_message.emit(f"[!] Could not save to database: {str(e)}")
            
            self.update_progress_signal(100, "Scan completed!")
            self.log_message.emit("[+] Scan completed successfully!")
            self.log_message.emit(f"[+] Found {len(result.vulnerabilities)} vulnerabilities")
            
            self.scan_completed.emit(result)
                
        except Exception as e:
            self.log_message.emit(f"[!] Error: {str(e)}")
            self.update_progress_signal(100, f"Error: {str(e)[:30]}")
    
    def update_progress_signal(self, value, message):
        """Update progress with signal and store current value"""
        self.current_progress = value
        self.progress_updated.emit(value, message)
    
    def stop(self):
        """Stop the scan"""
        self.is_running = False
        if self.scanner:
            self.scanner.stop_scan()

class TargetWidget(QWidget):
    """Target configuration and scanning widget"""
    
    # Signal emitted when scan completes
    scan_finished = pyqtSignal(str)  # Emits scan_id when scan completes
    
    def __init__(self, db=None, scanner_class=None, parent=None):
        super().__init__(parent)
        self.db = db
        self.scanner_class = scanner_class
        self.scan_worker = None
        self.current_scan_id = None
        self.init_ui()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(10)
        layout.setContentsMargins(10, 10, 10, 10)
        
        # Top controls
        control_layout = QHBoxLayout()
        control_layout.setSpacing(15)
        
        # URL input
        url_layout = QVBoxLayout()
        url_layout.setSpacing(5)
        
        url_label = QLabel("Target URL:")
        url_label.setStyleSheet("color: #ff6b00; font-weight: bold; font-size: 12px;")
        url_layout.addWidget(url_label)
        
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("https://example.com")
        self.url_input.setMinimumHeight(35)
        self.url_input.setStyleSheet("""
            QLineEdit {
                background-color: #2d2d2d;
                color: #ffffff;
                border: 2px solid #3d3d3d;
                border-radius: 5px;
                padding: 5px 10px;
                font-size: 12px;
            }
            QLineEdit:focus {
                border: 2px solid #ff6b00;
            }
        """)
        url_layout.addWidget(self.url_input)
        
        control_layout.addLayout(url_layout, 3)
        
        # Options group
        options_group = QGroupBox("Scan Options")
        options_group.setStyleSheet("""
            QGroupBox {
                color: #ff6b00;
                font-weight: bold;
                border: 2px solid #3d3d3d;
                border-radius: 5px;
                margin-top: 10px;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px 0 5px;
            }
            QLabel {
                color: #ffffff;
            }
        """)
        options_layout = QVBoxLayout()
        options_layout.setSpacing(8)
        
        # Max pages
        pages_layout = QHBoxLayout()
        pages_label = QLabel("Max Pages:")
        pages_label.setStyleSheet("color: #ffffff;")
        pages_layout.addWidget(pages_label)
        
        self.max_pages = QSpinBox()
        self.max_pages.setRange(10, 500)
        self.max_pages.setValue(50)
        self.max_pages.setStyleSheet("""
            QSpinBox {
                background-color: #2d2d2d;
                color: #ffffff;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 3px;
            }
        """)
        pages_layout.addWidget(self.max_pages)
        options_layout.addLayout(pages_layout)
        
        # Delay
        delay_layout = QHBoxLayout()
        delay_label = QLabel("Delay (s):")
        delay_label.setStyleSheet("color: #ffffff;")
        delay_layout.addWidget(delay_label)
        
        self.delay = QSpinBox()
        self.delay.setRange(0, 5)
        self.delay.setValue(1)
        self.delay.setSingleStep(1)
        self.delay.setStyleSheet("""
            QSpinBox {
                background-color: #2d2d2d;
                color: #ffffff;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 3px;
            }
        """)
        delay_layout.addWidget(self.delay)
        options_layout.addLayout(delay_layout)
        
        # Scan type
        type_layout = QHBoxLayout()
        type_label = QLabel("Scan Type:")
        type_label.setStyleSheet("color: #ffffff;")
        type_layout.addWidget(type_label)
        
        self.scan_type = QComboBox()
        self.scan_type.addItems(["Full Scan", "Quick Scan", "Custom"])
        self.scan_type.setStyleSheet("""
            QComboBox {
                background-color: #2d2d2d;
                color: #ffffff;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 3px;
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
                color: #ffffff;
                selection-background-color: #ff6b00;
            }
        """)
        type_layout.addWidget(self.scan_type)
        options_layout.addLayout(type_layout)
        
        options_group.setLayout(options_layout)
        control_layout.addWidget(options_group, 1)
        
        # Action buttons
        button_layout = QVBoxLayout()
        button_layout.setSpacing(8)
        
        self.scan_btn = QPushButton("Start Scan")
        self.scan_btn.setObjectName("success")
        self.scan_btn.setMinimumHeight(35)
        self.scan_btn.setStyleSheet("""
            QPushButton#success {
                background-color: #28a745;
                color: white;
                border: none;
                border-radius: 5px;
                font-weight: bold;
                padding: 5px;
            }
            QPushButton#success:hover {
                background-color: #218838;
            }
            QPushButton#success:disabled {
                background-color: #6c757d;
            }
        """)
        self.scan_btn.clicked.connect(self.start_scan)
        button_layout.addWidget(self.scan_btn)
        
        self.stop_btn = QPushButton("Stop Scan")
        self.stop_btn.setObjectName("danger")
        self.stop_btn.setMinimumHeight(35)
        self.stop_btn.setStyleSheet("""
            QPushButton#danger {
                background-color: #dc3545;
                color: white;
                border: none;
                border-radius: 5px;
                font-weight: bold;
                padding: 5px;
            }
            QPushButton#danger:hover {
                background-color: #c82333;
            }
            QPushButton#danger:disabled {
                background-color: #6c757d;
            }
        """)
        self.stop_btn.clicked.connect(self.stop_scan)
        self.stop_btn.setEnabled(False)
        button_layout.addWidget(self.stop_btn)
        
        self.validate_btn = QPushButton("Validate URL")
        self.validate_btn.setObjectName("secondary")
        self.validate_btn.setMinimumHeight(35)
        self.validate_btn.setStyleSheet("""
            QPushButton#secondary {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 2px solid #ff6b00;
                border-radius: 5px;
                font-weight: bold;
                padding: 5px;
            }
            QPushButton#secondary:hover {
                background-color: #404040;
            }
        """)
        self.validate_btn.clicked.connect(self.validate_url)
        button_layout.addWidget(self.validate_btn)
        
        control_layout.addLayout(button_layout)
        
        layout.addLayout(control_layout)
        
        # Progress bar with animation
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                border: 2px solid #ff6b00;
                border-radius: 5px;
                text-align: center;
                color: white;
                background-color: #2d2d2d;
                height: 25px;
                font-weight: bold;
            }
            QProgressBar::chunk {
                background-color: #ff6b00;
                border-radius: 3px;
            }
        """)
        layout.addWidget(self.progress_bar)
        
        # Splitter for site map and details
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setStyleSheet("QSplitter::handle { background-color: #ff6b00; width: 2px; }")
        
        # Site map tree
        site_map_widget = QWidget()
        site_map_layout = QVBoxLayout(site_map_widget)
        site_map_layout.setContentsMargins(0, 0, 0, 0)
        
        site_map_header = QLabel("Site Map")
        site_map_header.setStyleSheet("""
            font-weight: bold;
            color: #ff6b00;
            padding: 8px;
            background-color: #2d2d2d;
            border-top-left-radius: 5px;
            border-top-right-radius: 5px;
            font-size: 12px;
        """)
        site_map_layout.addWidget(site_map_header)
        
        self.site_tree = QTreeWidget()
        self.site_tree.setHeaderLabels(["URL", "Status", "Method", "Length"])
        self.site_tree.setAlternatingRowColors(True)
        self.site_tree.setStyleSheet("""
            QTreeWidget {
                background-color: #1e1e1e;
                color: #ffffff;
                border: 1px solid #ff6b00;
                border-bottom-left-radius: 5px;
                border-bottom-right-radius: 5px;
                font-family: 'Consolas', monospace;
                font-size: 10pt;
            }
            QTreeWidget::item {
                padding: 4px;
                border-bottom: 1px solid #333333;
            }
            QTreeWidget::item:selected {
                background-color: #ff6b00;
                color: white;
            }
            QTreeWidget::item:hover {
                background-color: #404040;
            }
            QTreeWidget::item:alternate {
                background-color: #2a2a2a;
            }
            QHeaderView::section {
                background-color: #2d2d2d;
                color: #ff6b00;
                border: 1px solid #ff6b00;
                padding: 6px;
                font-weight: bold;
                font-size: 11px;
            }
        """)
        
        header = self.site_tree.header()
        if header is not None:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        
        site_map_layout.addWidget(self.site_tree)
        splitter.addWidget(site_map_widget)
        
        # Details/Log panel
        details_widget = QWidget()
        details_layout = QVBoxLayout(details_widget)
        details_layout.setContentsMargins(0, 0, 0, 0)
        
        log_header = QLabel("Scan Log")
        log_header.setStyleSheet("""
            font-weight: bold;
            color: #ff6b00;
            padding: 8px;
            background-color: #2d2d2d;
            border-top-left-radius: 5px;
            border-top-right-radius: 5px;
            font-size: 12px;
        """)
        details_layout.addWidget(log_header)
        
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setFontFamily("Consolas, Monaco, monospace")
        self.log_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #00ff00;
                font-family: 'Consolas', monospace;
                border: 1px solid #ff6b00;
                border-bottom-left-radius: 5px;
                border-bottom-right-radius: 5px;
                padding: 8px;
                font-size: 11px;
            }
        """)
        details_layout.addWidget(self.log_text)
        
        splitter.addWidget(details_widget)
        
        splitter.setSizes([500, 400])
        layout.addWidget(splitter)
        
        self.setLayout(layout)
    
    def update_progress(self, value, message):
        """Update progress bar with smooth animation"""
        value = max(0, min(100, value))
        self.progress_bar.setValue(value)
        self.progress_bar.setFormat(f"{message} ({value}%)")
        self.progress_bar.repaint()
        QApplication.processEvents()
    
    def validate_url(self):
        """Validate the target URL"""
        url = self.url_input.text().strip()
        if not url:
            self.log_text.append("[!] Please enter a URL")
            return
        
        self.log_text.append(f"[*] Validating {url}...")
        
        try:
            from app.scanner.all_in_scanner import URLValidator
            validator = URLValidator()
            result = validator.validate(url, check_reachable=True)
            
            if result.get('valid'):
                self.log_text.append(f"[+] URL is valid: {result.get('reason')}")
                parsed = urlparse(url)
                self.add_to_site_map(f"{parsed.scheme}://{parsed.netloc}", "N/A", "GET", "N/A")
            else:
                self.log_text.append(f"[!] Validation failed: {result.get('reason')}")
                
        except Exception as e:
            self.log_text.append(f"[!] Error: {str(e)}")
    
    def start_scan(self):
        """Start the scan"""
        url = self.url_input.text().strip()
        if not url:
            self.log_text.append("[!] Please enter a URL")
            return
        
        if self.scanner_class is None:
            self.log_text.append("[!] Scanner not available")
            return
        
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.validate_btn.setEnabled(False)
        
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        self.progress_bar.setFormat("Initializing... (0%)")
        
        options = {
            'max_pages': self.max_pages.value(),
            'delay': self.delay.value()
        }
        
        self.log_text.clear()
        self.log_text.append("="*60)
        self.log_text.append(f" SCAN STARTED: {url}")
        self.log_text.append("="*60)
        self.log_text.append(f"[*] Options: {options}")
        
        self.site_tree.clear()
        
        self.scan_worker = ScanWorker(self.scanner_class, url, options, self.db)
        self.scan_worker.progress_updated.connect(self.update_progress)
        self.scan_worker.log_message.connect(self.log_text.append)
        self.scan_worker.scan_completed.connect(self.on_scan_complete)
        self.scan_worker.start()
    
    def stop_scan(self):
        """Stop the current scan"""
        if self.scan_worker and self.scan_worker.isRunning():
            self.scan_worker.stop()
            self.log_text.append("[*] Stopping scan...")
            
            self.scan_btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            self.validate_btn.setEnabled(True)
            self.progress_bar.setValue(0)
            self.progress_bar.setFormat("Scan stopped")
            QTimer.singleShot(2000, self.hide_progress_bar)
    
    def hide_progress_bar(self):
        """Hide progress bar after delay"""
        if not self.scan_worker or not self.scan_worker.isRunning():
            self.progress_bar.setVisible(False)
    
    def on_scan_complete(self, result):
        """Handle scan completion and emit signal"""
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.validate_btn.setEnabled(True)
        
        QTimer.singleShot(2000, self.hide_progress_bar)
        
        # Convert result to dict if needed
        if hasattr(result, 'to_dict'):
            result_dict = result.to_dict()
        else:
            result_dict = result
        
        # Get scan_id from result
        scan_id = result_dict.get('scan_id')
        if scan_id:
            self.current_scan_id = scan_id
            #  EMIT THE SIGNAL - this triggers main.py's on_scan_finished
            self.scan_finished.emit(scan_id)
            print(f" Scan finished signal emitted with scan_id: {scan_id}")
        
        # Update site map with discovered URLs
        urls = result_dict.get('discovered_urls', [])
        
        # Clear site map
        self.site_tree.clear()
        
        # Add URLs to site map
        for i, url in enumerate(urls[:50]):
            status = "200"
            method = "GET"
            length = "N/A"
            
            display_url = url[:60] + "..." if len(url) > 60 else url
            item = QTreeWidgetItem([display_url, status, method, length])
            item.setToolTip(0, url)
            
            if status == "200":
                item.setForeground(1, QBrush(QColor("#28a745")))
            elif status.startswith("4"):
                item.setForeground(1, QBrush(QColor("#ffc107")))
            elif status.startswith("5"):
                item.setForeground(1, QBrush(QColor("#dc3545")))
            
            if i % 2 == 0:
                for col in range(4):
                    item.setBackground(col, QBrush(QColor("#2a2a2a")))
            
            self.site_tree.addTopLevelItem(item)
        
        # Add summary
        if urls:
            summary_item = QTreeWidgetItem([f"Total URLs discovered: {len(urls)}", "", "", ""])
            summary_item.setForeground(0, QBrush(QColor("#28a745")))
            summary_item.setFont(0, QFont("", -1, QFont.Weight.Bold))
            self.site_tree.addTopLevelItem(summary_item)
        
        self.site_tree.expandAll()
        
        # Show vulnerabilities in log
        self.log_text.append("\n" + "="*60)
        self.log_text.append(" SCAN RESULTS SUMMARY")
        self.log_text.append("="*60)
        self.log_text.append(f" Target: {result_dict.get('target_url', 'N/A')}")
        self.log_text.append(f" Total URLs: {len(urls)}")
        
        vulnerabilities = result_dict.get('vulnerabilities', [])
        if vulnerabilities:
            self.log_text.append(f"\n⚠️ Found {len(vulnerabilities)} vulnerabilities:\n")
            
            vuln_by_severity = {}
            for vuln in vulnerabilities:
                severity = vuln.get('severity', 'info').lower()
                if severity not in vuln_by_severity:
                    vuln_by_severity[severity] = []
                vuln_by_severity[severity].append(vuln)
            
            severity_order = ['critical', 'high', 'medium', 'low', 'info']
            severity_icons = {
                'critical': '🔴 CRITICAL',
                'high': '🟠 HIGH',
                'medium': '🟡 MEDIUM',
                'low': '🟢 LOW',
                'info': '🔵 INFO'
            }
            
            for severity in severity_order:
                if severity in vuln_by_severity:
                    vulns = vuln_by_severity[severity]
                    icon = severity_icons.get(severity, severity.upper())
                    self.log_text.append(f"\n{icon} ({len(vulns)}):")
                    
                    for vuln in vulns[:5]:
                        vuln_type = vuln.get('vulnerability_type', vuln.get('type', 'Unknown'))
                        vuln_url = vuln.get('url', 'N/A')[:60]
                        self.log_text.append(f"   • {vuln_type}: {vuln_url}")
                    
                    if len(vulns) > 5:
                        self.log_text.append(f"   ... and {len(vulns) - 5} more")
        else:
            self.log_text.append("\n✅ No vulnerabilities found!")
        
        self.log_text.append("\n" + "="*60)
        self.log_text.append(f"🕒 Scan completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.log_text.append("="*60)
    
    def add_to_site_map(self, url, status, method, length):
        """Add URL to site map tree"""
        if not url:
            return
            
        try:
            parsed = urlparse(url)
            if not parsed.netloc:
                return
        except:
            return
        
        domain_item = None
        for i in range(self.site_tree.topLevelItemCount()):
            item = self.site_tree.topLevelItem(i)
            if item and item.text(0) == parsed.netloc:
                domain_item = item
                break
        
        if domain_item is None:
            domain_item = QTreeWidgetItem([parsed.netloc, "", "", ""])
            domain_item.setForeground(0, QBrush(QColor("#ff6b00")))
            domain_item.setFont(0, QFont("", -1, QFont.Weight.Bold))
            self.site_tree.addTopLevelItem(domain_item)
        
        if domain_item is not None:
            path = parsed.path if parsed.path else "/"
            path_item = QTreeWidgetItem([path, status, method, length])
            
            if status == "200":
                path_item.setForeground(1, QBrush(QColor("#28a745")))
            elif status.startswith("4"):
                path_item.setForeground(1, QBrush(QColor("#ffc107")))
            elif status.startswith("5"):
                path_item.setForeground(1, QBrush(QColor("#dc3545")))
            
            path_item.setToolTip(0, url)
            domain_item.addChild(path_item)
            domain_item.setExpanded(True)