"""
Port Scanner Widget - Network port scanning interface
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QLineEdit, QPushButton, QTableWidget, QTableWidgetItem,
                             QSpinBox, QDoubleSpinBox, QGroupBox, QProgressBar,
                             QMessageBox, QHeaderView, QSplitter, QCheckBox, QTextEdit)
from PyQt6.QtCore import Qt, pyqtSignal, QThread
from PyQt6.QtGui import QColor, QBrush, QFont
import socket
from datetime import datetime


class PortScanWorker(QThread):
    """Background thread for port scanning"""
    
    progress_updated = pyqtSignal(int, str)
    port_found = pyqtSignal(dict)
    scan_completed = pyqtSignal(list)
    log_message = pyqtSignal(str)
    
    def __init__(self, target, start_port, end_port, timeout=1.0, threads=100):
        super().__init__()
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.timeout = timeout
        self.threads = threads
        self.is_running = True
    
    def run(self):
        try:
            self.log_message.emit(f"[*] Starting port scan on {self.target}")
            self.log_message.emit(f"[*] Scanning ports {self.start_port}-{self.end_port}")
            self.progress_updated.emit(0, "Initializing scanner...")
            
            try:
                ip = socket.gethostbyname(self.target)
                self.log_message.emit(f"[+] Resolved {self.target} to {ip}")
            except:
                ip = self.target
            
            from app.scanner.port_scanner import PortScanner
            scanner = PortScanner(ip, self.timeout, self.threads)
            scanner.set_progress_callback(self._on_progress)
            scanner.set_port_callback(self._on_port_found)
            
            results = scanner.scan_range(self.start_port, self.end_port)
            
            if self.is_running:
                self.scan_completed.emit(results)
                self.log_message.emit(f"[+] Scan complete! Found {len(results)} open ports")
            
        except Exception as e:
            self.log_message.emit(f"[!] Error: {str(e)}")
    
    def _on_progress(self, percent, message):
        self.progress_updated.emit(percent, message)
    
    def _on_port_found(self, port_info):
        """Emit port found signal when a port is discovered"""
        if self.is_running:
            self.port_found.emit(port_info)
            self.log_message.emit(f"[+] Found open port {port_info['port']}: {port_info['service'].upper()}")
    
    def stop(self):
        self.is_running = False


class PortScannerWidget(QWidget):
    """Port scanner widget for network scanning"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.scan_worker = None
        self.init_ui()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(10)
        
        # Target input
        target_group = QGroupBox("Target Configuration")
        target_group.setStyleSheet("QGroupBox { color: #ff6b00; font-weight: bold; }")
        target_layout = QHBoxLayout()
        
        target_layout.addWidget(QLabel("Target:"))
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("IP address or hostname (e.g., 192.168.1.1 or scanme.nmap.org)")
        self.target_input.setMinimumHeight(35)
        self.target_input.setText("scanme.nmap.org")
        target_layout.addWidget(self.target_input)
        
        target_group.setLayout(target_layout)
        layout.addWidget(target_group)
        
        # Port range configuration
        port_group = QGroupBox("Port Configuration")
        port_group.setStyleSheet("QGroupBox { color: #ff6b00; font-weight: bold; }")
        port_layout = QHBoxLayout()
        
        port_layout.addWidget(QLabel("Start Port:"))
        self.start_port = QSpinBox()
        self.start_port.setRange(1, 65535)
        self.start_port.setValue(1)
        port_layout.addWidget(self.start_port)
        
        port_layout.addWidget(QLabel("End Port:"))
        self.end_port = QSpinBox()
        self.end_port.setRange(1, 65535)
        self.end_port.setValue(1024)
        port_layout.addWidget(self.end_port)
        
        common_btn = QPushButton("Common Ports")
        common_btn.setObjectName("secondary")
        common_btn.clicked.connect(self.set_common_ports)
        port_layout.addWidget(common_btn)
        
        web_btn = QPushButton("Web Ports")
        web_btn.setObjectName("secondary")
        web_btn.clicked.connect(self.set_web_ports)
        port_layout.addWidget(web_btn)
        
        all_btn = QPushButton("All Ports")
        all_btn.setObjectName("secondary")
        all_btn.clicked.connect(self.set_all_ports)
        port_layout.addWidget(all_btn)
        
        port_group.setLayout(port_layout)
        layout.addWidget(port_group)
        
        # Scan options
        options_group = QGroupBox("Scan Options")
        options_group.setStyleSheet("QGroupBox { color: #ff6b00; font-weight: bold; }")
        options_layout = QHBoxLayout()
        
        options_layout.addWidget(QLabel("Timeout (s):"))
        self.timeout = QDoubleSpinBox()
        self.timeout.setRange(0.1, 5.0)
        self.timeout.setValue(1.0)
        self.timeout.setSingleStep(0.1)
        self.timeout.setDecimals(1)
        options_layout.addWidget(self.timeout)
        
        options_layout.addWidget(QLabel("Threads:"))
        self.threads = QSpinBox()
        self.threads.setRange(10, 500)
        self.threads.setValue(100)
        options_layout.addWidget(self.threads)
        
        self.service_detection = QCheckBox("Service Detection")
        self.service_detection.setChecked(True)
        options_layout.addWidget(self.service_detection)
        
        options_group.setLayout(options_layout)
        layout.addWidget(options_group)
        
        # Action buttons
        button_layout = QHBoxLayout()
        
        self.scan_btn = QPushButton("Start Scan")
        self.scan_btn.setObjectName("success")
        self.scan_btn.clicked.connect(self.start_scan)
        button_layout.addWidget(self.scan_btn)
        
        self.stop_btn = QPushButton("Stop Scan")
        self.stop_btn.setObjectName("danger")
        self.stop_btn.clicked.connect(self.stop_scan)
        self.stop_btn.setEnabled(False)
        button_layout.addWidget(self.stop_btn)
        
        self.clear_btn = QPushButton("Clear Results")
        self.clear_btn.setObjectName("secondary")
        self.clear_btn.clicked.connect(self.clear_results)
        button_layout.addWidget(self.clear_btn)
        
        layout.addLayout(button_layout)
        
        # Progress bar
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
            }
            QProgressBar::chunk {
                background-color: #ff6b00;
                border-radius: 3px;
            }
        """)
        layout.addWidget(self.progress_bar)
        
        # Results splitter
        splitter = QSplitter(Qt.Orientation.Vertical)
        
        # Results table
        results_widget = QWidget()
        results_layout = QVBoxLayout(results_widget)
        results_layout.setContentsMargins(0, 0, 0, 0)
        
        results_header = QLabel("Open Ports")
        results_header.setStyleSheet("font-weight: bold; color: #ff6b00; padding: 5px;")
        results_layout.addWidget(results_header)
        
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(5)
        self.results_table.setHorizontalHeaderLabels([
            "Port", "Service", "Status", "Banner", "Version"
        ])
        
        # FIXED: Check if header exists before setting resize modes
        header = self.results_table.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setStyleSheet("""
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
        """)
        results_layout.addWidget(self.results_table)
        splitter.addWidget(results_widget)
        
        # Log panel
        log_widget = QWidget()
        log_layout = QVBoxLayout(log_widget)
        log_layout.setContentsMargins(0, 0, 0, 0)
        
        log_header = QLabel("Scan Log")
        log_header.setStyleSheet("font-weight: bold; color: #ff6b00; padding: 5px;")
        log_layout.addWidget(log_header)
        
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setFontFamily("Consolas, Monaco, monospace")
        self.log_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #00ff00;
                border: 1px solid #ff6b00;
                border-radius: 3px;
                padding: 5px;
                font-size: 11px;
            }
        """)
        log_layout.addWidget(self.log_text)
        splitter.addWidget(log_widget)
        
        splitter.setSizes([400, 200])
        layout.addWidget(splitter)
        
        self.setLayout(layout)
    
    def set_common_ports(self):
        self.start_port.setValue(1)
        self.end_port.setValue(1024)
    
    def set_web_ports(self):
        self.start_port.setValue(80)
        self.end_port.setValue(443)
    
    def set_all_ports(self):
        self.start_port.setValue(1)
        self.end_port.setValue(65535)
    
    def start_scan(self):
        target = self.target_input.text().strip()
        if not target:
            QMessageBox.warning(self, "Error", "Please enter a target IP or hostname")
            return
        
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        self.log_text.clear()
        self.results_table.setRowCount(0)
        
        self.scan_worker = PortScanWorker(
            target,
            self.start_port.value(),
            self.end_port.value(),
            self.timeout.value(),
            self.threads.value()
        )
        
        self.scan_worker.progress_updated.connect(self.update_progress)
        self.scan_worker.port_found.connect(self.add_port_result)
        self.scan_worker.scan_completed.connect(self.on_scan_complete)
        self.scan_worker.log_message.connect(self.log_text.append)
        
        self.scan_worker.start()
    
    def stop_scan(self):
        if self.scan_worker and self.scan_worker.isRunning():
            self.scan_worker.stop()
            self.log_text.append("[*] Stopping scan...")
            self.scan_btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
    
    def update_progress(self, value, message):
        self.progress_bar.setValue(value)
        self.progress_bar.setFormat(f"{message} ({value}%)")
    
    def add_port_result(self, result):
        """Add discovered port to results table"""
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)
        
        # Port number
        port_item = QTableWidgetItem(str(result['port']))
        port_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.results_table.setItem(row, 0, port_item)
        
        # Service name
        service_item = QTableWidgetItem(result.get('service', 'unknown').upper())
        service_item.setForeground(QBrush(QColor("#ff6b00")))
        service_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.results_table.setItem(row, 1, service_item)
        
        # Status
        status_item = QTableWidgetItem("OPEN")
        status_item.setForeground(QBrush(QColor("#28a745")))
        status_item.setFont(QFont("", -1, QFont.Weight.Bold))
        status_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.results_table.setItem(row, 2, status_item)
        
        # Banner
        banner = result.get('banner', 'N/A')
        banner_item = QTableWidgetItem(banner[:80] if banner else 'N/A')
        self.results_table.setItem(row, 3, banner_item)
        
        # Version
        version = result.get('version', 'N/A')
        version_item = QTableWidgetItem(version if version else 'N/A')
        self.results_table.setItem(row, 4, version_item)
        
        # Scroll to show new entry
        self.results_table.scrollToBottom()
    
    def on_scan_complete(self, results):
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.progress_bar.setVisible(False)
        self.log_text.append(f"\n[+] Scan completed! Found {len(results)} open ports")
        
        if results:
            self.log_text.append("\n📊 OPEN PORTS SUMMARY:")
            for r in results:
                self.log_text.append(
                    f"   Port {r['port']}: {r.get('service', 'unknown').upper()} - {r.get('version', 'Unknown version')}"
                )
    
    def clear_results(self):
        self.results_table.setRowCount(0)
        self.log_text.clear()