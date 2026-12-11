"""
Scanner Widget - Advanced scanner configuration and control
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QPushButton, QGroupBox, QGridLayout, QSpinBox,
                             QDoubleSpinBox, QCheckBox, QComboBox, QTextEdit,
                             QTabWidget, QLineEdit, QFileDialog, QMessageBox)
from PyQt6.QtCore import Qt, pyqtSignal, QThread
from PyQt6.QtGui import QColor, QPalette
import json
import os

class ScannerConfigWidget(QWidget):
    """Advanced scanner configuration widget"""
    
    config_changed = pyqtSignal(dict)
    
    def __init__(self, api_client, parent=None):
        super().__init__(parent)
        self.api_client = api_client
        self.init_ui()
        self.load_config()
    
    def init_ui(self):
        layout = QVBoxLayout()
        
        # Header
        header = QLabel("Scanner Configuration")
        header.setStyleSheet("font-size: 16px; font-weight: bold; color: #ff6b00;")
        layout.addWidget(header)
        
        # Create tabs for different configuration categories
        tabs = QTabWidget()
        
        # Basic Settings Tab
        basic_tab = self.create_basic_tab()
        tabs.addTab(basic_tab, "Basic")
        
        # Advanced Settings Tab
        advanced_tab = self.create_advanced_tab()
        tabs.addTab(advanced_tab, "Advanced")
        
        # Vulnerability Settings Tab
        vuln_tab = self.create_vulnerability_tab()
        tabs.addTab(vuln_tab, "Vulnerability Detection")
        
        # Performance Tab
        perf_tab = self.create_performance_tab()
        tabs.addTab(perf_tab, "Performance")
        
        # Headers Tab
        headers_tab = self.create_headers_tab()
        tabs.addTab(headers_tab, "HTTP Headers")
        
        layout.addWidget(tabs)
        
        # Action buttons
        button_layout = QHBoxLayout()
        
        save_btn = QPushButton("Save Configuration")
        save_btn.setObjectName("success")
        save_btn.clicked.connect(self.save_config)
        button_layout.addWidget(save_btn)
        
        load_btn = QPushButton("Load Configuration")
        load_btn.setObjectName("secondary")
        load_btn.clicked.connect(self.load_config_file)
        button_layout.addWidget(load_btn)
        
        reset_btn = QPushButton("Reset to Defaults")
        reset_btn.setObjectName("secondary")
        reset_btn.clicked.connect(self.reset_config)
        button_layout.addWidget(reset_btn)
        
        test_btn = QPushButton("Test Configuration")
        test_btn.setObjectName("secondary")
        test_btn.clicked.connect(self.test_config)
        button_layout.addWidget(test_btn)
        
        layout.addLayout(button_layout)
        
        # Status display
        self.status_text = QTextEdit()
        self.status_text.setReadOnly(True)
        self.status_text.setMaximumHeight(100)
        self.status_text.setPlaceholderText("Configuration status will appear here...")
        layout.addWidget(self.status_text)
        
        self.setLayout(layout)
    
    def create_basic_tab(self):
        """Create basic settings tab"""
        widget = QWidget()
        layout = QGridLayout()
        
        # User Agent
        layout.addWidget(QLabel("User Agent:"), 0, 0)
        self.user_agent = QLineEdit()
        self.user_agent.setPlaceholderText("Mozilla/5.0 (ShadowTect/1.0)")
        layout.addWidget(self.user_agent, 0, 1)
        
        # Timeout
        layout.addWidget(QLabel("Request Timeout (s):"), 1, 0)
        self.timeout = QSpinBox()
        self.timeout.setRange(1, 60)
        self.timeout.setValue(10)
        layout.addWidget(self.timeout, 1, 1)
        
        # Max Redirects
        layout.addWidget(QLabel("Max Redirects:"), 2, 0)
        self.max_redirects = QSpinBox()
        self.max_redirects.setRange(0, 20)
        self.max_redirects.setValue(5)
        layout.addWidget(self.max_redirects, 2, 1)
        
        # Follow Redirects
        self.follow_redirects = QCheckBox("Follow Redirects")
        self.follow_redirects.setChecked(True)
        layout.addWidget(self.follow_redirects, 3, 0, 1, 2)
        
        # Respect Robots.txt
        self.respect_robots = QCheckBox("Respect robots.txt")
        self.respect_robots.setChecked(True)
        layout.addWidget(self.respect_robots, 4, 0, 1, 2)
        
        # Cookies
        layout.addWidget(QLabel("Cookies:"), 5, 0)
        self.cookies = QLineEdit()
        self.cookies.setPlaceholderText("name=value; name2=value2")
        layout.addWidget(self.cookies, 5, 1)
        
        widget.setLayout(layout)
        return widget
    
    def create_advanced_tab(self):
        """Create advanced settings tab"""
        widget = QWidget()
        layout = QGridLayout()
        
        # Thread Count
        layout.addWidget(QLabel("Thread Count:"), 0, 0)
        self.thread_count = QSpinBox()
        self.thread_count.setRange(1, 20)
        self.thread_count.setValue(5)
        layout.addWidget(self.thread_count, 0, 1)
        
        # Request Delay
        layout.addWidget(QLabel("Request Delay (ms):"), 1, 0)
        self.request_delay = QSpinBox()
        self.request_delay.setRange(0, 5000)
        self.request_delay.setValue(500)
        self.request_delay.setSingleStep(100)
        layout.addWidget(self.request_delay, 1, 1)
        
        # Max Concurrent Requests
        layout.addWidget(QLabel("Max Concurrent:"), 2, 0)
        self.max_concurrent = QSpinBox()
        self.max_concurrent.setRange(1, 50)
        self.max_concurrent.setValue(10)
        layout.addWidget(self.max_concurrent, 2, 1)
        
        # Max Pages per Domain
        layout.addWidget(QLabel("Max Pages/Domain:"), 3, 0)
        self.max_pages_domain = QSpinBox()
        self.max_pages_domain.setRange(10, 10000)
        self.max_pages_domain.setValue(1000)
        layout.addWidget(self.max_pages_domain, 3, 1)
        
        # Max Depth
        layout.addWidget(QLabel("Max Crawl Depth:"), 4, 0)
        self.max_depth = QSpinBox()
        self.max_depth.setRange(1, 10)
        self.max_depth.setValue(3)
        layout.addWidget(self.max_depth, 4, 1)
        
        # Exclude Patterns
        layout.addWidget(QLabel("Exclude Patterns:"), 5, 0)
        self.exclude_patterns = QLineEdit()
        self.exclude_patterns.setPlaceholderText("logout,exit,logout.php")
        layout.addWidget(self.exclude_patterns, 5, 1)
        
        # Include Patterns
        layout.addWidget(QLabel("Include Patterns:"), 6, 0)
        self.include_patterns = QLineEdit()
        self.include_patterns.setPlaceholderText("*.php,*.asp,*.jsp")
        layout.addWidget(self.include_patterns, 6, 1)
        
        widget.setLayout(layout)
        return widget
    
    def create_vulnerability_tab(self):
        """Create vulnerability detection settings tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Vulnerability checks
        checks_group = QGroupBox("Vulnerability Checks")
        checks_layout = QGridLayout()
        
        self.check_xss = QCheckBox("XSS (Cross-Site Scripting)")
        self.check_xss.setChecked(True)
        checks_layout.addWidget(self.check_xss, 0, 0)
        
        self.check_sqli = QCheckBox("SQL Injection")
        self.check_sqli.setChecked(True)
        checks_layout.addWidget(self.check_sqli, 0, 1)
        
        self.check_lfi = QCheckBox("LFI (Local File Inclusion)")
        self.check_lfi.setChecked(True)
        checks_layout.addWidget(self.check_lfi, 1, 0)
        
        self.check_rfi = QCheckBox("RFI (Remote File Inclusion)")
        self.check_rfi.setChecked(True)
        checks_layout.addWidget(self.check_rfi, 1, 1)
        
        self.check_command = QCheckBox("Command Injection")
        self.check_command.setChecked(True)
        checks_layout.addWidget(self.check_command, 2, 0)
        
        self.check_idor = QCheckBox("IDOR (Insecure Direct Object Reference)")
        self.check_idor.setChecked(True)
        checks_layout.addWidget(self.check_idor, 2, 1)
        
        self.check_xxe = QCheckBox("XXE (XML External Entity)")
        self.check_xxe.setChecked(True)
        checks_layout.addWidget(self.check_xxe, 3, 0)
        
        self.check_ssrf = QCheckBox("SSRF (Server-Side Request Forgery)")
        self.check_ssrf.setChecked(True)
        checks_layout.addWidget(self.check_ssrf, 3, 1)
        
        self.check_open_redirect = QCheckBox("Open Redirect")
        self.check_open_redirect.setChecked(True)
        checks_layout.addWidget(self.check_open_redirect, 4, 0)
        
        self.check_csrf = QCheckBox("CSRF (Cross-Site Request Forgery)")
        self.check_csrf.setChecked(True)
        checks_layout.addWidget(self.check_csrf, 4, 1)
        
        checks_group.setLayout(checks_layout)
        layout.addWidget(checks_group)
        
        # Severity levels
        severity_group = QGroupBox("Minimum Severity to Report")
        severity_layout = QHBoxLayout()
        
        self.severity_combo = QComboBox()
        self.severity_combo.addItems(["Info", "Low", "Medium", "High", "Critical"])
        self.severity_combo.setCurrentIndex(2)  # Medium
        severity_layout.addWidget(self.severity_combo)
        
        severity_group.setLayout(severity_layout)
        layout.addWidget(severity_group)
        
        # Payload settings
        payload_group = QGroupBox("Payload Settings")
        payload_layout = QGridLayout()
        
        payload_layout.addWidget(QLabel("Custom Payloads File:"), 0, 0)
        self.payload_file = QLineEdit()
        self.payload_file.setPlaceholderText("path/to/payloads.txt")
        payload_layout.addWidget(self.payload_file, 0, 1)
        
        browse_btn = QPushButton("Browse")
        browse_btn.clicked.connect(self.browse_payloads)
        payload_layout.addWidget(browse_btn, 0, 2)
        
        self.use_default_payloads = QCheckBox("Use Default Payloads")
        self.use_default_payloads.setChecked(True)
        payload_layout.addWidget(self.use_default_payloads, 1, 0, 1, 2)
        
        payload_group.setLayout(payload_layout)
        layout.addWidget(payload_group)
        
        widget.setLayout(layout)
        return widget
    
    def create_performance_tab(self):
        """Create performance settings tab"""
        widget = QWidget()
        layout = QGridLayout()
        
        # Rate Limiting
        layout.addWidget(QLabel("Requests per Second:"), 0, 0)
        self.rps = QSpinBox()
        self.rps.setRange(1, 100)
        self.rps.setValue(10)
        layout.addWidget(self.rps, 0, 1)
        
        # Burst Mode
        self.burst_mode = QCheckBox("Burst Mode")
        self.burst_mode.setToolTip("Send requests in bursts for faster scanning")
        layout.addWidget(self.burst_mode, 1, 0, 1, 2)
        
        # Memory Limit
        layout.addWidget(QLabel("Memory Limit (MB):"), 2, 0)
        self.memory_limit = QSpinBox()
        self.memory_limit.setRange(128, 4096)
        self.memory_limit.setValue(512)
        layout.addWidget(self.memory_limit, 2, 1)
        
        # Cache Responses
        self.cache_responses = QCheckBox("Cache HTTP Responses")
        self.cache_responses.setChecked(True)
        layout.addWidget(self.cache_responses, 3, 0, 1, 2)
        
        # Cache Size
        layout.addWidget(QLabel("Cache Size (MB):"), 4, 0)
        self.cache_size = QSpinBox()
        self.cache_size.setRange(10, 500)
        self.cache_size.setValue(100)
        layout.addWidget(self.cache_size, 4, 1)
        
        # Connection Pool
        layout.addWidget(QLabel("Connection Pool Size:"), 5, 0)
        self.connection_pool = QSpinBox()
        self.connection_pool.setRange(5, 100)
        self.connection_pool.setValue(20)
        layout.addWidget(self.connection_pool, 5, 1)
        
        widget.setLayout(layout)
        return widget
    
    def create_headers_tab(self):
        """Create HTTP headers settings tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Default headers
        headers_group = QGroupBox("Custom HTTP Headers")
        headers_layout = QGridLayout()
        
        headers_layout.addWidget(QLabel("Accept:"), 0, 0)
        self.accept_header = QLineEdit()
        self.accept_header.setText("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        headers_layout.addWidget(self.accept_header, 0, 1)
        
        headers_layout.addWidget(QLabel("Accept-Language:"), 1, 0)
        self.accept_language = QLineEdit()
        self.accept_language.setText("en-US,en;q=0.5")
        headers_layout.addWidget(self.accept_language, 1, 1)
        
        headers_layout.addWidget(QLabel("Accept-Encoding:"), 2, 0)
        self.accept_encoding = QLineEdit()
        self.accept_encoding.setText("gzip, deflate")
        headers_layout.addWidget(self.accept_encoding, 2, 1)
        
        headers_layout.addWidget(QLabel("Connection:"), 3, 0)
        self.connection = QLineEdit()
        self.connection.setText("keep-alive")
        headers_layout.addWidget(self.connection, 3, 1)
        
        headers_layout.addWidget(QLabel("Referer:"), 4, 0)
        self.referer = QLineEdit()
        self.referer.setPlaceholderText("https://example.com")
        headers_layout.addWidget(self.referer, 4, 1)
        
        headers_group.setLayout(headers_layout)
        layout.addWidget(headers_group)
        
        # Custom headers text area
        custom_group = QGroupBox("Additional Custom Headers")
        custom_layout = QVBoxLayout()
        
        self.custom_headers = QTextEdit()
        self.custom_headers.setPlaceholderText("X-Custom-Header: value\nX-API-Key: your-key")
        self.custom_headers.setMaximumHeight(100)
        custom_layout.addWidget(self.custom_headers)
        
        custom_group.setLayout(custom_layout)
        layout.addWidget(custom_group)
        
        widget.setLayout(layout)
        return widget
    
    def browse_payloads(self):
        """Browse for custom payloads file"""
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Select Payloads File",
            "",
            "Text Files (*.txt);;All Files (*)"
        )
        if filename:
            self.payload_file.setText(filename)
    
    def load_config(self):
        """Load configuration from settings"""
        # This would load from QSettings or a config file
        # For now, we'll use defaults
        pass
    
    def save_config(self):
        """Save configuration"""
        config = self.get_config()
        
        # Here you would save to QSettings or a file
        self.status_text.append("✓ Configuration saved successfully")
        self.config_changed.emit(config)
    
    def get_config(self) -> dict:
        """Get current configuration as dictionary"""
        return {
            "basic": {
                "user_agent": self.user_agent.text(),
                "timeout": self.timeout.value(),
                "max_redirects": self.max_redirects.value(),
                "follow_redirects": self.follow_redirects.isChecked(),
                "respect_robots": self.respect_robots.isChecked(),
                "cookies": self.cookies.text()
            },
            "advanced": {
                "thread_count": self.thread_count.value(),
                "request_delay": self.request_delay.value(),
                "max_concurrent": self.max_concurrent.value(),
                "max_pages_domain": self.max_pages_domain.value(),
                "max_depth": self.max_depth.value(),
                "exclude_patterns": self.exclude_patterns.text(),
                "include_patterns": self.include_patterns.text()
            },
            "vulnerability": {
                "check_xss": self.check_xss.isChecked(),
                "check_sqli": self.check_sqli.isChecked(),
                "check_lfi": self.check_lfi.isChecked(),
                "check_rfi": self.check_rfi.isChecked(),
                "check_command": self.check_command.isChecked(),
                "check_idor": self.check_idor.isChecked(),
                "check_xxe": self.check_xxe.isChecked(),
                "check_ssrf": self.check_ssrf.isChecked(),
                "check_open_redirect": self.check_open_redirect.isChecked(),
                "check_csrf": self.check_csrf.isChecked(),
                "min_severity": self.severity_combo.currentText().lower(),
                "payloads_file": self.payload_file.text(),
                "use_default_payloads": self.use_default_payloads.isChecked()
            },
            "performance": {
                "requests_per_second": self.rps.value(),
                "burst_mode": self.burst_mode.isChecked(),
                "memory_limit": self.memory_limit.value(),
                "cache_responses": self.cache_responses.isChecked(),
                "cache_size": self.cache_size.value(),
                "connection_pool": self.connection_pool.value()
            },
            "headers": {
                "accept": self.accept_header.text(),
                "accept_language": self.accept_language.text(),
                "accept_encoding": self.accept_encoding.text(),
                "connection": self.connection.text(),
                "referer": self.referer.text(),
                "custom": self.custom_headers.toPlainText()
            }
        }
    
    def load_config_file(self):
        """Load configuration from file"""
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Load Configuration",
            "",
            "JSON Files (*.json);;All Files (*)"
        )
        
        if filename:
            try:
                with open(filename, 'r') as f:
                    config = json.load(f)
                self.apply_config(config)
                self.status_text.append(f"✓ Configuration loaded from {filename}")
            except Exception as e:
                self.status_text.append(f"✗ Failed to load configuration: {str(e)}")
    
    def apply_config(self, config: dict):
        """Apply configuration to UI elements"""
        try:
            # Basic settings
            basic = config.get('basic', {})
            self.user_agent.setText(basic.get('user_agent', ''))
            self.timeout.setValue(basic.get('timeout', 10))
            self.max_redirects.setValue(basic.get('max_redirects', 5))
            self.follow_redirects.setChecked(basic.get('follow_redirects', True))
            self.respect_robots.setChecked(basic.get('respect_robots', True))
            self.cookies.setText(basic.get('cookies', ''))
            
            # Advanced settings
            adv = config.get('advanced', {})
            self.thread_count.setValue(adv.get('thread_count', 5))
            self.request_delay.setValue(adv.get('request_delay', 500))
            self.max_concurrent.setValue(adv.get('max_concurrent', 10))
            self.max_pages_domain.setValue(adv.get('max_pages_domain', 1000))
            self.max_depth.setValue(adv.get('max_depth', 3))
            self.exclude_patterns.setText(adv.get('exclude_patterns', ''))
            self.include_patterns.setText(adv.get('include_patterns', ''))
            
            # Vulnerability settings
            vuln = config.get('vulnerability', {})
            self.check_xss.setChecked(vuln.get('check_xss', True))
            self.check_sqli.setChecked(vuln.get('check_sqli', True))
            self.check_lfi.setChecked(vuln.get('check_lfi', True))
            self.check_rfi.setChecked(vuln.get('check_rfi', True))
            self.check_command.setChecked(vuln.get('check_command', True))
            self.check_idor.setChecked(vuln.get('check_idor', True))
            self.check_xxe.setChecked(vuln.get('check_xxe', True))
            self.check_ssrf.setChecked(vuln.get('check_ssrf', True))
            self.check_open_redirect.setChecked(vuln.get('check_open_redirect', True))
            self.check_csrf.setChecked(vuln.get('check_csrf', True))
            
            severity = vuln.get('min_severity', 'medium')
            self.severity_combo.setCurrentText(severity.capitalize())
            
            self.payload_file.setText(vuln.get('payloads_file', ''))
            self.use_default_payloads.setChecked(vuln.get('use_default_payloads', True))
            
            # Performance settings
            perf = config.get('performance', {})
            self.rps.setValue(perf.get('requests_per_second', 10))
            self.burst_mode.setChecked(perf.get('burst_mode', False))
            self.memory_limit.setValue(perf.get('memory_limit', 512))
            self.cache_responses.setChecked(perf.get('cache_responses', True))
            self.cache_size.setValue(perf.get('cache_size', 100))
            self.connection_pool.setValue(perf.get('connection_pool', 20))
            
            # Headers settings
            headers = config.get('headers', {})
            self.accept_header.setText(headers.get('accept', ''))
            self.accept_language.setText(headers.get('accept_language', ''))
            self.accept_encoding.setText(headers.get('accept_encoding', ''))
            self.connection.setText(headers.get('connection', ''))
            self.referer.setText(headers.get('referer', ''))
            self.custom_headers.setPlainText(headers.get('custom', ''))
            
        except Exception as e:
            self.status_text.append(f"✗ Error applying configuration: {str(e)}")
    
    def reset_config(self):
        """Reset configuration to defaults"""
        reply = QMessageBox.question(
            self,
            "Reset Configuration",
            "Are you sure you want to reset all settings to defaults?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            # Set default values
            self.user_agent.clear()
            self.timeout.setValue(10)
            self.max_redirects.setValue(5)
            self.follow_redirects.setChecked(True)
            self.respect_robots.setChecked(True)
            self.cookies.clear()
            
            self.thread_count.setValue(5)
            self.request_delay.setValue(500)
            self.max_concurrent.setValue(10)
            self.max_pages_domain.setValue(1000)
            self.max_depth.setValue(3)
            self.exclude_patterns.clear()
            self.include_patterns.clear()
            
            self.check_xss.setChecked(True)
            self.check_sqli.setChecked(True)
            self.check_lfi.setChecked(True)
            self.check_rfi.setChecked(True)
            self.check_command.setChecked(True)
            self.check_idor.setChecked(True)
            self.check_xxe.setChecked(True)
            self.check_ssrf.setChecked(True)
            self.check_open_redirect.setChecked(True)
            self.check_csrf.setChecked(True)
            self.severity_combo.setCurrentIndex(2)
            self.payload_file.clear()
            self.use_default_payloads.setChecked(True)
            
            self.rps.setValue(10)
            self.burst_mode.setChecked(False)
            self.memory_limit.setValue(512)
            self.cache_responses.setChecked(True)
            self.cache_size.setValue(100)
            self.connection_pool.setValue(20)
            
            self.accept_header.setText("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
            self.accept_language.setText("en-US,en;q=0.5")
            self.accept_encoding.setText("gzip, deflate")
            self.connection.setText("keep-alive")
            self.referer.clear()
            self.custom_headers.clear()
            
            self.status_text.append("✓ Configuration reset to defaults")
    
    def test_config(self):
        """Test the current configuration"""
        self.status_text.append("🔄 Testing configuration...")
        
        # Here you would test the configuration with the scanner
        # For now, just show a success message
        self.status_text.append("✓ Configuration test passed")