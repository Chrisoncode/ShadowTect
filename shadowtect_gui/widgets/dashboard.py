"""
Dashboard Widget - Overview and Statistics
"""
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, 
                             QFrame, QGridLayout, QPushButton, QTextEdit,
                             QScrollArea, QSizePolicy)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QSize
from PyQt6.QtGui import QFont, QColor, QPalette, QIcon
import os
import time
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

MATPLOTLIB_AVAILABLE = False
try:
    import matplotlib
    matplotlib.use('QtAgg') 
    from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg  # ✅ Correct import
    from matplotlib.figure import Figure  
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    print("Warning: matplotlib not available - charts will be disabled")


if TYPE_CHECKING:
    class MplCanvas(FigureCanvasQTAgg):
        pass
elif MATPLOTLIB_AVAILABLE:
    class MplCanvas(FigureCanvasQTAgg):
        pass
else:
    class MplCanvas(QWidget):
        def __init__(self, figure=None):
            super().__init__()
            self.figure = figure
            self.setMinimumSize(100, 100)
            self.setStyleSheet("background-color: #2d2d2d; border: 1px solid #ff6b00;")
        
        def draw(self):
            pass


class StatCard(QFrame):
    """Modern statistics card widget"""
    
    def __init__(self, title, value, icon=None, color="#ff6b00", parent=None):
        super().__init__(parent)
        self.setObjectName("statCard")
        self.setStyleSheet(f"""
            QFrame#statCard {{
                background-color: #2d2d2d;
                border: 1px solid {color};
                border-radius: 8px;
                padding: 15px;
                min-width: 150px;
                max-width: 200px;
            }}
            QLabel {{
                color: white;
            }}
            QLabel#value {{
                color: {color};
                font-size: 28px;
                font-weight: bold;
            }}
            QLabel#title {{
                font-size: 14px;
                color: #999;
            }}
        """)
        
        layout = QVBoxLayout()
        layout.setSpacing(5)
        
        title_layout = QHBoxLayout()
        if icon and os.path.exists(icon):
            icon_label = QLabel()
            icon_label.setPixmap(QIcon(icon).pixmap(20, 20))
            title_layout.addWidget(icon_label)
        
        title_label = QLabel(title)
        title_label.setObjectName("title")
        title_layout.addWidget(title_label)
        title_layout.addStretch()
        layout.addLayout(title_layout)
        
        self.value_label = QLabel(str(value))
        self.value_label.setObjectName("value")
        self.value_label.setAlignment(Qt.AlignmentFlag.AlignRight)
        layout.addWidget(self.value_label)
        
        self.setLayout(layout)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.last_value = str(value)
    
    def update_value(self, value):
        """Only update if value actually changed"""
        new_value = str(value)
        if new_value != self.last_value:
            self.value_label.setText(new_value)
            self.last_value = new_value


class VulnerabilityChart(MplCanvas):  #  Use aliased base class
    """Pie chart for vulnerability distribution - Real data only"""
    
    def __init__(self, parent=None):
        if MATPLOTLIB_AVAILABLE:
            self._figure = Figure(figsize=(5, 4), facecolor='#2d2d2d')
            super().__init__(self._figure)
            self.axes = self._figure.add_subplot(111)
        else:
            super().__init__()
            self._figure = None
            self.axes = None

        self.setParent(parent)
        self.setMinimumSize(300, 250)
        self.last_severity_counts = None
        self.update_chart({'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0})
    
    def update_chart(self, severity_counts):
        """Update chart only if data changed"""
        if not MATPLOTLIB_AVAILABLE or self.axes is None or self._figure is None:
            return
        
        if self.last_severity_counts == severity_counts:
            return

        self.last_severity_counts = severity_counts.copy() if severity_counts else None
        self.axes.clear()
        
        colors = {
            'critical': '#dc3545',
            'high': '#ff6b00',
            'medium': '#ffc107',
            'low': '#17a2b8',
            'info': '#6c757d'
        }
        
        data = {k: v for k, v in severity_counts.items() if v > 0}
        
        if not data:
            self.axes.text(0.5, 0.5, 'No vulnerabilities',
                          horizontalalignment='center',
                          verticalalignment='center',
                          transform=self.axes.transAxes,
                          color='white', fontsize=12)
        else:
            values = list(data.values())
            labels = list(data.keys())
            color_list = [colors.get(k, '#ff6b00') for k in labels]
            
            result = self.axes.pie(
                values, labels=labels, colors=color_list,
                autopct='%1.1f%%', textprops={'color': 'white', 'fontsize': 10}
            )
            wedges, texts = result[0], result[1]
            autotexts = result[2] if len(result) > 2 else []
            for autotext in autotexts:
                autotext.set_color('white')
                autotext.set_fontsize(9)
        
        self.axes.set_facecolor('#2d2d2d')
        self._figure.patch.set_facecolor('#2d2d2d')
        self._figure.tight_layout()
        self.draw()


class ScanHistoryChart(MplCanvas):  #  Use aliased base class
    """Line chart for scan history - Real data from database"""
    
    def __init__(self, parent=None):
        if MATPLOTLIB_AVAILABLE:
            self._figure = Figure(figsize=(7, 4), facecolor='#2d2d2d')
            super().__init__(self._figure)
            self.axes = self._figure.add_subplot(111)
        else:
            super().__init__()
            self._figure = None
            self.axes = None

        self.setParent(parent)
        self.setMinimumSize(400, 250)
        self.last_history_data = None
    
    def update_chart(self, history_data):
        """Update chart only if data changed"""
        if not MATPLOTLIB_AVAILABLE or self.axes is None or self._figure is None:
            return
        
        if self.last_history_data == history_data:
            return

        self.last_history_data = history_data.copy() if history_data else None
        self.axes.clear()
        
        if not history_data:
            self.axes.text(0.5, 0.5, 'No scan history',
                          horizontalalignment='center',
                          verticalalignment='center',
                          transform=self.axes.transAxes,
                          color='white', fontsize=12)
        else:
            dates = list(history_data.keys())
            counts = list(history_data.values())
            
            self.axes.plot(dates, counts, color='#ff6b00', linewidth=2, marker='o', markersize=8)
            self.axes.fill_between(dates, counts, alpha=0.3, color='#ff6b00')
            self.axes.tick_params(colors='white', labelsize=9)
            self.axes.set_xlabel('Date', color='white', fontsize=10)
            self.axes.set_ylabel('Scans', color='white', fontsize=10)
            
            for label in self.axes.get_xticklabels():
                label.set_rotation(45)
                label.set_color('white')
                label.set_fontsize(8)
            for label in self.axes.get_yticklabels():
                label.set_color('white')
                label.set_fontsize(9)
            
            self.axes.grid(True, alpha=0.3, color='#666', linestyle='--')
            self.axes.set_ylim(bottom=0)
        
        self.axes.set_facecolor('#2d2d2d')
        self._figure.patch.set_facecolor('#2d2d2d')
        self._figure.tight_layout()
        self.draw()


class DashboardWidget(QWidget):
    """Main dashboard widget with REAL data from database"""
    
    refresh_requested = pyqtSignal()
    
    def __init__(self, db=None, parent=None):
        super().__init__(parent)
        self.db = db
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        
        self.last_stats = {}
        self.last_history_data = None
        self.is_refreshing = False
        self.refresh_debounce_timer = QTimer()
        self.refresh_debounce_timer.setSingleShot(True)
        self.refresh_debounce_timer.timeout.connect(self._do_refresh)
        
        self.init_ui()
        
        # Auto-refresh every 60 seconds
        self.refresh_timer = QTimer()
        self.refresh_timer.timeout.connect(self.refresh_data)
        self.refresh_timer.start(60000)
    
    def init_ui(self):
        main_layout = QVBoxLayout()
        main_layout.setContentsMargins(20, 20, 20, 20)
        main_layout.setSpacing(20)
        
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet("QScrollArea { background-color: transparent; }")
        
        container = QWidget()
        container.setStyleSheet("background-color: transparent;")
        layout = QVBoxLayout(container)
        layout.setSpacing(25)
        
        header = QLabel("Dashboard")
        header.setStyleSheet("font-size: 28px; font-weight: bold; color: #ff6b00;")
        header.setAlignment(Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(header)
        
        stats_widget = QWidget()
        stats_layout = QGridLayout(stats_widget)
        stats_layout.setSpacing(15)
        
        icons_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "resources", "icons")
        
        def icon_path(name):
            p = os.path.join(icons_dir, name)
            return p if os.path.exists(p) else None

        self.total_scans_card = StatCard("Total Scans", "0", icon=icon_path("scanner.png"), color="#ff6b00")
        self.completed_scans_card = StatCard("Completed", "0", icon=icon_path("check.png"), color="#28a745")
        self.running_scans_card = StatCard("Running", "0", icon=icon_path("play.png"), color="#17a2b8")
        self.vulnerabilities_card = StatCard("Vulnerabilities", "0", icon=icon_path("vulnerability.png"), color="#dc3545")
        
        stats_layout.addWidget(self.total_scans_card, 0, 0, Qt.AlignmentFlag.AlignCenter)
        stats_layout.addWidget(self.completed_scans_card, 0, 1, Qt.AlignmentFlag.AlignCenter)
        stats_layout.addWidget(self.running_scans_card, 1, 0, Qt.AlignmentFlag.AlignCenter)
        stats_layout.addWidget(self.vulnerabilities_card, 1, 1, Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(stats_widget)
        
        charts_layout = QHBoxLayout()
        charts_layout.setSpacing(20)
        
        vuln_frame = QFrame()
        vuln_frame.setStyleSheet("QFrame { background-color: #2d2d2d; border-radius: 8px; padding: 15px; }")
        vuln_frame.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        vuln_layout = QVBoxLayout(vuln_frame)
        vuln_header = QLabel("Vulnerability Distribution")
        vuln_header.setStyleSheet("font-size: 16px; font-weight: bold; color: white;")
        vuln_layout.addWidget(vuln_header)
        self.vuln_chart = VulnerabilityChart()
        self.vuln_chart.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        vuln_layout.addWidget(self.vuln_chart)
        charts_layout.addWidget(vuln_frame, stretch=1)
        
        history_frame = QFrame()
        history_frame.setStyleSheet("QFrame { background-color: #2d2d2d; border-radius: 8px; padding: 15px; }")
        history_frame.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        history_layout = QVBoxLayout(history_frame)
        history_header = QLabel("Scan History (Last 7 Days)")
        history_header.setStyleSheet("font-size: 16px; font-weight: bold; color: white;")
        history_layout.addWidget(history_header)
        self.history_chart = ScanHistoryChart()
        self.history_chart.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        history_layout.addWidget(self.history_chart)
        charts_layout.addWidget(history_frame, stretch=2)
        layout.addLayout(charts_layout)
        
        activity_frame = QFrame()
        activity_frame.setStyleSheet("QFrame { background-color: #2d2d2d; border-radius: 8px; padding: 15px; }")
        activity_layout = QVBoxLayout(activity_frame)
        activity_header = QLabel("Recent Activity")
        activity_header.setStyleSheet("font-size: 16px; font-weight: bold; color: white;")
        activity_layout.addWidget(activity_header)
        self.activity_text = QTextEdit()
        self.activity_text.setReadOnly(True)
        self.activity_text.setMaximumHeight(150)
        self.activity_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #00ff00;
                font-family: 'Consolas', monospace;
                border: none;
                border-radius: 4px;
                padding: 10px;
            }
        """)
        activity_layout.addWidget(self.activity_text)
        layout.addWidget(activity_frame)
        
        refresh_layout = QHBoxLayout()
        refresh_layout.addStretch()
        self.refresh_btn = QPushButton("Refresh Dashboard")
        self.refresh_btn.setObjectName("secondary")
        refresh_icon = icon_path("refresh.png")
        if refresh_icon:
            self.refresh_btn.setIcon(QIcon(refresh_icon))
            self.refresh_btn.setIconSize(QSize(20, 20))
        self.refresh_btn.clicked.connect(self.refresh_data)
        self.refresh_btn.setMinimumWidth(150)
        refresh_layout.addWidget(self.refresh_btn)
        layout.addLayout(refresh_layout)
        
        scroll.setWidget(container)
        main_layout.addWidget(scroll)
        self.setLayout(main_layout)
        
        self.refresh_data()
    
    def refresh_data(self):
        """Refresh dashboard data with debouncing"""
        if self.is_refreshing:
            return
        self.refresh_debounce_timer.start(100)
    
    def _do_refresh(self):
        """Actual refresh method - called after debounce"""
        if self.is_refreshing:
            return
        self.is_refreshing = True
        try:
            if self.db is None:
                self.activity_text.append("Database not available")
                return
            
            assert self.db is not None  # For type checker
            
            user_id = 1
            all_scans = self.db.get_user_scans(user_id, limit=1000, offset=0)
            
            total_scans = len(all_scans)
            completed_scans = len([s for s in all_scans if s.get('status') == 'completed'])
            running_scans = len([s for s in all_scans if s.get('status') == 'running'])
            
            total_vulns = 0
            severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
            
            try:
                for scan in all_scans:
                    scan_db_id = scan.get('id')
                    if scan_db_id:
                        vulns = self.db.get_vulnerabilities(scan_db_id)  # type: ignore
                        for vuln in vulns:
                            total_vulns += 1
                            severity = vuln.get('severity', 'info').lower()
                            if severity in severity_counts:
                                severity_counts[severity] += 1
                            else:
                                severity_counts['info'] += 1
            except Exception as e:
                print(f"Error getting vulnerabilities: {e}")
            
            self.total_scans_card.update_value(total_scans)
            self.completed_scans_card.update_value(completed_scans)
            self.running_scans_card.update_value(running_scans)
            self.vulnerabilities_card.update_value(total_vulns)
            self.vuln_chart.update_chart(severity_counts)
            
            history_data = self.generate_history_data(all_scans)
            self.history_chart.update_chart(history_data)
            self.update_recent_activity(all_scans)
            
            self.last_stats = {
                'total_scans': total_scans,
                'completed_scans': completed_scans,
                'running_scans': running_scans,
                'total_vulns': total_vulns,
                'severity_counts': severity_counts
            }
            
        except Exception as e:
            self.activity_text.append(f"Error refreshing dashboard: {str(e)}")
            import traceback
            traceback.print_exc()
        finally:
            self.is_refreshing = False
    
    def generate_history_data(self, scans):
        """Generate scan history data from actual database records"""
        history = {}
        if not scans:
            return history
        try:
            today = datetime.now()
            for i in range(6, -1, -1):
                date = today - timedelta(days=i)
                history[date.strftime('%m/%d')] = 0
            
            for scan in scans:
                created_at = scan.get('created_at')
                if created_at:
                    try:
                        if isinstance(created_at, str):
                            if 'T' in created_at:
                                scan_date = datetime.fromisoformat(created_at.replace('Z', '+00:00'))
                            else:
                                scan_date = datetime.strptime(created_at, '%Y-%m-%d %H:%M:%S')
                        else:
                            scan_date = created_at
                        
                        if scan_date.date() >= (today - timedelta(days=7)).date():
                            date_str = scan_date.strftime('%m/%d')
                            if date_str in history:
                                history[date_str] += 1
                    except Exception as e:
                        print(f"Error parsing date: {e}")
                        continue
            
            return dict(sorted(history.items()))
        except Exception as e:
            print(f"Error generating history data: {e}")
            return {}
    
    def update_recent_activity(self, scans):
        """Update recent activity log with real scan data"""
        try:
            if not scans:
                self.activity_text.clear()
                self.activity_text.setText("No recent activity")
                return
            
            recent_scans = sorted(scans, key=lambda x: x.get('created_at', ''), reverse=True)[:10]
            
            new_content = []
            for scan in recent_scans:
                timestamp = scan.get('created_at', 'Unknown')
                if timestamp and timestamp != 'Unknown':
                    if isinstance(timestamp, str):
                        if 'T' in timestamp:
                            timestamp = timestamp[:19].replace('T', ' ')
                        elif len(timestamp) > 19:
                            timestamp = timestamp[:19]
                
                target = scan.get('target_url', 'Unknown')[:50]
                status = scan.get('status', 'unknown')
                
                vuln_count = 0
                try:
                    scan_db_id = scan.get('id')
                    if scan_db_id:
                        vulns = self.db.get_vulnerabilities(scan_db_id)  # type: ignore
                        vuln_count = len(vulns)
                except:
                    pass
                
                new_content.append(
                    f"[{timestamp}] {target} - {status.upper()} - {vuln_count} vulnerabilities"
                )
            
            new_text = "\n".join(new_content)
            if new_text != self.activity_text.toPlainText():
                self.activity_text.clear()
                self.activity_text.setText(new_text)
                
        except Exception as e:
            self.activity_text.append(f"Error loading activity: {str(e)}")