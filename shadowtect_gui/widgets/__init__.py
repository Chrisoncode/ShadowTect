# widgets/__init__.py
from .dashboard import DashboardWidget
from .target import TargetWidget
from .results import ResultsWidget
from .report import ReportWidget
from .admin_panel import AdminPanelWidget
from .logger import LogViewer
from .settings import SettingsWidget

__all__ = [
    'DashboardWidget',
    'TargetWidget',
    'ResultsWidget',
    'ReportWidget',
    'AdminPanelWidget',
    'LogViewer',
    'SettingsWidget'
]