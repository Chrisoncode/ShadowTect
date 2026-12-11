from typing import Optional, List, Dict, Any
from datetime import datetime
from dataclasses import dataclass, field, asdict
from enum import Enum


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScanStatus(Enum):
    PENDING = "pending"
    VALIDATING = "validating"
    CRAWLING = "crawling"
    SCANNING = "scanning"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ScanResult:
    """Scan result data structure for business logic"""
    target_url: str
    status: ScanStatus
    start_time: datetime
    end_time: Optional[datetime] = None
    vulnerabilities: List[Dict] = field(default_factory=list)
    discovered_urls: List[str] = field(default_factory=list)
    statistics: Dict[str, Any] = field(default_factory=dict)
    scan_id: Optional[str] = None
    user_id: Optional[int] = None
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for serialization"""
        result = asdict(self)
        result['status'] = self.status.value
        result['start_time'] = self.start_time.isoformat()
        if self.end_time:
            result['end_time'] = self.end_time.isoformat()
        return result
    
    @property
    def duration(self) -> Optional[float]:
        """Get scan duration in seconds"""
        if self.end_time:
            return (self.end_time - self.start_time).total_seconds()
        return None
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'ScanResult':
        """Create ScanResult from dictionary"""
        # Convert string status back to enum
        status_str = data.get('status')
        if isinstance(status_str, str):
            try:
                data['status'] = ScanStatus(status_str)
            except ValueError:
                data['status'] = ScanStatus.COMPLETED
        
        # Convert string times back to datetime
        for time_field in ['start_time', 'end_time']:
            if time_field in data and isinstance(data[time_field], str):
                data[time_field] = datetime.fromisoformat(data[time_field].replace('Z', '+00:00'))
        
        return cls(**data)


@dataclass
class Vulnerability:
    """Vulnerability data structure"""
    type: str
    severity: str
    url: str
    description: str
    confidence: str = "medium"
    payload: Optional[str] = None
    http_method: Optional[str] = None
    parameter: Optional[str] = None
    proof: Optional[str] = None
    
    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class ScanConfig:
    """Scan configuration"""
    max_pages: int = 30
    delay: float = 0.5
    allow_localhost: bool = False
    scan_type: str = "full"  # quick, full, deep
    timeout: int = 10
    user_agent: str = "Mozilla/5.0 (ShadowTect/1.0)"
    
    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class ScanStatistics:
    """Scan statistics"""
    urls_discovered: int = 0
    urls_scanned: int = 0
    vulnerabilities_found: int = 0
    severity_counts: Dict[str, int] = field(default_factory=dict)
    crawl_stats: Dict[str, Any] = field(default_factory=dict)
    validation_result: Dict[str, Any] = field(default_factory=dict)
    scan_duration: float = 0.0
    
    def update_severity_counts(self, vulnerabilities: List[Dict]):
        """Update severity counts from vulnerabilities"""
        self.severity_counts = {severity.value: 0 for severity in Severity}
        for vuln in vulnerabilities:
            severity = vuln.get('severity', Severity.INFO.value)
            if severity in self.severity_counts:
                self.severity_counts[severity] += 1
            else:
                self.severity_counts[severity] = 1