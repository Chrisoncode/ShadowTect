"""
Port Scanner Module - Network port scanning functionality
"""
import socket
import threading
import time
from datetime import datetime
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import re

class PortScanner:
    """Network port scanner with service detection"""
    
    # Common ports and their services
    COMMON_PORTS = {
        20: "FTP-data",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        111: "RPCbind",
        135: "RPC",
        139: "NetBIOS",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        993: "IMAPS",
        995: "POP3S",
        1433: "MSSQL",
        1521: "Oracle",
        1723: "PPTP",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        6379: "Redis",
        8080: "HTTP-Alt",
        8443: "HTTPS-Alt",
        27017: "MongoDB",
    }
    
    # Service detection patterns
    SERVICE_BANNERS = {
        "SSH": [r"SSH-\d+\.\d+", r"OpenSSH"],
        "HTTP": [r"HTTP/\d+\.\d+", r"Server:"],
        "FTP": [r"220.*FTP", r"vsFTPd"],
        "SMTP": [r"220.*SMTP", r"ESMTP"],
        "MySQL": [r"mysql", r"MariaDB"],
    }
    
    def __init__(self, target: str, timeout: float = 1.0, max_threads: int = 100):
        """
        Initialize port scanner
        
        Args:
            target: Target IP or hostname
            timeout: Connection timeout in seconds
            max_threads: Maximum concurrent threads
        """
        self.target = target
        self.timeout = timeout
        self.max_threads = max_threads
        self.open_ports = []
        self.results = {}
        self.is_running = True
        self.progress_callback = None
        self.port_callback = None  # NEW: Callback for discovered ports
        
    def set_progress_callback(self, callback):
        """Set callback for progress updates"""
        self.progress_callback = callback
    
    def set_port_callback(self, callback):  # NEW: Set callback for port discovery
        """Set callback for when a port is discovered"""
        self.port_callback = callback
    
    def _update_progress(self, current: int, total: int, message: str):
        """Update progress via callback"""
        if self.progress_callback:
            percent = int((current / total) * 100) if total > 0 else 0
            self.progress_callback(percent, message)
    
    def _emit_port_found(self, port_info: Dict[str, Any]):  # NEW: Emit port found
        """Emit port found via callback"""
        if self.port_callback:
            self.port_callback(port_info)
    
    def scan_port(self, port: int) -> Optional[Dict[str, Any]]:
        """
        Scan a single port
        
        Returns:
            Dict with port info if open, None otherwise
        """
        if not self.is_running:
            return None
            
        try:
            # Create socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            # Attempt connection
            result = sock.connect_ex((self.target, port))
            
            if result == 0:
                # Port is open - try to get service info
                service = self.COMMON_PORTS.get(port, "unknown")
                
                # Try banner grabbing
                banner = self._grab_banner(sock, port)
                service_version = self._detect_service_version(banner, port)
                
                sock.close()
                
                port_info = {
                    "port": port,
                    "status": "open",
                    "service": service,
                    "banner": banner[:100] if banner else "",
                    "version": service_version,
                    "timestamp": datetime.now().isoformat()
                }
                
                # Emit the port found event immediately
                self._emit_port_found(port_info)
                
                return port_info
            
            sock.close()
            return None
            
        except Exception as e:
            return None
    
    def _grab_banner(self, sock: socket.socket, port: int, timeout: float = 2.0) -> str:
        """
        Grab service banner from open port
        """
        try:
            sock.settimeout(timeout)
            
            # Send probe based on common services
            probes = {
                80: "HEAD / HTTP/1.0\r\n\r\n",
                443: "HEAD / HTTP/1.0\r\n\r\n",
                21: "",  # FTP will send banner automatically
                22: "",  # SSH will send banner automatically
                25: "EHLO test\r\n",
                110: "USER test\r\n",
                143: "A001 CAPABILITY\r\n",
            }
            
            probe = probes.get(port, "")
            if probe:
                sock.send(probe.encode())
            
            # Receive banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner
            
        except:
            return ""
    
    def _detect_service_version(self, banner: str, port: int) -> str:
        """Detect service version from banner"""
        if not banner:
            return ""
        
        banner_lower = banner.lower()
        
        # SSH version detection
        if port == 22 and "ssh" in banner_lower:
            match = re.search(r'SSH-(\d+\.\d+)', banner)
            if match:
                return f"SSH {match.group(1)}"
        
        # HTTP server detection
        if port in [80, 443, 8080, 8443]:
            match = re.search(r'Server:\s*([^\r\n]+)', banner, re.IGNORECASE)
            if match:
                return match.group(1).strip()
        
        # FTP detection
        if port == 21:
            match = re.search(r'220[-\s]([^\r\n]+)', banner)
            if match:
                return match.group(1).strip()
        
        return "unknown"
    
    def scan_range(self, start_port: int, end_port: int) -> List[Dict[str, Any]]:
        """
        Scan a range of ports
        
        Args:
            start_port: Starting port number
            end_port: Ending port number
            
        Returns:
            List of open port information
        """
        self.open_ports = []
        ports_to_scan = list(range(start_port, end_port + 1))
        total_ports = len(ports_to_scan)
        completed = 0
        
        self._update_progress(0, total_ports, f"Starting port scan on {self.target}")
        
        # Use ThreadPoolExecutor for concurrent scanning
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            # Submit all scan tasks
            future_to_port = {
                executor.submit(self.scan_port, port): port 
                for port in ports_to_scan
            }
            
            # Process results as they complete
            for future in as_completed(future_to_port):
                if not self.is_running:
                    executor.shutdown(wait=False)
                    break
                    
                port = future_to_port[future]
                completed += 1
                
                try:
                    result = future.result()
                    if result:
                        self.open_ports.append(result)
                        self.results[port] = result
                except Exception:
                    pass
                
                # Update progress every 10 ports
                if completed % 10 == 0 or completed == total_ports:
                    self._update_progress(
                        completed, total_ports, 
                        f"Scanned {completed}/{total_ports} ports"
                    )
        
        self._update_progress(100, total_ports, f"Scan complete! Found {len(self.open_ports)} open ports")
        
        return self.open_ports
    
    def scan_common_ports(self) -> List[Dict[str, Any]]:
        """Scan only common ports"""
        ports = list(self.COMMON_PORTS.keys())
        return self.scan_ports_list(ports)
    
    def scan_ports_list(self, ports: List[int]) -> List[Dict[str, Any]]:
        """Scan a specific list of ports"""
        self.open_ports = []
        total_ports = len(ports)
        
        for i, port in enumerate(ports):
            if not self.is_running:
                break
            
            result = self.scan_port(port)
            if result:
                self.open_ports.append(result)
                self.results[port] = result
            
            if (i + 1) % 10 == 0 or (i + 1) == total_ports:
                self._update_progress(
                    i + 1, total_ports,
                    f"Scanned {i + 1}/{total_ports} ports"
                )
        
        return self.open_ports
    
    def stop_scan(self):
        """Stop the current scan"""
        self.is_running = False
    
    def get_summary(self) -> Dict[str, Any]:
        """Get scan summary"""
        return {
            "target": self.target,
            "total_ports_scanned": len(self.results),
            "open_ports_found": len(self.open_ports),
            "open_ports": self.open_ports,
            "timestamp": datetime.now().isoformat()
        }
    
    def export_results(self) -> Dict[str, Any]:
        """Export scan results"""
        return {
            "target": self.target,
            "scan_time": datetime.now().isoformat(),
            "open_ports": self.open_ports,
            "summary": self.get_summary()
        }


class PortScannerWorker(threading.Thread):
    """Background thread for port scanning"""
    
    def __init__(self, scanner, start_port, end_port):
        super().__init__()
        self.scanner = scanner
        self.start_port = start_port
        self.end_port = end_port
        self.results = None
        self.error = None
        self.port_callback = None  # NEW: Callback for discovered ports
    
    def set_port_callback(self, callback):  # NEW: Set port callback
        """Set callback for when a port is discovered"""
        self.port_callback = callback
    
    def run(self):
        try:
            # Set the port callback on the scanner
            if self.port_callback:
                self.scanner.set_port_callback(self.port_callback)
            
            self.results = self.scanner.scan_range(self.start_port, self.end_port)
        except Exception as e:
            self.error = str(e)