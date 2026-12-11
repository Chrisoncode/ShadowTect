"""
SQLite3 database models
"""
import sqlite3
import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from app.database.db import DB_PATH

class SQLiteScannerDB:
    def __init__(self, db_path: Optional[str] = None):  # 
        self.db_path = str(db_path or DB_PATH)
        self._init_database()
    
    def _get_connection(self) -> sqlite3.Connection:
        """Get database connection with row factory"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row  # Return rows as dictionaries
        return conn
    
    def _init_database(self):
        """Initialize database tables with corrected schema"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        # Create users table - CORRECTED SCHEMA (no email, no is_admin, just role)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                hashed_password TEXT NOT NULL,
                is_active BOOLEAN DEFAULT 1,
                role TEXT DEFAULT 'user',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # Create scans table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT UNIQUE NOT NULL,
                user_id INTEGER,
                target_url TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                start_time TIMESTAMP NOT NULL,
                end_time TIMESTAMP,
                total_urls_discovered INTEGER DEFAULT 0,
                vulnerabilities_found INTEGER DEFAULT 0,
                scan_duration REAL,
                statistics TEXT DEFAULT '{}',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
            )
        """)
        
        # Create vulnerabilities table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                vulnerability_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                url TEXT NOT NULL,
                description TEXT NOT NULL,
                confidence TEXT DEFAULT 'medium',
                payload TEXT,
                http_method TEXT,
                parameter TEXT,
                proof TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            )
        """)
        
        # Create discovered_urls table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS discovered_urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                status_code INTEGER,
                content_type TEXT,
                title TEXT,
                is_vulnerable BOOLEAN DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            )
        """)
        
        # Create indexes for performance
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_scan_id ON scans(scan_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_id ON vulnerabilities(scan_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_discovered_urls_scan_id ON discovered_urls(scan_id)")
        
        conn.commit()
        conn.close()
    
    # ==================== USER OPERATIONS ====================
    
    def create_user(self, user_data: Dict[str, Any]) -> int:
        """Create a new user - returns user ID"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("BEGIN IMMEDIATE")
            role = user_data.get('role')
            if role is None:
                cursor.execute("SELECT COUNT(*) FROM users")
                role = 'admin' if cursor.fetchone()[0] == 0 else 'user'

            cursor.execute("""
                INSERT INTO users (username, hashed_password, is_active, role)
                VALUES (?, ?, ?, ?)
            """, (
                user_data.get('username'),
                user_data.get('hashed_password'),
                user_data.get('is_active', True),
                role
            ))
            
            # Get the inserted user ID by querying the last insert
            cursor.execute("SELECT last_insert_rowid()")
            result = cursor.fetchone()
            user_id = result[0] if result else 0
            
            conn.commit()
            return user_id
        finally:
            conn.close()
    
    def get_user(self, user_id: int) -> Dict[str, Any]:
        """Get user by ID - raises exception if not found"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, username, hashed_password, is_active, role, created_at FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            raise ValueError(f"User with ID {user_id} not found")
        
        return {
            'id': row[0],
            'username': row[1],
            'hashed_password': row[2],
            'is_active': bool(row[3]),
            'role': row[4],
            'created_at': row[5]
        }
    
    def get_user_by_username(self, username: str) -> Dict[str, Any]:
        """Get user by username - raises exception if not found"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, username, hashed_password, is_active, role, created_at FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            raise ValueError(f"User with username {username} not found")
        
        return {
            'id': row[0],
            'username': row[1],
            'hashed_password': row[2],
            'is_active': bool(row[3]),
            'role': row[4],
            'created_at': row[5]
        }
    
    def get_user_optional(self, user_id: int) -> Optional[Dict[str, Any]]:
        """Get user by ID - returns None if not found"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, username, hashed_password, is_active, role, created_at FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return {
                'id': row[0],
                'username': row[1],
                'hashed_password': row[2],
                'is_active': bool(row[3]),
                'role': row[4],
                'created_at': row[5]
            }
        return None
    
    def get_user_by_username_optional(self, username: str) -> Optional[Dict[str, Any]]:
        """Get user by username - returns None if not found"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, username, hashed_password, is_active, role, created_at FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return {
                'id': row[0],
                'username': row[1],
                'hashed_password': row[2],
                'is_active': bool(row[3]),
                'role': row[4],
                'created_at': row[5]
            }
        return None
    
    # ==================== SCAN OPERATIONS ====================
    
    def create_scan(self, scan_data: Dict[str, Any], user_id: Optional[int] = None) -> int:
        """Create a new scan record - returns scan ID"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        # Handle datetime objects
        start_time = scan_data.get('start_time')
        if isinstance(start_time, datetime):
            start_time = start_time.isoformat()
        
        try:
            cursor.execute("""
                INSERT INTO scans (
                    scan_id, user_id, target_url, status, start_time, statistics
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                scan_data.get('scan_id'),
                user_id,
                scan_data.get('target_url'),
                scan_data.get('status', 'pending'),
                start_time,
                json.dumps(scan_data.get('statistics', {}))
            ))
            
            # Get the inserted scan ID
            cursor.execute("SELECT last_insert_rowid()")
            result = cursor.fetchone()
            scan_id = result[0] if result else 0
            
            conn.commit()
            return scan_id
        finally:
            conn.close()
    
    def update_scan(self, scan_id: int, update_data: Dict[str, Any]) -> bool:
        """Update an existing scan"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        # Build update query dynamically
        set_clauses = []
        values = []
        
        for key, value in update_data.items():
            if key == 'statistics' and isinstance(value, dict):
                value = json.dumps(value)
            elif isinstance(value, datetime):
                value = value.isoformat()
            
            set_clauses.append(f"{key} = ?")
            values.append(value)
        
        values.append(scan_id)
        query = f"""
            UPDATE scans 
            SET {', '.join(set_clauses)}, updated_at = CURRENT_TIMESTAMP 
            WHERE id = ?
        """
        
        cursor.execute(query, values)
        success = cursor.rowcount > 0
        
        conn.commit()
        conn.close()
        
        return success
    
    def get_scan(self, scan_id: int) -> Dict[str, Any]:
        """Get scan by ID - raises exception if not found"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            raise ValueError(f"Scan with ID {scan_id} not found")
        
        scan = dict(row)
        # Parse JSON statistics
        if scan.get('statistics'):
            try:
                scan['statistics'] = json.loads(scan['statistics'])
            except:
                scan['statistics'] = {}
        return scan
    
    def get_scan_by_scan_id(self, scan_uid: str) -> Dict[str, Any]:
        """Get scan by scan_id (unique identifier) - raises exception if not found"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_uid,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            raise ValueError(f"Scan with scan_id {scan_uid} not found")
        
        scan = dict(row)
        if scan.get('statistics'):
            try:
                scan['statistics'] = json.loads(scan['statistics'])
            except:
                scan['statistics'] = {}
        return scan
    
    def get_scan_optional(self, scan_id: int) -> Optional[Dict[str, Any]]:
        """Get scan by ID - returns None if not found"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            scan = dict(row)
            # Parse JSON statistics
            if scan.get('statistics'):
                try:
                    scan['statistics'] = json.loads(scan['statistics'])
                except:
                    scan['statistics'] = {}
            return scan
        return None
    
    def get_user_scans(self, user_id: int, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        """Get scans for a specific user"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM scans 
            WHERE user_id = ? 
            ORDER BY created_at DESC 
            LIMIT ? OFFSET ?
        """, (user_id, limit, offset))
        
        rows = cursor.fetchall()
        conn.close()
        
        scans = []
        for row in rows:
            scan = dict(row)
            if scan.get('statistics'):
                try:
                    scan['statistics'] = json.loads(scan['statistics'])
                except:
                    scan['statistics'] = {}
            scans.append(scan)
        
        return scans
    
    def get_scans_by_status(self, status: str, user_id: Optional[int] = None) -> List[Dict[str, Any]]:
        """Get scans by status"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        if user_id:
            cursor.execute("""
                SELECT * FROM scans 
                WHERE status = ? AND user_id = ? 
                ORDER BY created_at DESC
            """, (status, user_id))
        else:
            cursor.execute("""
                SELECT * FROM scans 
                WHERE status = ? 
                ORDER BY created_at DESC
            """, (status,))
        
        rows = cursor.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]
    
    def delete_scan(self, scan_id: int) -> bool:
        """Delete a scan and all related data (cascade will handle related records)"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        success = cursor.rowcount > 0
        
        conn.commit()
        conn.close()
        
        return success
    
    # ==================== VULNERABILITY OPERATIONS ====================
    
    def add_vulnerability(self, scan_id: int, vulnerability_data: Dict[str, Any]) -> int:
        """Add a vulnerability to a scan - returns vulnerability ID"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO vulnerabilities (
                    scan_id, vulnerability_type, severity, url, description, 
                    confidence, payload, http_method, parameter, proof
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_id,
                vulnerability_data.get('type'),
                vulnerability_data.get('severity'),
                vulnerability_data.get('url'),
                vulnerability_data.get('description'),
                vulnerability_data.get('confidence', 'medium'),
                vulnerability_data.get('payload'),
                vulnerability_data.get('http_method'),
                vulnerability_data.get('parameter'),
                vulnerability_data.get('proof')
            ))
            
            # Get the inserted vulnerability ID
            cursor.execute("SELECT last_insert_rowid()")
            result = cursor.fetchone()
            vuln_id = result[0] if result else 0
            
            conn.commit()
            
            # Update scan's vulnerability count
            self._update_vulnerability_count(conn, scan_id)
            
            return vuln_id
        finally:
            conn.close()
    
    def add_vulnerabilities(self, scan_id: int, vulnerabilities: List[Dict[str, Any]]) -> int:
        """Add multiple vulnerabilities to a scan - returns count added"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        count = 0
        try:
            for vuln_data in vulnerabilities:
                cursor.execute("""
                    INSERT INTO vulnerabilities (
                        scan_id, vulnerability_type, severity, url, description, 
                        confidence, payload, http_method, parameter, proof
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    scan_id,
                    vuln_data.get('type'),
                    vuln_data.get('severity'),
                    vuln_data.get('url'),
                    vuln_data.get('description'),
                    vuln_data.get('confidence', 'medium'),
                    vuln_data.get('payload'),
                    vuln_data.get('http_method'),
                    vuln_data.get('parameter'),
                    vuln_data.get('proof')
                ))
                count += 1
            
            conn.commit()
            
            # Update scan's vulnerability count
            self._update_vulnerability_count(conn, scan_id)
            
            return count
        finally:
            conn.close()
    
    def get_vulnerabilities(self, scan_id: int, limit: int = 1000) -> List[Dict[str, Any]]:
        """Get vulnerabilities for a scan"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM vulnerabilities 
            WHERE scan_id = ? 
            ORDER BY created_at DESC 
            LIMIT ?
        """, (scan_id, limit))
        
        rows = cursor.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]
    
    def get_vulnerabilities_by_severity(self, scan_id: int, severity: str) -> List[Dict[str, Any]]:
        """Get vulnerabilities by severity"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM vulnerabilities 
            WHERE scan_id = ? AND severity = ? 
            ORDER BY created_at DESC
        """, (scan_id, severity))
        
        rows = cursor.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]
    
    # ==================== DISCOVERED URL OPERATIONS ====================
    
    def add_discovered_url(self, scan_id: int, url_data: Dict[str, Any]) -> int:
        """Add a discovered URL to a scan - returns URL ID"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO discovered_urls (
                    scan_id, url, status_code, content_type, title, is_vulnerable
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                scan_id,
                url_data.get('url'),
                url_data.get('status_code'),
                url_data.get('content_type'),
                url_data.get('title'),
                url_data.get('is_vulnerable', False)
            ))
            
            # Get the inserted URL ID
            cursor.execute("SELECT last_insert_rowid()")
            result = cursor.fetchone()
            url_id = result[0] if result else 0
            
            conn.commit()
            
            # Update scan's URL count
            self._update_url_count(conn, scan_id)
            
            return url_id
        finally:
            conn.close()
    
    def add_discovered_urls(self, scan_id: int, urls: List[Dict[str, Any]]) -> int:
        """Add multiple discovered URLs to a scan - returns count added"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        count = 0
        try:
            for url_data in urls:
                cursor.execute("""
                    INSERT INTO discovered_urls (
                        scan_id, url, status_code, content_type, title, is_vulnerable
                    ) VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    scan_id,
                    url_data.get('url'),
                    url_data.get('status_code'),
                    url_data.get('content_type'),
                    url_data.get('title'),
                    url_data.get('is_vulnerable', False)
                ))
                count += 1
            
            conn.commit()
            
            # Update scan's URL count
            self._update_url_count(conn, scan_id)
            
            return count
        finally:
            conn.close()
    
    def get_discovered_urls(self, scan_id: int, limit: int = 1000) -> List[Dict[str, Any]]:
        """Get discovered URLs for a scan"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM discovered_urls 
            WHERE scan_id = ? 
            ORDER BY created_at 
            LIMIT ?
        """, (scan_id, limit))
        
        rows = cursor.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]
    
    # ==================== HELPER METHODS ====================
    
    def _update_vulnerability_count(self, conn: sqlite3.Connection, scan_id: int):
        """Update the vulnerability count for a scan"""
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
        count = cursor.fetchone()[0]
        
        cursor.execute("""
            UPDATE scans 
            SET vulnerabilities_found = ?, updated_at = CURRENT_TIMESTAMP 
            WHERE id = ?
        """, (count, scan_id))
        
        conn.commit()
    
    def _update_url_count(self, conn: sqlite3.Connection, scan_id: int):
        """Update the URL count for a scan"""
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM discovered_urls WHERE scan_id = ?", (scan_id,))
        count = cursor.fetchone()[0]
        
        cursor.execute("""
            UPDATE scans 
            SET total_urls_discovered = ?, updated_at = CURRENT_TIMESTAMP 
            WHERE id = ?
        """, (count, scan_id))
        
        conn.commit()
    
    def get_scan_with_details(self, scan_id: int) -> Dict[str, Any]:
        """Get scan with all details (vulnerabilities and URLs) - raises exception if not found"""
        scan = self.get_scan(scan_id)  # This will raise if scan not found
        
        vulnerabilities = self.get_vulnerabilities(scan_id)
        discovered_urls = self.get_discovered_urls(scan_id)
        
        return {
            'scan': scan,
            'vulnerabilities': vulnerabilities,
            'discovered_urls': discovered_urls
        }
    
    def get_scan_with_details_optional(self, scan_id: int) -> Optional[Dict[str, Any]]:
        """Get scan with all details (vulnerabilities and URLs) - returns None if not found"""
        scan = self.get_scan_optional(scan_id)
        if not scan:
            return None
        
        vulnerabilities = self.get_vulnerabilities(scan_id)
        discovered_urls = self.get_discovered_urls(scan_id)
        
        return {
            'scan': scan,
            'vulnerabilities': vulnerabilities,
            'discovered_urls': discovered_urls
        }
    
    def get_scan_statistics(self, user_id: Optional[int] = None) -> Dict[str, Any]:
        """Get scanning statistics"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        # Build query based on user_id
        if user_id:
            cursor.execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (user_id,))
            total_scans = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM scans WHERE user_id = ? AND status = 'completed'", (user_id,))
            completed_scans = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM scans WHERE user_id = ? AND status = 'failed'", (user_id,))
            failed_scans = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM scans WHERE user_id = ? AND status = 'running'", (user_id,))
            running_scans = cursor.fetchone()[0]
            
            # Get vulnerabilities for user
            cursor.execute("""
                SELECT COUNT(*) FROM vulnerabilities v
                JOIN scans s ON v.scan_id = s.id
                WHERE s.user_id = ?
            """, (user_id,))
            total_vulnerabilities = cursor.fetchone()[0]
        else:
            cursor.execute("SELECT COUNT(*) FROM scans")
            total_scans = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM scans WHERE status = 'completed'")
            completed_scans = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM scans WHERE status = 'failed'")
            failed_scans = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM scans WHERE status = 'running'")
            running_scans = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM vulnerabilities")
            total_vulnerabilities = cursor.fetchone()[0]
        
        # Get severity breakdown
        severity_counts = {}
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            if user_id:
                cursor.execute("""
                    SELECT COUNT(*) FROM vulnerabilities v
                    JOIN scans s ON v.scan_id = s.id
                    WHERE v.severity = ? AND s.user_id = ?
                """, (severity, user_id))
            else:
                cursor.execute("SELECT COUNT(*) FROM vulnerabilities WHERE severity = ?", (severity,))
            
            severity_counts[severity] = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            'total_scans': total_scans,
            'completed_scans': completed_scans,
            'failed_scans': failed_scans,
            'running_scans': running_scans,
            'total_vulnerabilities': total_vulnerabilities,
            'severity_breakdown': severity_counts,
            'success_rate': (completed_scans / total_scans * 100) if total_scans > 0 else 0
        }
    
    def save_scan_result(self, scan_result: Dict[str, Any], user_id: Optional[int] = None) -> int:
        """Save a scan result to database - returns scan ID"""
        # Create scan record
        scan_data = {
            'scan_id': scan_result.get('scan_id', f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"),
            'target_url': scan_result.get('target_url'),
            'status': scan_result.get('status', 'completed'),
            'start_time': scan_result.get('start_time', datetime.now()),
            'end_time': scan_result.get('end_time', datetime.now()),
            'statistics': scan_result.get('statistics', {})
        }
        
        scan_id = self.create_scan(scan_data, user_id)
        
        # Save vulnerabilities
        vulnerabilities = scan_result.get('vulnerabilities', [])
        if vulnerabilities:
            self.add_vulnerabilities(scan_id, vulnerabilities)
        
        # Save discovered URLs
        discovered_urls = scan_result.get('discovered_urls', [])
        if discovered_urls:
            urls_data = [{'url': url} for url in discovered_urls]
            self.add_discovered_urls(scan_id, urls_data)
        
        # Update scan duration and counts
        if scan_result.get('start_time') and scan_result.get('end_time'):
            if isinstance(scan_result['start_time'], str):
                start = datetime.fromisoformat(scan_result['start_time'].replace('Z', '+00:00'))
                end = datetime.fromisoformat(scan_result['end_time'].replace('Z', '+00:00'))
            else:
                start = scan_result['start_time']
                end = scan_result['end_time']
            
            duration = (end - start).total_seconds()
            
            self.update_scan(scan_id, {
                'scan_duration': duration,
                'total_urls_discovered': len(discovered_urls),
                'vulnerabilities_found': len(vulnerabilities)
            })
        
        return scan_id