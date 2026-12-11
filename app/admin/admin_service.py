"""
Admin Service - Handles administrative operations
"""
from app.database.db import get_connection
from app.logs.log_manager import LogManager
from app.paths import app_data_path
import os
import json
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta

class AdminService:
    """Service for administrative functions with security controls"""
    
    def __init__(self):
        self.logger = LogManager()
        self.logs_dir = str(app_data_path("logs"))
        
        # Ensure logs directory exists
        if not os.path.exists(self.logs_dir):
            os.makedirs(self.logs_dir)
    
    def get_all_users(self, page: int = 1, per_page: int = 20) -> Dict[str, Any]:
        """
        Get all users with pagination
        Returns: {
            "users": List[Dict],
            "total": int,
            "page": int,
            "per_page": int,
            "total_pages": int
        }
        """
        try:
            conn = get_connection()
            cursor = conn.cursor()
            
            # Get total count
            cursor.execute("SELECT COUNT(*) FROM users")
            total = cursor.fetchone()[0]
            
            # Calculate offset
            offset = (page - 1) * per_page
            
            # Get paginated users
            cursor.execute("""
                SELECT id, username, role, is_active, created_at 
                FROM users 
                ORDER BY id DESC 
                LIMIT ? OFFSET ?
            """, (per_page, offset))
            
            users = cursor.fetchall()
            conn.close()
            
            # Convert to list of dicts 
            user_list = []
            for user in users:
                user_list.append({
                    "id": user[0],
                    "username": user[1],
                    "role": user[2] or "user",
                    "is_active": bool(user[3]),
                    "created_at": user[4]
                })
            
            total_pages = (total + per_page - 1) // per_page
            
            self.logger.log_info(f"Admin retrieved {len(user_list)} users (page {page}/{total_pages})")
            
            return {
                "users": user_list,
                "total": total,
                "page": page,
                "per_page": per_page,
                "total_pages": total_pages
            }
            
        except Exception as e:
            self.logger.log_error(f"Failed to get users: {str(e)}")
            raise
    
    def get_user_details(self, user_id: int) -> Optional[Dict[str, Any]]:
        """Get detailed information about a specific user"""
        try:
            conn = get_connection()
            cursor = conn.cursor()
            
            # SELECT
            cursor.execute("""
                SELECT id, username, role, is_active, created_at 
                FROM users 
                WHERE id = ?
            """, (user_id,))
            
            user = cursor.fetchone()
            
            if not user:
                conn.close()
                return None
            
            # Get user's scan statistics
            cursor.execute("""
                SELECT 
                    COUNT(*) as total_scans,
                    SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed_scans,
                    SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed_scans,
                    SUM(vulnerabilities_found) as total_vulnerabilities
                FROM scans 
                WHERE user_id = ?
            """, (user_id,))
            
            stats = cursor.fetchone()
            
            conn.close()
            
            # RETURN DICT
            return {
                "id": user[0],
                "username": user[1],
                "role": user[2] or "user",
                "is_active": bool(user[3]),
                "created_at": user[4],
                "scan_statistics": {
                    "total_scans": stats[0] or 0,
                    "completed_scans": stats[1] or 0,
                    "failed_scans": stats[2] or 0,
                    "total_vulnerabilities": stats[3] or 0
                }
            }
            
        except Exception as e:
            self.logger.log_error(f"Failed to get user details for ID {user_id}: {str(e)}")
            raise
    
    def delete_user(self, user_id: int, admin_user_id: int) -> bool:
        """
        Delete a user with audit trail
        Args:
            user_id: ID of user to delete
            admin_user_id: ID of admin performing deletion
        """
        try:
            conn = get_connection()
            cursor = conn.cursor()
            
            # Get user info before deletion for audit
            cursor.execute("SELECT username FROM users WHERE id = ?", (user_id,))
            user_info = cursor.fetchone()
            
            if not user_info:
                conn.close()
                self.logger.log_warning(f"Attempted to delete non-existent user ID {user_id}")
                return False
            
            # Check if user is an admin (prevent admin self-deletion)
            cursor.execute("SELECT role FROM users WHERE id = ?", (admin_user_id,))
            admin_info = cursor.fetchone()
            
            if admin_info and admin_info[0] == "admin" and user_id == admin_user_id:
                conn.close()
                self.logger.log_warning(f"Admin attempted to delete themselves (ID: {admin_user_id})")
                raise PermissionError("Admins cannot delete their own account")
            
            # Begin transaction
            cursor.execute("BEGIN TRANSACTION")
            
            # Delete user's scans first (cascade will handle vulnerabilities and URLs)
            cursor.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
            scans_deleted = cursor.rowcount
            
            # Delete user
            cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
            user_deleted = cursor.rowcount > 0
            
            if user_deleted:
                cursor.execute("COMMIT")
                self.logger.log_info(
                    f"Admin {admin_user_id} deleted user {user_id} "
                    f"(Username: {user_info[0]}, "
                    f"Scans deleted: {scans_deleted})"
                )
                return True
            else:
                cursor.execute("ROLLBACK")
                return False
            
        except PermissionError:
            raise
        except Exception as e:
            if conn:
                cursor.execute("ROLLBACK")
            self.logger.log_error(f"Failed to delete user {user_id}: {str(e)}")
            raise
    
    def update_user_role(self, user_id: int, new_role: str, admin_user_id: int) -> bool:
        """Update a user's role (admin/user)"""
        try:
            if new_role not in ["admin", "user"]:
                raise ValueError(f"Invalid role: {new_role}")
            
            conn = get_connection()
            cursor = conn.cursor()
            
            # Check if target user exists
            cursor.execute("SELECT username FROM users WHERE id = ?", (user_id,))
            user = cursor.fetchone()
            
            if not user:
                conn.close()
                return False
            
            # Update role
            cursor.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
            conn.commit()
            conn.close()
            
            self.logger.log_info(
                f"Admin {admin_user_id} changed user {user_id} "
                f"({user[0]}) role to '{new_role}'"
            )
            
            return cursor.rowcount > 0
            
        except Exception as e:
            self.logger.log_error(f"Failed to update user role: {str(e)}")
            raise
    
    def toggle_user_status(self, user_id: int, admin_user_id: int) -> bool:
        """Activate or deactivate a user account"""
        try:
            conn = get_connection()
            cursor = conn.cursor()
            
            # Get current status
            cursor.execute("SELECT username, is_active FROM users WHERE id = ?", (user_id,))
            user = cursor.fetchone()
            
            if not user:
                conn.close()
                return False
            
            # Toggle status
            new_status = not bool(user[1])
            cursor.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_status, user_id))
            conn.commit()
            conn.close()
            
            status_text = "activated" if new_status else "deactivated"
            self.logger.log_info(
                f"Admin {admin_user_id} {status_text} user {user_id} ({user[0]})"
            )
            
            return cursor.rowcount > 0
            
        except Exception as e:
            self.logger.log_error(f"Failed to toggle user status: {str(e)}")
            raise
    
    def view_logs(self, log_file: Optional[str] = None, lines: int = 100) -> Dict[str, Any]:
        """
        View logs with pagination
        Args:
            log_file: Specific log file to read (None = list files)
            lines: Number of lines to return from the end of file
        Returns:
            If log_file provided: Dict with log content
            Else: Dict with list of log files
        """
        try:
            if not os.path.exists(self.logs_dir):
                return {"files": [], "message": "Logs directory not found"}
            
            if log_file:
                # Read specific log file
                file_path = os.path.join(self.logs_dir, log_file)
                
                if not os.path.exists(file_path):
                    return {"error": f"Log file {log_file} not found"}
                
                # Get file info
                file_stats = os.stat(file_path)
                file_size = file_stats.st_size
                modified_time = datetime.fromtimestamp(file_stats.st_mtime)
                
                # Read last N lines
                with open(file_path, 'r', encoding='utf-8') as f:
                    # Go to end of file
                    f.seek(0, 2)
                    position = f.tell()
                    
                    # Read backwards to get last N lines
                    buffer = []
                    while len(buffer) < lines and position > 0:
                        # Move backwards
                        position = max(0, position - 1024)
                        f.seek(position)
                        
                        # Read chunk and split lines
                        chunk = f.read(1024)
                        lines_in_chunk = chunk.splitlines()
                        
                        # Add to buffer
                        buffer = lines_in_chunk + buffer
                        
                        # If we have enough lines, trim
                        if len(buffer) > lines:
                            buffer = buffer[-lines:]
                    
                    # Get the last N lines
                    log_content = buffer[-lines:]
                
                return {
                    "file": log_file,
                    "size": file_size,
                    "modified": modified_time.isoformat(),
                    "lines": len(log_content),
                    "content": log_content
                }
            else:
                # List all log files
                files = []
                for filename in os.listdir(self.logs_dir):
                    if filename.endswith('.log'):
                        file_path = os.path.join(self.logs_dir, filename)
                        file_stats = os.stat(file_path)
                        
                        files.append({
                            "name": filename,
                            "size": file_stats.st_size,
                            "modified": datetime.fromtimestamp(file_stats.st_mtime).isoformat(),
                            "created": datetime.fromtimestamp(file_stats.st_ctime).isoformat()
                        })
                
                # Sort by modified date (newest first)
                files.sort(key=lambda x: x['modified'], reverse=True)
                
                return {
                    "files": files,
                    "count": len(files),
                    "directory": self.logs_dir
                }
                
        except Exception as e:
            self.logger.log_error(f"Failed to view logs: {str(e)}")
            raise
    
    def get_system_stats(self) -> Dict[str, Any]:
        """Get system-wide statistics"""
        try:
            conn = get_connection()
            cursor = conn.cursor()
            
            # User statistics
            cursor.execute("SELECT COUNT(*) FROM users")
            total_users = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'")
            total_admins = cursor.fetchone()[0]
            
            # Scan statistics
            cursor.execute("SELECT COUNT(*) FROM scans")
            total_scans = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM scans WHERE status = 'completed'")
            completed_scans = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM scans WHERE status = 'running'")
            running_scans = cursor.fetchone()[0]
            
            # Vulnerability statistics
            cursor.execute("SELECT COUNT(*) FROM vulnerabilities")
            total_vulnerabilities = cursor.fetchone()[0]
            
            # Vulnerability by severity
            severity_counts = {}
            for severity in ['critical', 'high', 'medium', 'low', 'info']:
                cursor.execute(
                    "SELECT COUNT(*) FROM vulnerabilities WHERE severity = ?", 
                    (severity,)
                )
                severity_counts[severity] = cursor.fetchone()[0]
            
            # Recent activity (last 24 hours)
            yesterday = datetime.now() - timedelta(days=1)
            
            cursor.execute("""
                SELECT COUNT(*) FROM scans 
                WHERE created_at > ?
            """, (yesterday.isoformat(),))
            scans_last_24h = cursor.fetchone()[0]
            
            conn.close()
            
            # Log statistics
            log_files = []
            if os.path.exists(self.logs_dir):
                log_files = [f for f in os.listdir(self.logs_dir) if f.endswith('.log')]
            
            return {
                "users": {
                    "total": total_users,
                    "admins": total_admins,
                    "regular_users": total_users - total_admins
                },
                "scans": {
                    "total": total_scans,
                    "completed": completed_scans,
                    "running": running_scans,
                    "last_24h": scans_last_24h,
                    "completion_rate": (completed_scans / total_scans * 100) if total_scans > 0 else 0
                },
                "vulnerabilities": {
                    "total": total_vulnerabilities,
                    "by_severity": severity_counts
                },
                "logs": {
                    "total_files": len(log_files),
                    "directory": self.logs_dir
                },
                "timestamp": datetime.now().isoformat()
            }
            
        except Exception as e:
            self.logger.log_error(f"Failed to get system stats: {str(e)}")
            raise
    
    def search_users(self, query: str, field: str = "all") -> List[Dict[str, Any]]:
        """Search users by username or role"""
        try:
            conn = get_connection()
            cursor = conn.cursor()
            
            search_term = f"%{query}%"
            
            if field == "username":
                cursor.execute("""
                    SELECT id, username, role, is_active, created_at 
                    FROM users 
                    WHERE username LIKE ?
                    ORDER BY id DESC
                """, (search_term,))
            elif field == "role":
                cursor.execute("""
                    SELECT id, username, role, is_active, created_at 
                    FROM users 
                    WHERE role LIKE ?
                    ORDER BY id DESC
                """, (search_term,))
            else:  # all fields (username or role)
                cursor.execute("""
                    SELECT id, username, role, is_active, created_at 
                    FROM users 
                    WHERE username LIKE ? OR role LIKE ?
                    ORDER BY id DESC
                """, (search_term, search_term))
            
            users = cursor.fetchall()
            conn.close()
            
            result = []
            for user in users:
                result.append({
                    "id": user[0],
                    "username": user[1],
                    "role": user[2] or "user",
                    "is_active": bool(user[3]),
                    "created_at": user[4]
                })
            
            self.logger.log_info(f"Admin searched users: '{query}' (found {len(result)})")
            
            return result
            
        except Exception as e:
            self.logger.log_error(f"Failed to search users: {str(e)}")
            raise
    
    def get_audit_log(self, days: int = 7) -> List[Dict[str, Any]]:
        """Get audit log of admin actions"""
        try:
            # This would require an audit_logs table in database
            # For now, parse from system logs
            log_entries = []
            cutoff_date = datetime.now() - timedelta(days=days)
            
            if os.path.exists(self.logs_dir):
                for log_file in os.listdir(self.logs_dir):
                    if log_file.endswith('.log'):
                        file_path = os.path.join(self.logs_dir, log_file)
                        
                        # Check if log file is recent enough
                        file_time = datetime.fromtimestamp(os.path.getmtime(file_path))
                        if file_time > cutoff_date:
                            with open(file_path, 'r', encoding='utf-8') as f:
                                for line in f.readlines():
                                    # Extract admin-related actions
                                    if 'Admin' in line or 'admin' in line.lower():
                                        log_entries.append({
                                            "timestamp": line[:19],  # Assumes timestamp at start
                                            "message": line.strip(),
                                            "source": log_file
                                        })
            
            # Sort by timestamp descending
            log_entries.sort(key=lambda x: x['timestamp'], reverse=True)
            
            return log_entries[:500]  # Limit to last 500 entries
            
        except Exception as e:
            self.logger.log_error(f"Failed to get audit log: {str(e)}")
            raise