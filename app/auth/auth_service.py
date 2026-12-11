import jwt
from jwt.exceptions import PyJWTError, InvalidTokenError
import bcrypt
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
import os

class AuthService:
    """Authentication service for JWT tokens"""
    
    def __init__(self):
        # In production, use secure secret from environment variable
        self.secret_key = os.getenv("JWT_SECRET", "your-secret-key-change-in-production")
        self.algorithm = "HS256"
        self.token_expiry = timedelta(hours=24)
    
    def hash_password(self, password: str) -> str:
        """Hash a password using bcrypt"""
        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed.decode('utf-8')
    
    def verify_password(self, password: str, hashed_password: str) -> bool:
        """Verify a password against its hash"""
        return bcrypt.checkpw(
            password.encode('utf-8'),
            hashed_password.encode('utf-8')
        )
    
    def create_token(self, payload: Dict[str, Any]) -> str:
        """Create a JWT token"""
        token_payload = payload.copy()
        token_payload['exp'] = datetime.utcnow() + self.token_expiry
        token_payload['iat'] = datetime.utcnow()
        
        return jwt.encode(
            token_payload,
            self.secret_key,
            algorithm=self.algorithm
        )
    
    def verify_token(self, token: str) -> Optional[Dict[str, Any]]:
        """
        Verify a JWT token and return user data or None
        """
        try:
            payload = jwt.decode(
                token,
                self.secret_key,
                algorithms=[self.algorithm]
            )
            return payload
        except jwt.ExpiredSignatureError:  # This is directly under jwt, not jwt.exceptions
            return None
        except jwt.InvalidTokenError:  # This is directly under jwt, not jwt.exceptions
            return None
        except Exception:
            return None
    
    def get_current_user(self, token: str) -> Dict[str, Any]:
        """
        Get current user from token (raises exception if invalid)
        """
        payload = self.verify_token(token)
        if payload is None:
            raise ValueError("Invalid or expired token")
        return payload