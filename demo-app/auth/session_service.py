"""
Session Service - Secure session management
"""

from typing import Optional, Tuple
from datetime import datetime, timedelta
import logging

from ..database.db_manager import DatabaseManager
from .password_service import PasswordService


logger = logging.getLogger(__name__)


class SessionService:
    """
    Service for managing user sessions securely.
    
    Implements secure session token generation and validation.
    All database operations use parameterized queries.
    """
    
    # Session configuration
    SESSION_DURATION_HOURS = 24
    
    def __init__(self, db_manager: DatabaseManager, password_service: PasswordService):
        """
        Initialize session service.
        
        Args:
            db_manager: Database manager for executing queries
            password_service: Password service for token generation
        """
        self.db = db_manager
        self.password_service = password_service
    
    def create_session(self, user_id: int) -> str:
        """
        Create new session for user with secure token.
        
        Args:
            user_id: ID of user to create session for
            
        Returns:
            Session token
        """
        # Generate cryptographically secure token
        token = self.password_service.generate_secure_token(32)
        
        # Calculate expiration time
        expires_at = datetime.utcnow() + timedelta(hours=self.SESSION_DURATION_HOURS)
        
        # Store session using parameterized query
        query = """
            INSERT INTO sessions (token, user_id, expires_at)
            VALUES (?, ?, ?)
        """
        self.db.execute_query(query, (token, user_id, expires_at))
        
        logger.info(f"Session created for user ID: {user_id}")
        return token
    
    def validate_session(self, token: str) -> Optional[int]:
        """
        Validate session token and return user ID if valid.
        
        Args:
            token: Session token to validate
            
        Returns:
            User ID if session is valid, None otherwise
        """
        # Query using parameterized statement
        query = """
            SELECT user_id, expires_at
            FROM sessions
            WHERE token = ?
        """
        results = self.db.execute_query(query, (token,))
        
        if not results:
            logger.warning("Invalid session token provided")
            return None
        
        user_id, expires_at_str = results[0]
        
        # Parse expiration time
        try:
            expires_at = datetime.fromisoformat(expires_at_str)
        except (ValueError, AttributeError):
            logger.error(f"Invalid expiration format for session")
            return None
        
        # Check if session has expired
        if datetime.utcnow() > expires_at:
            logger.info(f"Session expired for user ID: {user_id}")
            self.delete_session(token)
            return None
        
        logger.info(f"Valid session for user ID: {user_id}")
        return user_id
    
    def delete_session(self, token: str) -> None:
        """
        Delete session (logout).
        
        Args:
            token: Session token to delete
        """
        query = "DELETE FROM sessions WHERE token = ?"
        self.db.execute_query(query, (token,))
        logger.info("Session deleted")
    
    def delete_user_sessions(self, user_id: int) -> None:
        """
        Delete all sessions for a user.
        
        Args:
            user_id: User ID whose sessions to delete
        """
        query = "DELETE FROM sessions WHERE user_id = ?"
        self.db.execute_query(query, (user_id,))
        logger.info(f"All sessions deleted for user ID: {user_id}")
    
    def cleanup_expired_sessions(self) -> int:
        """
        Remove all expired sessions from database.
        
        Returns:
            Number of sessions deleted
        """
        query = "DELETE FROM sessions WHERE expires_at < ?"
        now = datetime.utcnow()
        
        # Get count before deletion
        count_query = "SELECT COUNT(*) FROM sessions WHERE expires_at < ?"
        results = self.db.execute_query(count_query, (now,))
        count = results[0][0] if results else 0
        
        # Delete expired sessions
        self.db.execute_query(query, (now,))
        
        if count > 0:
            logger.info(f"Cleaned up {count} expired sessions")
        
        return count

# Made with Bob
