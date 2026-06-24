"""
User Repository - Secure data access layer for user operations
"""

from typing import Optional, Tuple
from datetime import datetime
import logging

from ..database.db_manager import DatabaseManager


logger = logging.getLogger(__name__)


class UserRepository:
    """
    Repository for user data access operations.
    
    Implements the Repository pattern to abstract database operations.
    All queries use parameterized statements to prevent SQL injection.
    """
    
    def __init__(self, db_manager: DatabaseManager):
        """
        Initialize user repository.
        
        Args:
            db_manager: Database manager instance for executing queries
        """
        self.db = db_manager
    
    def find_by_username(self, username: str) -> Optional[Tuple]:
        """
        Find user by username using parameterized query.
        
        Args:
            username: Username to search for
            
        Returns:
            User tuple (id, username, password_hash, created_at) or None
        """
        query = "SELECT id, username, password_hash, created_at FROM users WHERE username = ?"
        results = self.db.execute_query(query, (username,))
        
        if results:
            logger.info(f"User found: {username}")
            return results[0]
        
        logger.info(f"User not found: {username}")
        return None
    
    def find_by_id(self, user_id: int) -> Optional[Tuple]:
        """
        Find user by ID using parameterized query.
        
        Args:
            user_id: User ID to search for
            
        Returns:
            User tuple (id, username, password_hash, created_at) or None
        """
        query = "SELECT id, username, password_hash, created_at FROM users WHERE id = ?"
        results = self.db.execute_query(query, (user_id,))
        
        if results:
            return results[0]
        
        return None
    
    def create_user(self, username: str, password_hash: str) -> Optional[int]:
        """
        Create new user with parameterized query.
        
        Args:
            username: Username for new user
            password_hash: Hashed password
            
        Returns:
            User ID if successful, None otherwise
        """
        try:
            query = """
                INSERT INTO users (username, password_hash)
                VALUES (?, ?)
            """
            self.db.execute_query(query, (username, password_hash))
            
            # Get the created user's ID
            user = self.find_by_username(username)
            if user:
                logger.info(f"User created successfully: {username}")
                return user[0]  # Return user ID
            
            return None
            
        except Exception as e:
            logger.error(f"Failed to create user: {str(e)}")
            return None
    
    def user_exists(self, username: str) -> bool:
        """
        Check if user exists using parameterized query.
        
        Args:
            username: Username to check
            
        Returns:
            True if user exists, False otherwise
        """
        query = "SELECT COUNT(*) FROM users WHERE username = ?"
        results = self.db.execute_query(query, (username,))
        
        return results[0][0] > 0 if results else False
    
    def get_failed_login_attempts(self, username: str) -> int:
        """
        Get number of failed login attempts for user.
        
        Args:
            username: Username to check
            
        Returns:
            Number of failed attempts
        """
        query = "SELECT failed_attempts FROM login_attempts WHERE username = ?"
        results = self.db.execute_query(query, (username,))
        
        return results[0][0] if results else 0
    
    def increment_failed_attempts(self, username: str) -> None:
        """
        Increment failed login attempts counter.
        
        Args:
            username: Username to update
        """
        query = """
            INSERT INTO login_attempts (username, failed_attempts, last_failed_attempt)
            VALUES (?, 1, ?)
            ON CONFLICT(username) DO UPDATE SET
                failed_attempts = failed_attempts + 1,
                last_failed_attempt = ?
        """
        now = datetime.utcnow()
        self.db.execute_query(query, (username, now, now))
        logger.warning(f"Failed login attempt recorded for: {username}")
    
    def reset_failed_attempts(self, username: str) -> None:
        """
        Reset failed login attempts counter.
        
        Args:
            username: Username to reset
        """
        query = "DELETE FROM login_attempts WHERE username = ?"
        self.db.execute_query(query, (username,))
        logger.info(f"Failed login attempts reset for: {username}")

# Made with Bob
