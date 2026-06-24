"""
Password Service - Secure password hashing and verification
"""

import hashlib
import secrets
import logging
from typing import Optional


logger = logging.getLogger(__name__)


class PasswordService:
    """
    Service for secure password operations.
    
    Uses SHA-256 with salt for password hashing (bcrypt would be better in production).
    Implements secure password validation and strength checking.
    """
    
    # Password requirements
    MIN_LENGTH = 8
    MAX_LENGTH = 128
    
    def __init__(self):
        """Initialize password service."""
        pass
    
    def hash_password(self, password: str) -> str:
        """
        Hash password securely using SHA-256 with salt.
        
        Note: In production, use bcrypt, argon2, or scrypt instead.
        Using SHA-256 with salt for demo purposes to avoid external dependencies.
        
        Args:
            password: Plain text password
            
        Returns:
            Hashed password with salt (format: salt$hash)
        """
        # Generate cryptographically secure random salt
        salt = secrets.token_hex(32)
        
        # Hash password with salt using SHA-256
        password_hash = hashlib.sha256(
            (salt + password).encode('utf-8')
        ).hexdigest()
        
        # Store salt with hash for verification
        return f"{salt}${password_hash}"
    
    def verify_password(self, password: str, password_hash: str) -> bool:
        """
        Verify password against stored hash.
        
        Args:
            password: Plain text password to verify
            password_hash: Stored hash (format: salt$hash)
            
        Returns:
            True if password matches, False otherwise
        """
        try:
            # Extract salt and hash
            salt, stored_hash = password_hash.split('$')
            
            # Hash provided password with same salt
            computed_hash = hashlib.sha256(
                (salt + password).encode('utf-8')
            ).hexdigest()
            
            # Use constant-time comparison to prevent timing attacks
            return secrets.compare_digest(computed_hash, stored_hash)
            
        except (ValueError, AttributeError) as e:
            logger.error(f"Invalid password hash format: {str(e)}")
            return False
    
    def validate_password_strength(self, password: str) -> tuple[bool, Optional[str]]:
        """
        Validate password meets security requirements.
        
        Args:
            password: Password to validate
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not password:
            return False, "Password cannot be empty"
        
        if len(password) < self.MIN_LENGTH:
            return False, f"Password must be at least {self.MIN_LENGTH} characters"
        
        if len(password) > self.MAX_LENGTH:
            return False, f"Password must not exceed {self.MAX_LENGTH} characters"
        
        # Check for at least one uppercase letter
        if not any(c.isupper() for c in password):
            return False, "Password must contain at least one uppercase letter"
        
        # Check for at least one lowercase letter
        if not any(c.islower() for c in password):
            return False, "Password must contain at least one lowercase letter"
        
        # Check for at least one digit
        if not any(c.isdigit() for c in password):
            return False, "Password must contain at least one digit"
        
        # Check for at least one special character
        special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
        if not any(c in special_chars for c in password):
            return False, "Password must contain at least one special character"
        
        return True, None
    
    def generate_secure_token(self, length: int = 32) -> str:
        """
        Generate cryptographically secure random token.
        
        Args:
            length: Length of token in bytes (default 32)
            
        Returns:
            URL-safe token string
        """
        return secrets.token_urlsafe(length)

# Made with Bob
