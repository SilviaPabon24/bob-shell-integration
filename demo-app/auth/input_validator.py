"""
Input Validator - Validates and sanitizes user inputs
"""

import re
import logging
from typing import Optional, Tuple


logger = logging.getLogger(__name__)


class InputValidator:
    """
    Service for validating and sanitizing user inputs.
    
    Implements input validation to prevent injection attacks and ensure data integrity.
    """
    
    # Username validation rules
    USERNAME_MIN_LENGTH = 3
    USERNAME_MAX_LENGTH = 50
    USERNAME_PATTERN = re.compile(r'^[a-zA-Z0-9_-]+$')
    
    # Email validation pattern (basic)
    EMAIL_PATTERN = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    
    def __init__(self):
        """Initialize input validator."""
        pass
    
    def validate_username(self, username: str) -> Tuple[bool, Optional[str]]:
        """
        Validate username format and length.
        
        Args:
            username: Username to validate
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not username:
            return False, "Username cannot be empty"
        
        if not isinstance(username, str):
            return False, "Username must be a string"
        
        if len(username) < self.USERNAME_MIN_LENGTH:
            return False, f"Username must be at least {self.USERNAME_MIN_LENGTH} characters"
        
        if len(username) > self.USERNAME_MAX_LENGTH:
            return False, f"Username must not exceed {self.USERNAME_MAX_LENGTH} characters"
        
        if not self.USERNAME_PATTERN.match(username):
            return False, "Username can only contain letters, numbers, hyphens, and underscores"
        
        return True, None
    
    def validate_email(self, email: str) -> Tuple[bool, Optional[str]]:
        """
        Validate email format.
        
        Args:
            email: Email to validate
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not email:
            return False, "Email cannot be empty"
        
        if not isinstance(email, str):
            return False, "Email must be a string"
        
        if len(email) > 255:
            return False, "Email is too long"
        
        if not self.EMAIL_PATTERN.match(email):
            return False, "Invalid email format"
        
        return True, None
    
    def sanitize_string(self, value: str, max_length: int = 255) -> str:
        """
        Sanitize string input by removing potentially dangerous characters.
        
        Args:
            value: String to sanitize
            max_length: Maximum allowed length
            
        Returns:
            Sanitized string
        """
        if not value:
            return ""
        
        # Convert to string if not already
        value = str(value)
        
        # Trim to max length
        value = value[:max_length]
        
        # Remove null bytes
        value = value.replace('\x00', '')
        
        # Strip leading/trailing whitespace
        value = value.strip()
        
        return value
    
    def validate_token(self, token: str) -> Tuple[bool, Optional[str]]:
        """
        Validate session token format.
        
        Args:
            token: Token to validate
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not token:
            return False, "Token cannot be empty"
        
        if not isinstance(token, str):
            return False, "Token must be a string"
        
        # Token should be URL-safe base64 (alphanumeric, -, _)
        if not re.match(r'^[a-zA-Z0-9_-]+$', token):
            return False, "Invalid token format"
        
        # Reasonable length check (tokens should be 32-64 chars typically)
        if len(token) < 16 or len(token) > 128:
            return False, "Invalid token length"
        
        return True, None
    
    def validate_integer(
        self, 
        value: any, 
        min_value: Optional[int] = None,
        max_value: Optional[int] = None
    ) -> Tuple[bool, Optional[str], Optional[int]]:
        """
        Validate and convert integer input.
        
        Args:
            value: Value to validate
            min_value: Minimum allowed value (optional)
            max_value: Maximum allowed value (optional)
            
        Returns:
            Tuple of (is_valid, error_message, converted_value)
        """
        try:
            int_value = int(value)
        except (ValueError, TypeError):
            return False, "Value must be an integer", None
        
        if min_value is not None and int_value < min_value:
            return False, f"Value must be at least {min_value}", None
        
        if max_value is not None and int_value > max_value:
            return False, f"Value must not exceed {max_value}", None
        
        return True, None, int_value

# Made with Bob
