"""
Secure Authentication Module - Fixed SQL Injection Vulnerabilities

This module provides secure authentication functionality following SOLID principles
and security best practices. All SQL injection vulnerabilities have been fixed by
using parameterized queries throughout.

Key Security Improvements:
- Parameterized queries prevent SQL injection
- Secure password hashing with salt
- No hardcoded credentials
- Input validation and sanitization
- Rate limiting via failed attempt tracking
- Cryptographically secure session tokens
- Proper error handling without information leakage

Architecture Improvements:
- Single Responsibility Principle: Each class has one clear purpose
- Open/Closed Principle: Extensible through dependency injection
- Liskov Substitution Principle: Services can be replaced with compatible implementations
- Interface Segregation Principle: Focused, minimal interfaces
- Dependency Inversion Principle: Depends on abstractions, not concrete implementations
"""

import logging
import os
from typing import Optional

from ..database.db_manager import DatabaseManager
from .user_repository import UserRepository
from .password_service import PasswordService
from .session_service import SessionService
from .input_validator import InputValidator
from .authentication_service import (
    AuthenticationService,
    AuthenticationError,
    InvalidCredentialsError,
    AccountLockedError,
    ValidationError
)


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class AuthenticationFactory:
    """
    Factory for creating authentication service with all dependencies.
    
    Implements the Factory pattern to encapsulate service creation and
    dependency injection.
    """
    
    @staticmethod
    def create_authentication_service(
        db_path: Optional[str] = None
    ) -> AuthenticationService:
        """
        Create fully configured authentication service.
        
        Args:
            db_path: Optional path to database file. If not provided,
                    uses environment variable or default.
        
        Returns:
            Configured AuthenticationService instance
        """
        # Get database path from environment or use default
        if db_path is None:
            db_path = os.getenv('DB_PATH', 'banking_app.db')
        
        # Create dependencies
        db_manager = DatabaseManager(db_path)
        user_repository = UserRepository(db_manager)
        password_service = PasswordService()
        session_service = SessionService(db_manager, password_service)
        input_validator = InputValidator()
        
        # Create and return authentication service
        auth_service = AuthenticationService(
            user_repository=user_repository,
            password_service=password_service,
            session_service=session_service,
            input_validator=input_validator
        )
        
        logger.info("Authentication service initialized successfully")
        return auth_service


# Global authentication service instance (lazy initialization)
_auth_service: Optional[AuthenticationService] = None


def get_auth_service() -> AuthenticationService:
    """
    Get or create the global authentication service instance.
    
    Returns:
        AuthenticationService instance
    """
    global _auth_service
    
    if _auth_service is None:
        _auth_service = AuthenticationFactory.create_authentication_service()
    
    return _auth_service


def login(username: str, password: str) -> str:
    """
    Authenticate user and create session.
    
    This is a convenience function that uses the global authentication service.
    All SQL queries use parameterized statements to prevent SQL injection.
    
    Args:
        username: Username to authenticate
        password: Password to verify
    
    Returns:
        Session token if authentication successful
    
    Raises:
        ValidationError: If input validation fails
        AccountLockedError: If account is locked due to failed attempts
        InvalidCredentialsError: If credentials are invalid
        AuthenticationError: For other authentication errors
    
    Example:
        >>> try:
        ...     token = login("john_doe", "SecurePass123!")
        ...     print(f"Login successful. Token: {token}")
        ... except InvalidCredentialsError:
        ...     print("Invalid username or password")
        ... except AccountLockedError:
        ...     print("Account locked. Contact support.")
    """
    auth_service = get_auth_service()
    return auth_service.login(username, password)


def logout(token: str) -> None:
    """
    Logout user by invalidating session.
    
    Args:
        token: Session token to invalidate
    
    Raises:
        ValidationError: If token format is invalid
    
    Example:
        >>> logout(session_token)
    """
    auth_service = get_auth_service()
    auth_service.logout(token)


def validate_session(token: str) -> Optional[int]:
    """
    Validate session token and return user ID.
    
    Args:
        token: Session token to validate
    
    Returns:
        User ID if session is valid, None otherwise
    
    Raises:
        ValidationError: If token format is invalid
    
    Example:
        >>> user_id = validate_session(token)
        >>> if user_id:
        ...     print(f"Valid session for user {user_id}")
        ... else:
        ...     print("Invalid or expired session")
    """
    auth_service = get_auth_service()
    return auth_service.validate_session(token)


def register_user(username: str, password: str) -> int:
    """
    Register new user with secure password hashing.
    
    Args:
        username: Username for new user (3-50 chars, alphanumeric + _ -)
        password: Password for new user (min 8 chars, must include uppercase,
                 lowercase, digit, and special character)
    
    Returns:
        User ID of created user
    
    Raises:
        ValidationError: If validation fails
        AuthenticationError: If user already exists
    
    Example:
        >>> try:
        ...     user_id = register_user("john_doe", "SecurePass123!")
        ...     print(f"User created with ID: {user_id}")
        ... except ValidationError as e:
        ...     print(f"Validation error: {e}")
        ... except AuthenticationError as e:
        ...     print(f"Registration failed: {e}")
    """
    auth_service = get_auth_service()
    return auth_service.register_user(username, password)


# Export main classes and exceptions for advanced usage
__all__ = [
    # Main functions
    'login',
    'logout',
    'validate_session',
    'register_user',
    'get_auth_service',
    
    # Factory
    'AuthenticationFactory',
    
    # Exceptions
    'AuthenticationError',
    'InvalidCredentialsError',
    'AccountLockedError',
    'ValidationError',
    
    # Services (for advanced usage)
    'AuthenticationService',
    'UserRepository',
    'PasswordService',
    'SessionService',
    'InputValidator',
]


# Security Notes:
# ================
# 
# SQL Injection Prevention:
# - All database queries use parameterized statements (? placeholders)
# - No string concatenation or interpolation in SQL queries
# - Input validation before database operations
# - Whitelist validation for dynamic identifiers (if needed)
#
# Password Security:
# - Passwords hashed with SHA-256 + salt (use bcrypt in production)
# - Secure random salt generation using secrets module
# - Constant-time comparison to prevent timing attacks
# - Password strength validation enforced
#
# Session Security:
# - Cryptographically secure random tokens (secrets.token_urlsafe)
# - Session expiration (24 hours default)
# - Automatic cleanup of expired sessions
# - Session invalidation on logout
#
# Input Validation:
# - Username format validation (alphanumeric + _ -)
# - Length limits enforced
# - Type checking
# - Sanitization of string inputs
#
# Rate Limiting:
# - Failed login attempt tracking
# - Account lockout after 5 failed attempts
# - Prevents brute force attacks
#
# Logging:
# - No sensitive data logged (passwords, tokens)
# - Security events logged for monitoring
# - Structured logging format
#
# Error Handling:
# - Generic error messages to prevent information leakage
# - Specific exceptions for different error types
# - No stack traces exposed to users

# Made with Bob