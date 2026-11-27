class SecurityCoreError(Exception):
    """Base class for all exceptions in the security core module."""


class ValidationError(SecurityCoreError):
    """Exception raised for validation errors."""
