import hmac
import secrets

from securitycore.core.exceptions import ValidationError


def generate_token(nbytes: int = 32) -> str:
    """Generate a cryptographically strong URL-safe random token.

    Args:
        nbytes: Number of random bytes to generate. Must be at least 16.

    Returns:
        A URL-safe base64-encoded random string.

    Raises:
        ValidationError: If nbytes is less than 16.
    """
    if nbytes < 16:
        raise ValidationError("nbytes must be at least 16 for security reasons.")
    return secrets.token_urlsafe(nbytes)


def constant_time_compare(val1: str | bytes, val2: str | bytes) -> bool:
    """Compare two strings or byte sequences in constant time.

    Args:
        val1: First secret value to compare.
        val2: Second secret value to compare.

    Returns:
        True if both values are equal, False otherwise.
    """
    if isinstance(val1, str):
        val1 = val1.encode("utf-8")
    if isinstance(val2, str):
        val2 = val2.encode("utf-8")
    return hmac.compare_digest(val1, val2)
