import hmac
import secrets

from securitycore.core.exceptions import ValidationError

MIN_TOKEN_BYTES = 16
MAX_TOKEN_BYTES = 1024


def generate_token(nbytes: int = 32) -> str:
    """Generate a cryptographically strong URL-safe random token.

    Args:
        nbytes: Number of random bytes to generate (must be between 16 and 1024).

    Returns:
        A URL-safe base64-encoded random token string.

    Raises:
        ValidationError: If nbytes is not an int or falls outside [16, 1024].
    """
    # В Python bool наследуется от int (True == 1), поэтому отсекаем его явно
    if isinstance(nbytes, bool) or not isinstance(nbytes, int):
        raise ValidationError("nbytes must be an integer, not a boolean or float.")

    if nbytes < MIN_TOKEN_BYTES:
        raise ValidationError(
            f"Token entropy too low: nbytes must be at least {MIN_TOKEN_BYTES}."
        )

    # Защита от исчерпания памяти (OOM) при передаче слишком большого числа байт
    if nbytes > MAX_TOKEN_BYTES:
        raise ValidationError(
            f"Token size too large: nbytes cannot exceed {MAX_TOKEN_BYTES}."
        )

    return secrets.token_urlsafe(nbytes)


def _to_utf8_bytes(value: str | bytes, param_name: str) -> bytes:
    """Validate and normalize a str or bytes secret into UTF-8 bytes."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValidationError(
                f"{param_name} contains invalid UTF-8 surrogate characters."
            ) from exc
    raise ValidationError(f"{param_name} must be of type str or bytes.")


def constant_time_compare(val1: str | bytes, val2: str | bytes) -> bool:
    """Compare two secrets in constant time to prevent timing attacks.

    Args:
        val1: First secret value as str or bytes.
        val2: Second secret value as str or bytes.

    Returns:
        True if both values are equal, False otherwise.

    Raises:
        ValidationError: If either argument is not str/bytes or has invalid UTF-8.
    """
    bytes1 = _to_utf8_bytes(val1, "val1")
    bytes2 = _to_utf8_bytes(val2, "val2")
    return hmac.compare_digest(bytes1, bytes2)
