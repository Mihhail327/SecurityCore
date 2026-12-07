from securitycore.core.exceptions import ValidationError


def mask_secret(secret: str, visible_chars: int = 4, mask_char: str = "*") -> str:
    """Mask sensitive strings for safe logging and diagnostics.

    Args:
        secret: The secret string to be masked.
        visible_chars: Number of trailing characters to leave visible.
        mask_char: Single character used to replace masked characters.

    Returns:
        The masked string with at most `visible_chars` trailing characters exposed.

    Raises:
        ValidationError: If input types or parameter constraints are violated.
    """
    # Проверяем типы в runtime, чтобы наружу выходил только ValidationError
    if not isinstance(secret, str):
        raise ValidationError("Secret must be a string.")

    # В Python bool наследуется от int (True == 1), поэтому отсекаем его явно
    if isinstance(visible_chars, bool) or not isinstance(visible_chars, int):
        raise ValidationError("visible_chars must be an integer, not a boolean.")

    if visible_chars < 0:
        raise ValidationError("visible_chars cannot be negative.")

    if not isinstance(mask_char, str) or len(mask_char) != 1:
        raise ValidationError("mask_char must be a single character string.")

    # Если строка короче или равна числу видимых символов, скрываем её целиком
    if visible_chars == 0 or len(secret) <= visible_chars:
        return mask_char * len(secret)

    masked_length = len(secret) - visible_chars
    return (mask_char * masked_length) + secret[-visible_chars:]
