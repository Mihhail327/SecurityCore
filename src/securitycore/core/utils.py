from securitycore.core.exceptions import ValidationError


def mask_secret(secret: str, visible_chars: int = 4, mask_char: str = "*") -> str:
    """
    Masks a secret string, leaving only the last `visible_chars` characters visible.

    Args:
        secret (str): The secret string to be masked.
        visible_chars (int): The number of characters to leave visible at the end of the string.
        mask_char (str): The character used for masking.
    """
    if visible_chars < 0:
        raise ValidationError("visible_chars must be a non-negative integer.")
    if len(mask_char) != 1:
        raise ValidationError("mask_char must be a single character.")
    if visible_chars == 0 or len(secret) <= visible_chars:
        return mask_char * len(secret)
    return mask_char * (len(secret) - visible_chars) + secret[-visible_chars:]