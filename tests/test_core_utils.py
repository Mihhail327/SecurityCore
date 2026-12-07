import pytest

from securitycore.core import ValidationError, mask_secret


def test_mask_secret_default() -> None:
    assert mask_secret("mysecret") == "****cret"


def test_mask_secret_custom_char() -> None:
    assert mask_secret("my_secret", mask_char="X") == "XXXXXcret"


def test_mask_secret_zero_visible() -> None:
    assert mask_secret("my_secret", visible_chars=0) == "*********"


def test_mask_secret_invalid_visible_chars() -> None:
    with pytest.raises(ValidationError):
        mask_secret("my_secret", visible_chars=-1)


def test_mask_secret_bool_visible_chars_raises() -> None:
    with pytest.raises(ValidationError):
        mask_secret("my_secret", visible_chars=True)

    with pytest.raises(ValidationError):
        mask_secret("my_secret", visible_chars=False)


def test_mask_secret_invalid_mask_char() -> None:
    with pytest.raises(ValidationError):
        mask_secret("my_secret", mask_char="**")


def test_mask_secret_empty_mask_char_raises() -> None:
    with pytest.raises(ValidationError):
        mask_secret("my_secret", mask_char="")


def test_mask_secret_short_string() -> None:
    assert mask_secret("123", visible_chars=4) == "***"


def test_mask_secret_exact_length_boundary() -> None:
    assert mask_secret("1234", visible_chars=4) == "****"


def test_mask_secret_empty_string() -> None:
    assert mask_secret("") == ""
