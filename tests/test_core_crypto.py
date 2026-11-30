import pytest

from securitycore.core.crypto import constant_time_compare, generate_token
from securitycore.core.exceptions import ValidationError


def test_generate_token_default() -> None:
    token = generate_token()
    assert isinstance(token, str)
    assert len(token) > 0
    assert generate_token() != generate_token()


def test_generate_token_custom_length() -> None:
    assert len(generate_token(nbytes=64)) > len(generate_token(nbytes=32))


def test_generate_token_boundary_min_bytes() -> None:
    token = generate_token(nbytes=16)
    assert isinstance(token, str)
    assert len(token) > 0


def test_generate_token_invalid_nbytes() -> None:
    with pytest.raises(ValidationError):
        generate_token(nbytes=15)
    with pytest.raises(ValidationError):
        generate_token(nbytes=0)


def test_constant_time_compare_strings() -> None:
    assert constant_time_compare("secret_token", "secret_token") is True
    assert constant_time_compare("secret_token", "wrong_token") is False


def test_constant_time_compare_bytes() -> None:
    assert constant_time_compare(b"raw_bytes", b"raw_bytes") is True
    assert constant_time_compare(b"raw_bytes", b"other_bytes") is False


def test_constant_time_compare_mixed_types() -> None:
    assert constant_time_compare("token_123", b"token_123") is True
    assert constant_time_compare("token_123", b"token_999") is False


def test_constant_time_compare_empty() -> None:
    assert constant_time_compare("", "") is True
    assert constant_time_compare("", "a") is False
