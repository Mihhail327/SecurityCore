import re

import pytest

from securitycore.core import ValidationError, constant_time_compare, generate_token


def test_generate_token_default() -> None:
    token = generate_token()
    assert isinstance(token, str)
    assert len(token) > 0
    assert re.fullmatch(r"[A-Za-z0-9_-]+", token) is not None
    assert generate_token() != generate_token()


def test_generate_token_custom_length() -> None:
    assert len(generate_token(nbytes=64)) > len(generate_token(nbytes=32))


def test_generate_token_boundary_bytes() -> None:
    min_token = generate_token(nbytes=16)
    max_token = generate_token(nbytes=1024)
    assert isinstance(min_token, str) and len(min_token) > 0
    assert isinstance(max_token, str) and len(max_token) > 0


def test_generate_token_invalid_nbytes() -> None:
    for invalid_value in (15, 0, -1, 1025):
        with pytest.raises(ValidationError):
            generate_token(nbytes=invalid_value)


def test_generate_token_invalid_type_raises() -> None:
    with pytest.raises(ValidationError):
        generate_token(nbytes=True)

    with pytest.raises(ValidationError):
        generate_token(nbytes=False)

    with pytest.raises(ValidationError):
        generate_token(nbytes=32.5)  # type: ignore[arg-type]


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


def test_constant_time_compare_invalid_inputs_raise() -> None:
    with pytest.raises(ValidationError):
        constant_time_compare(None, "token")  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        constant_time_compare("token", 12345)  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        constant_time_compare("\ud800", "token")
