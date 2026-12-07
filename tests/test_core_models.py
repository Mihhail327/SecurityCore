from dataclasses import FrozenInstanceError

import pytest

from securitycore.core import ValidationError, ValidationResult


def test_validation_result_valid_default() -> None:
    result = ValidationResult(is_valid=True)
    assert result.is_valid is True
    assert result.errors == ()
    assert result.metadata is None


def test_validation_result_invalid_with_errors() -> None:
    errors = ("err1", "err2")
    result = ValidationResult(is_valid=False, errors=errors)
    assert result.is_valid is False
    assert result.errors == errors
    assert result.metadata is None


def test_validation_result_inconsistent_state_raises() -> None:
    with pytest.raises(ValidationError):
        ValidationResult(is_valid=True, errors=("error",))

    with pytest.raises(ValidationError):
        ValidationResult(is_valid=False, errors=())


def test_validation_result_immutability() -> None:
    result = ValidationResult(is_valid=True, metadata={"env": "prod"})

    # 1. Запрет перезаписи полей самого dataclass
    with pytest.raises(FrozenInstanceError):
        result.is_valid = False  # type: ignore[misc]

    # 2. Запрет мутации словаря metadata внутри объекта
    assert result.metadata is not None
    with pytest.raises(TypeError):
        result.metadata["env"] = "dev"  # type: ignore[index]


def test_validation_result_external_dict_mutation_isolated() -> None:
    raw_meta = {"source": "api"}
    result = ValidationResult(is_valid=True, metadata=raw_meta)

    # Меняем исходный словарь снаружи после создания ValidationResult
    raw_meta["source"] = "hacked"

    assert result.metadata is not None
    assert result.metadata["source"] == "api"
