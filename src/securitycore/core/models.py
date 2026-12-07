from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from securitycore.core.exceptions import ValidationError


@dataclass(frozen=True, slots=True)
class ValidationResult:
    """Immutable result of a security validation operation.

    Attributes:
        is_valid: True if validation succeeded without errors, False otherwise.
        errors: Immutable tuple of validation error messages.
        metadata: Optional read-only mapping with additional check context.

    Raises:
        ValidationError: If is_valid state contradicts the presence of errors.
    """

    is_valid: bool
    errors: tuple[str, ...] = ()
    metadata: Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        # Проверяем согласованность флага валидности и списка ошибок
        if self.is_valid and self.errors:
            raise ValidationError("Valid result cannot contain error messages.")
        if not self.is_valid and not self.errors:
            raise ValidationError("Invalid result must contain at least one error.")

        # Копируем словарь и оборачиваем в read-only MappingProxyType,
        # чтобы исключить мутацию как изнутри, так и по внешней ссылке
        if self.metadata is not None:
            frozen_meta = MappingProxyType(dict(self.metadata))
            object.__setattr__(self, "metadata", frozen_meta)
