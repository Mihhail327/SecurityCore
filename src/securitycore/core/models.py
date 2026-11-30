from dataclasses import dataclass


@dataclass(frozen=True)
class ValidationResult:
    """Represents the result of a validation operation."""

    is_valid: bool
    errors: tuple[str, ...] = ()
    metadata: dict[str, str] | None = None
