# SecurityCore

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![Typed](https://img.shields.io/badge/typing-PEP%20561%20%7C%20mypy%20strict-brightgreen.svg)](https://peps.python.org/pep-0561/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-success.svg)](#)
[![Version](https://img.shields.io/badge/version-2.0.0--dev-orange.svg)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**[English](#english)** | **[Русский](#русский)**

---

<a id="english"></a>

## English

**SecurityCore v2.0.0** is a lightweight, strictly typed Python SDK for cryptographic hygiene, sensitive data validation, and static source code analysis (SAST) — built exclusively on the Python 3.12+ standard library with **zero runtime dependencies**.

> **Status:** `v2.0.0` is under active development. The `securitycore.core` layer is implemented and tested; `scanner`, `validators`, and `cli` are on the roadmap.

### Key Principles

- **Zero Runtime Dependencies:** Uses only the Python standard library (`secrets`, `hmac`, `ast`, `math`, `re`, `dataclasses`).
- **Strictly Typed (PEP 561):** Ships with `py.typed` and passes `mypy --strict`.
- **Immutable Contracts:** Structured, immutable data models for predictable validation and analysis results.
- **Modular Architecture:** Clean `src`-layout separated into `core`, `scanner`, `validators`, and `cli`.

### Installation

Requires **Python 3.12+** and [uv](https://docs.astral.sh/uv/) (or `pip`).

```bash
git clone https://github.com/Mihhail327/SecurityCore.git
cd SecurityCore
uv sync
```

Or install directly via `pip`:

```bash
pip install git+https://github.com/Mihhail327/SecurityCore.git
```

### Quick Start (`securitycore.core`)

```python
from securitycore.core import (
    ValidationError,
    ValidationResult,
    constant_time_compare,
    generate_token,
    mask_secret,
)

# 1. Generate a cryptographically strong URL-safe token (min 16 bytes, default 32)
token = generate_token(nbytes=32)

# 2. Constant-time comparison (timing-attack safe, supports str and bytes)
is_match = constant_time_compare(token, token.encode("utf-8"))  # True

# 3. Mask secrets safely before logging
masked = mask_secret("sk_live_9876543210", visible_chars=4)  # "**************3210"

# 4. Structured validation result
result = ValidationResult(is_valid=True, errors=(), metadata={"source": "token_check"})

# 5. Domain-specific error handling
try:
    generate_token(nbytes=8)
except ValidationError as exc:
    print(f"Invalid parameter: {exc}")
```

### Architecture & Roadmap (`v2.0.0`)

```text
src/securitycore/
├── py.typed               # PEP 561 typing marker
├── core/                  # Exceptions, models, CSPRNG tokens, constant-time compare, secret masking
├── scanner/               # [Planned] Static AST analyzer (rules SEC001–SEC005)
├── validators/            # [Planned] Shannon entropy & path traversal protection
└── cli.py                 # [Planned] CLI entrypoint (`securitycore scan <path>`)
```

| Stage | Module | Description | Status |
| --- | --- | --- | --- |
| **Stage 1** | Packaging & Layout | `src`-layout, `uv_build`, `py.typed` | Done |
| **Stage 2** | `securitycore.core` | `SecurityCoreError`, `ValidationError`, `ValidationResult`, `mask_secret`, `generate_token`, `constant_time_compare` | Done |
| **Stage 3** | `securitycore.scanner` | AST-based SAST scanner (`SEC001`–`SEC005`), `Severity`, `SecurityFinding`, `ScanReport` | Next |
| **Stage 4** | `securitycore.validators` | Shannon entropy detection, safe path validation against Path Traversal | Planned |
| **Stage 5** | `securitycore.cli` & Release | `securitycore scan <path>` CLI, root facade, `v2.0.0` release | Planned |

### Development & Quality Checks

```bash
# Run tests
uv run pytest -v

# Linting & formatting
uv run ruff check src tests
uv run ruff format --check .

# Strict type checking
uv run mypy --strict src tests
```

---

<a id="русский"></a>

## Русский

**SecurityCore v2.0.0** — лёгкий, строго типизированный Python SDK для базовой криптографической гигиены, валидации чувствительных данных и статического анализа исходного кода (SAST). Работает исключительно на стандартной библиотеке Python 3.12+ и **не имеет сторонних runtime-зависимостей**.

> **Статус:** `v2.0.0` находится в активной разработке. Слой `securitycore.core` реализован и покрыт тестами; модули `scanner`, `validators` и `cli` находятся в дорожной карте.

### Ключевые принципы

- **Zero Runtime Dependencies:** Только стандартная библиотека Python (`secrets`, `hmac`, `ast`, `math`, `re`, `dataclasses`).
- **Строгая типизация (PEP 561):** Пакет содержит маркер `py.typed` и проходит `mypy --strict`.
- **Неизменяемые контракты:** Предсказуемые неизменяемые модели данных для результатов валидации и сканирования.
- **Модульная архитектура:** Чистый `src`-layout с разделением ответственности на `core`, `scanner`, `validators` и `cli`.

### Установка

Требуется **Python 3.12+** и [uv](https://docs.astral.sh/uv/) (либо `pip`).

```bash
git clone https://github.com/Mihhail327/SecurityCore.git
cd SecurityCore
uv sync
```

Или установка напрямую через `pip`:

```bash
pip install git+https://github.com/Mihhail327/SecurityCore.git
```

### Быстрый старт (`securitycore.core`)

```python
from securitycore.core import (
    ValidationError,
    ValidationResult,
    constant_time_compare,
    generate_token,
    mask_secret,
)

# 1. Генерация криптографически стойкого URL-safe токена (минимум 16 байт, по умолчанию 32)
token = generate_token(nbytes=32)

# 2. Сравнение секретов за постоянное время (защита от timing-атак, поддержка str и bytes)
is_match = constant_time_compare(token, token.encode("utf-8"))  # True

# 3. Безопасное маскирование секретов перед записью в логи
masked = mask_secret("sk_live_9876543210", visible_chars=4)  # "**************3210"

# 4. Структурированный результат валидации
result = ValidationResult(is_valid=True, errors=(), metadata={"source": "token_check"})

# 5. Обработка ошибок библиотеки
try:
    generate_token(nbytes=8)
except ValidationError as exc:
    print(f"Некорректный параметр: {exc}")
```

### Архитектура и дорожная карта (`v2.0.0`)

```text
src/securitycore/
├── py.typed               # Маркер типизации PEP 561
├── core/                  # Исключения, модели, CSPRNG-токены, constant-time сравнение, маскирование
├── scanner/               # [В планах] Статический AST-анализатор (правила SEC001–SEC005)
├── validators/            # [В планах] Энтропия Шеннона и защита от Path Traversal
└── cli.py                 # [В планах] CLI-утилита (`securitycore scan <path>`)
```

| Этап | Модуль | Описание | Статус |
| --- | --- | --- | --- |
| **Этап 1** | Каркас и упаковка | `src`-layout, `uv_build`, `py.typed` | Готово |
| **Этап 2** | `securitycore.core` | `SecurityCoreError`, `ValidationError`, `ValidationResult`, `mask_secret`, `generate_token`, `constant_time_compare` | Готово |
| **Этап 3** | `securitycore.scanner` | Статический AST-сканер (`SEC001`–`SEC005`), `Severity`, `SecurityFinding`, `ScanReport` | Следующий |
| **Этап 4** | `securitycore.validators` | Оценка энтропии Шеннона, защита файловых путей от Path Traversal | В планах |
| **Этап 5** | `securitycore.cli` и релиз | Команда `securitycore scan <path>`, корневой фасад, релиз `v2.0.0` | В планах |

### Разработка и проверки качества

```bash
# Запуск тестов
uv run pytest -v

# Линтинг и форматирование
uv run ruff check src tests
uv run ruff format --check .

# Строгая проверка типов
uv run mypy --strict src tests
```
