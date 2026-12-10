# Разработка и тестирование

## Окружение Windows

Из корня репозитория в PowerShell:

```powershell
uv lock
uv sync
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

После миграции с `httpx` на `aiohttp` и добавления `pydantic-settings` прежний `uv.lock` больше не подходит: он
фиксировал старый набор зависимостей. Поэтому в архиве старый lock-файл не оставлен. Выполни `uv lock` на машине с
доступом к PyPI и добавь полученный `uv.lock` в Git. После следующих изменений зависимостей снова выполняй `uv lock`.
`.env` в Git не добавляй.

## Проверки

```powershell
uv run ruff format .
uv run ruff check .
uv run pytest -q
```

`pytest.ini` задаёт `tests/`, `src` в `pythonpath` и автоматический режим `pytest-asyncio`. Общие HTTP/config fixtures
находятся в `tests/conftest.py`.

## Что проверяют тесты

- `test_stage1.py` — доменные правила, оценка риска, offline replay и fallback.
- `test_context_v3.py` — применимость документов, проверка цитат и семантический анализ.
- `test_collectors.py` — разбор сохранённых Tetragon/Hubble/Audit captures.
- `test_runtime.py` — нормализация runtime-событий, containment guards, SecurityIncident и TTL cleanup.
- `test_controller_health.py` — readiness, независимое состояние Audit Agents и дедупликация потерь Hubble.
- `test_source_reader.py` — сохранение доступных событий при отказе одной реплики.
- `test_kube.py` — Kubernetes API, token rotation, pagination, 404/409 и UID precondition.
- `test_llm_transport.py` — HTTP status и timeout.
- `test_settings.py` — environment mapping, validation и сокрытие API key.

HTTP тесты поднимают локальный `aiohttp` TestServer. Они не обращаются к PolyStrata, GitHub или Kubernetes.

## Стиль

- Сначала простая функция или конкретный адаптер; интерфейс вводится при реальной необходимости подмены зависимости.
- Domain не импортирует инфраструктуру.
- HTTP-клиенты создаются на границе приложения и переиспользуются в течение процесса.
- Не добавляй глобальное состояние, singleton-клиенты или скрытое чтение окружения внутри доменной логики.
- Не логируй токены, API-ключи, содержимое Secret и полные тела Audit events.
