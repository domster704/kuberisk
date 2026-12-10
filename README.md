# KubeRisk

KubeRisk — лабораторная система мониторинга событий безопасности Kubernetes, оценки риска и ограниченного автоматизированного реагирования.

## Архитектура

Приложение разделено на слои:

- `domain` — модели событий, корреляция признаков X1–X4, оценка риска и правила реагирования.
- `application` — сценарии анализа, сравнение методов и порты зависимостей.
- `infrastructure` — адаптеры Tetragon/Hubble/Audit, датасеты, детерминированный анализатор и LLM-клиенты.
- `runtime` — непрерывный сбор телеметрии, Kubernetes API, Audit Agent, контроллер и очистка политик по TTL.
- `presentation` — CLI для офлайн-, контекстных и live-экспериментов.
- `config` — настройки LLM на `pydantic-settings`.

Runtime-поток: Tetragon + Hubble + Kubernetes Audit → нормализация и корреляция → детерминированная оценка и Qwen4 → `SecurityIncident` → проверка защитных условий → CiliumNetworkPolicy с ограниченным TTL.

Контроллер не передаёт модели инструменты управления кластером. Решение LLM валидируется приложением; автоматическое реагирование дополнительно ограничено независимыми проверками.

Подробности: [архитектура](docs/architecture.md), [конфигурация](docs/configuration.md), [разработка и тесты](docs/development.md), [эксперименты](docs/experiments.md), [развёртывание](docs/deployment.md), [безопасность](docs/security.md), [нормативная прослеживаемость](docs/traceability.md).

## Требования

- Python 3.13 (поддерживается Python 3.12–3.13).
- [uv](https://docs.astral.sh/uv/).
- Docker для сборки контейнерного образа.
- Для runtime-экспериментов — Kubernetes с Cilium, Tetragon, Hubble Relay и включённым Kubernetes Audit.
- OpenAI-совместимый endpoint для экспериментов с Qwen4.

## Локальная установка

```powershell
uv lock
uv sync
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

Заполни `.env`: API-ключ и идентификатор модели. Не добавляй `.env` в Git.

## Проверки качества

```powershell
uv run ruff format .
uv run ruff check .
uv run pytest -q
```

## CLI

Генерация небольшого офлайн-набора:

```powershell
uv run kuberisk generate --seed 42 --output experiments/generated/smoke.jsonl
```

Воспроизведение без LLM:

```powershell
uv run kuberisk replay experiments/generated/smoke.jsonl --output results/baseline.jsonl
```

Контекстный эксперимент с LLM:

```powershell
uv run --env-file .env kuberisk-context `
    --split dev `
    --variants 5 `
    --seed 42 `
    --llm `
    --output results/context-dev.jsonl
```

Анализ сохранённых Kubernetes captures:

```powershell
uv run --env-file .env kuberisk-live `
    --captures captures/kuberisk-captures-v040 `
    --llm `
    --output results/live.jsonl
```

Runtime-эксперименты выполняются отдельно в лабораторном кластере. См. [docs/experiments.md](docs/experiments.md).

## Версия

Текущая версия приложения и Helm chart: `0.5.1`.
