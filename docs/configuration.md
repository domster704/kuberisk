# Конфигурация

## LLM environment

Настройки загружаются `LLMSettings` из `kuberisk.config.settings` через `pydantic-settings`.

| Переменная             | Обязательная | Значение по умолчанию | Назначение                                                          |
|------------------------|-------------:|----------------------:|---------------------------------------------------------------------|
| `LLM_BASE_URL`         |           Да |                     — | Базовый URL OpenAI-совместимого API, например `http://host:8080/v1` |
| `LLM_API_KEY`          |           Да |                     — | API-ключ; хранится как `SecretStr`                                  |
| `LLM_MODEL`            |           Да |                     — | Идентификатор модели                                                |
| `LLM_TIMEOUT_SECONDS`  |          Нет |                 `120` | Общий timeout запроса, диапазон 1–600 секунд                        |
| `LLM_TEMPERATURE`      |          Нет |                 `0.0` | Temperature, диапазон 0–2                                           |
| `LLM_TOP_P`            |          Нет |                `0.95` | Top-p, диапазон больше 0 и не выше 1                                |
| `LLM_REASONING_EFFORT` |          Нет |                `high` | `off`, `low`, `medium`, `high`, `xhigh`                             |
| `LLM_RESPONSE_FORMAT`  |          Нет |                `text` | `text`, `json_object`, `json_schema`                                |

Локальный запуск с `.env`:

```powershell
uv run --env-file .env kuberisk-context --split dev --variants 5 --seed 42 --llm --output results/context-dev.jsonl
```

Файл `.env` не коммитится. В Kubernetes API-ключ поступает из существующего Secret `kuberisk-llm`, ключ `api-key`. Helm
chart не создаёт Secret и не хранит API-ключ в `values.yaml`.

## Runtime ConfigMap

`charts/kuberisk/templates/config.yaml` формирует `/config/runtime.json` из Helm values:

- `sources.tetragon` — ожидаемое количество Tetragon Pods;
- `sources.audit` — ожидаемое количество Audit Agent Pods;
- `profiles` — доверенные профили лабораторных приложений;
- `response.enabled` — разрешение на фактическое создание CiliumNetworkPolicy;
- `response.ttlSeconds` — срок действия политики, от 15 до 300 секунд.

Общие параметры профилей находятся в `profileDefaults`; конкретные профили переопределяют их при необходимости.

## Безопасный режим

По умолчанию `response.enabled: false`. В этом режиме контроллер может регистрировать `SecurityIncident` и возвращать
`dry_run`, но не создаёт CiliumNetworkPolicy. Для фактического реагирования требуется одновременно включить response и
`allowContainment` только у нужного профиля.

Создание CiliumNetworkPolicy дополнительно ограничено отдельным Role/RoleBinding, который рендерится только при
`response.enabled: true`.
