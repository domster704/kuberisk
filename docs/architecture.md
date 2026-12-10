# Архитектура KubeRisk

## Назначение

KubeRisk собирает ограниченный набор событий лабораторных Pod, связывает их по идентификатору Pod и временному окну,
оценивает риск, создаёт ресурс `SecurityIncident` и при выполнении всех защитных условий временно ограничивает сетевое
взаимодействие с лабораторным получателем.

Система разделяет обнаружение, интерпретацию контекста и исполнение защитной меры. LLM выполняет только анализ текста и
контекста. Она не имеет Kubernetes-клиента, shell-инструментов или права самостоятельно создавать политики.

## Структура исходного кода

```text
src/kuberisk/
├── config/
│   └── settings.py
├── domain/
│   ├── models.py
│   ├── rules.py
│   ├── risk.py
│   ├── authorization.py
│   └── response.py
├── application/
│   ├── ports.py
│   ├── evaluate.py
│   ├── context/             # Модели и сценарий context analysis
│   └── live/                # Capture, сценарии, телеметрия и live evaluation
├── infrastructure/
│   ├── collectors/          # Разбор сохранённых captures
│   ├── datasets/            # Синтетические наборы и каталог сценариев
│   ├── llm/                 # aiohttp transport, prompts, анализаторы
│   └── deterministic_analyzer.py
├── presentation/
│   ├── cli.py
│   ├── context_cli.py
│   └── live_cli.py
└── runtime/
    ├── telemetry/           # Парсинг и нормализация runtime-событий
    ├── controller/          # Сбор, health, анализ, incident, response
    ├── kube.py              # Kubernetes API adapter
    └── audit_agent.py       # Чтение локального audit.log на control-plane
```

### Domain

`domain` не зависит от Kubernetes, HTTP, файловой системы или LLM.

- `models.py` содержит типизированные события, профили, тестовые случаи и контракт ответа модели.
- `rules.py` обнаруживает X1–X4 и строит наиболее рискованное окно корреляции.
- `risk.py` рассчитывает L, I и R = L × I, а также ограниченные корректировки.
- `authorization.py` проверяет применимость документа и валидирует семантические заключения.
- `response.py` выбирает рекомендацию, не выполняя её.

### Application

`application` оркестрирует предметную логику через протоколы. Например, `Analyzer` — порт, а конкретный HTTP-клиент
находится в `infrastructure/llm`. Context- и live-сценарии разделены на модели, порты и use cases. Файлы
`context_analysis.py` и `live_experiment.py` оставлены как небольшие re-export модули для совместимости существующих
импортов.

### Infrastructure

- `collectors` нормализуют ранее сохранённые captures.
- `datasets` создают воспроизводимые синтетические сценарии.
- `llm` содержит два адаптера: классификатор `OpenAIAnalyzer` и интерпретатор области работ `SemanticScopeAnalyzer`.
- `llm/transport.py` централизует HTTP-запрос, timeout и обработку транспортных ошибок.

### Runtime

Runtime разделён по ответственности:

- `telemetry/parser.py` разбирает JSONL и сообщает о heartbeat, потерях Hubble и некорректных записях.
- `telemetry/normalize.py` проверяет принадлежность события конкретному Pod и создаёт доменные модели.
- `controller/source_reader.py` независимо читает логи реплик источников.
- `controller/health.py` хранит health каждого источника и каждого Audit Agent.
- `controller/analysis.py` сопоставляет наблюдения с доверенным документом и получает оценки B, B_context, B_text и C.
- `controller/processor.py` создаёт инцидент и выполняет проверку условий для Cilium-политики.
- `controller/service.py` управляет циклом сбора, очередью анализа, janitor и HTTP probes.
- `kube.py` — минимальный асинхронный адаптер Kubernetes API.

## Поток событий

```text
Tetragon DaemonSet ─────┐
Hubble Relay → Hubble ──┼──> SourceReader ──> telemetry parser
Audit log → Audit Agent┘                         │
                                                 v
                                      telemetry normalization
                                                 │
                                                 v
                                      per-Pod event buffer
                                                 │
                                                 v
                                      X1–X4 correlation window
                                                 │
                           ┌─────────────────────┴────────────────────┐
                           v                                          v
                 Deterministic analyzer                         Qwen4 analyzer
                           │                                          │
                           └─────────────────────┬────────────────────┘
                                                 v
                                      validation + risk R = L × I
                                                 │
                                                 v
                                      SecurityIncident CR
                                                 │
                                      independent response guards
                                                 │
                              ┌──────────────────┴─────────────────┐
                              v                                    v
                           notify                       CiliumNetworkPolicy
                                                               │
                                                        TTL janitor
```

## Защитные ограничения

Автоматическая политика создаётся только при одновременном выполнении условий:

1. профиль Pod явно разрешает containment;
2. все источники и Audit Agents находятся в состоянии Ready;
3. LLM вернула валидное заключение `ok`;
4. классификация C указывает на атаку и риск не ниже 10;
5. присутствуют X1, X2 и X3;
6. сеть по документу не разрешена;
7. отсутствует неопределённость в проверяемых операциях;
8. подтверждённый Hubble flow ведёт именно к текущему IP лабораторного получателя;
9. повторная проверка Kubernetes API подтверждает UID Pod, уникальность селектора и готовность получателя.

Политика ограничена конкретным Pod subject, лабораторным получателем и портом 8080. Она имеет TTL и удаляется janitor
контроллера. В dry-run режиме политика не создаётся.

## Принципы проектирования

- **SoC:** предметная логика, сценарии приложения, адаптеры и runtime разделены.
- **SOLID:** зависимости направлены внутрь; внешние анализаторы подключаются через протоколы и конструкторы.
- **DRY:** общий HTTP transport, общая конфигурация и повторно используемые функции нормализации.
- **KISS/KUSS:** один runtime Controller, один bounded queue, отдельный worker и janitor; без брокера и дополнительных
  сервисов.
- **BDUF:** зафиксированы границы и контракт компонентов, но не создаются абстракции без текущей необходимости.
- **Без преждевременной оптимизации:** размеры очередей, таймауты и лимиты остаются явными параметрами; оптимизация
  проводится по измерениям.
