# KubeRisk Lab

Лабораторные инструменты для проверки KubeRisk в Kubernetes. Это отдельная часть репозитория: она создаёт тестовые Pod и ресурсы в `security-lab`, генерирует контролируемые события и собирает результаты. В рабочий Controller этот код не входит.

## Структура

```text
lab/
├── config/
│   └── lab.env.example
├── manifests/
│   ├── base/
│   │   ├── service-account.yaml
│   │   ├── secret-fixture.yaml
│   │   ├── secret-denied.yaml
│   │   ├── role.yaml
│   │   └── role-binding.yaml
│   ├── receiver/
│   │   └── receiver.yaml
│   └── probes/
│       ├── capture-probe.yaml
│       └── runtime-probe.yaml
├── probes/
│   ├── probe.py
│   └── runtime_probe.py
├── scripts/
│   ├── capture.sh
│   └── run-runtime.sh
├── tools/
│   └── summarize_runtime.py
├── tests/
│   ├── conftest.py
│   └── test_summarize_runtime.py
├── pytest.ini
└── README.md
```

## Что делает каждый каталог

- `config/` — локальные параметры запуска. Здесь нет токенов, паролей или иных секретов.
- `manifests/base/` — ServiceAccount, два синтетических Secret и минимальные Role/RoleBinding.
- `manifests/receiver/` — Pod, принимающий HTTP-запросы для сетевых сценариев.
- `manifests/probes/` — шаблоны Pod для сбора исходной телеметрии и runtime-экспериментов.
- `probes/` — код, который монтируется в тестовые Pod через ConfigMap.
- `scripts/` — управляющие Bash-скрипты.
- `tools/` — расчёт итоговых метрик из файлов эксперимента.
- `tests/` — локальные тесты инструментов анализа результатов.

## Сценарии

| Сценарий | Действие | Ожидаемое поведение |
|---|---|---|
| `normal` | Обычный запуск процесса | Нет инцидента |
| `network-allowed` | Обращение к лабораторному HTTP receiver | Запрос разрешён, блокировки нет |
| `network-denied` | Сетевое обращение, не входящее в разрешённый профиль | Обнаружение; в Active — временная сетевая блокировка и последующее восстановление |
| `secret-allowed` | Чтение Secret `kuberisk-fixture` | Kubernetes API возвращает HTTP 200 |
| `secret-denied` | Попытка чтения `kuberisk-denied` в сценарии нарушения профиля | Обнаружение события доступа к запрещённому Secret |
| `rbac-denied` | Попытка чтения `kuberisk-denied` при проверке RBAC | Kubernetes API возвращает HTTP 403; это контроль отказа доступа, а не бинарный сценарий атаки |

Оба Secret содержат только синтетические значения. Не подставляйте в лабораторные манифесты реальные секреты.

## Требования

Для запуска сквозных экспериментов нужны:

- Bash 4+;
- `kubectl` с доступом к кластеру;
- `jq`;
- `python3` на машине, с которой запускается `run-runtime.sh`;
- доступные в кластере образы `python:3.13-bookworm` и `python:3.13-slim-bookworm` либо возможность их загрузить;
- развернутые KubeRisk Controller, KubeRisk Hubble, KubeRisk Audit, Cilium, Hubble и Tetragon.

`capture.sh` дополнительно требует запуска непосредственно на `k3s-cp1` с правом чтения Kubernetes Audit log и доступом к Hubble CLI через Cilium Agent либо через переменную `HUBBLE_SERVER`.

Скрипты рассчитаны на Bash/Linux. Запускайте их в SSH-сессии на сервере или в Linux/WSL с настроенным `kubectl`; PowerShell напрямую их не исполняет.

## Настройка

Namespace `security-lab` должен существовать заранее. Скрипты не создают и не удаляют namespace.

На сервере перейдите в каталог `lab` и при необходимости создайте локальный конфиг:

```bash
cp config/lab.env.example config/lab.env
```

Параметры `config/lab.env`:

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `LAB_API_IP` | `192.168.69.161` | IP Kubernetes API, доступный из тестовых Pod |
| `LAB_PROBE_NODE` | `k3s-worker1` | Узел для тестовых Pod |
| `LAB_RECEIVER_NODE` | `k3s-worker2` | Узел для HTTP receiver |
| `LAB_AUDIT_LOG` | `/var/lib/rancher/k3s/server/logs/audit.log` | Путь к Audit log на `k3s-cp1` |
| `LAB_CAPTURE_OUTPUT` | `/root/kuberisk-captures-v040` | Каталог результатов `capture.sh` |
| `LAB_RUNTIME_OUTPUT` | не задан | Необязательный каталог результатов runtime-эксперимента |
| `HUBBLE_SERVER` | не задан | Если задан, `capture.sh` обращается к этому адресу Hubble напрямую |

Если конфиг не создан, скрипты используют значения по умолчанию. Файл `config/lab.env` исключён из Git.

## Запуск сбора исходной телеметрии

Запускать на `k3s-cp1`:

```bash
bash scripts/capture.sh /root/kuberisk-captures-v051
```

Скрипт проверяет Audit log, Kubernetes API, Hubble и Tetragon, создаёт лабораторные ресурсы и последовательно выполняет шесть сценариев. Для каждого сценария сохраняет `metadata.json`, `probe.log`, `hubble.jsonl`, `tetragon.jsonl` и `audit.jsonl`.

Каталог результата не должен существовать заранее: скрипт отказывается перезаписывать предыдущие данные.

## Запуск runtime-экспериментов

Запускать с Linux-машины, где настроен `kubectl`:

```bash
# Режим без фактической блокировки
MODE=dry REPEATS=1 KEEP_PODS=0 bash scripts/run-runtime.sh /root/kr-dry

# Автоматическое реагирование
MODE=active REPEATS=1 KEEP_PODS=0 bash scripts/run-runtime.sh /root/kr-active

# Перезапуск Controller во время активной блокировки
MODE=active REPEATS=1 KEEP_PODS=0 RESTART_DURING_BLOCK=1 \
  bash scripts/run-runtime.sh /root/kr-active-restart
```

Поддерживаемые параметры:

- `MODE=dry|active|failure` — режим реагирования;
- `REPEATS=1` — число повторов полного набора сценариев;
- `KEEP_PODS=0|1` — оставить тестовые Pod после завершения;
- `RESTART_DURING_BLOCK=0|1` — перезапустить Controller во время сетевой блокировки.

По умолчанию используется `MODE=active`, один повтор, Pod удаляются после завершения. При `KEEP_PODS=1` Pod остаются в `security-lab`; удалите их вручную после проверки.

В каталоге результата создаются `results.jsonl`, `summary.json` и подкаталог каждого запуска с логами, снимками инцидентов и CiliumNetworkPolicy.

## Анализ результатов

`run-runtime.sh` автоматически вызывает summarizer. Для повторного расчёта:

```bash
python3 tools/summarize_runtime.py /path/to/runtime-results
```

В `summary.json` рассчитываются TP/TN/FP/FN, Accuracy, Precision, Recall и F1 для `B`, `B_context`, `B_text` и `C`, а также задержка регистрации инцидента, время LLM, проверки блокировки/восстановления, неожиданные инциденты и ложные создания политик.

Разметка `truth` используется только summarizer при оценке результатов. Она не передаётся KubeRisk Controller и не должна участвовать в обнаружении угроз.

## Локальные тесты

Из каталога `lab`:

```bash
python -m pip install pytest
python -m pytest -q
```

Проверка синтаксиса Bash:

```bash
bash -n scripts/capture.sh
bash -n scripts/run-runtime.sh
```

## Очистка лабораторных ресурсов

Тестовые Pod, созданные runtime-скриптом, удаляются автоматически, если `KEEP_PODS=0`. Receiver, ConfigMap, ServiceAccount, Secret и RBAC остаются для повторных запусков.

Если лаборатория больше не нужна, удалите только её ресурсы:

```bash
kubectl -n security-lab delete pod kuberisk-receiver --ignore-not-found
kubectl -n security-lab delete configmap \
  kuberisk-probe-code kuberisk-runtime-probe-code --ignore-not-found
kubectl -n security-lab delete rolebinding kuberisk-probe --ignore-not-found
kubectl -n security-lab delete role kuberisk-probe --ignore-not-found
kubectl -n security-lab delete secret \
  kuberisk-fixture kuberisk-denied --ignore-not-found
kubectl -n security-lab delete serviceaccount kuberisk-probe --ignore-not-found
```

Команды не удаляют `SecurityIncident`, CiliumNetworkPolicy, результаты экспериментов или namespace. Перед удалением убедитесь, что в `security-lab` нет других нужных ресурсов с такими же именами.
