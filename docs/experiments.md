# Эксперименты

## 1. Offline replay

Генерация синтетических событий:

```powershell
uv run kuberisk generate --seed 42 --output experiments/generated/smoke.jsonl
```

Baseline без LLM:

```powershell
uv run kuberisk replay experiments/generated/smoke.jsonl --output results/baseline.jsonl
```

Сравнение с LLM:

```powershell
uv run --env-file .env kuberisk replay experiments/generated/smoke.jsonl --llm --output results/llm.jsonl
```

## 2. Context analysis

```powershell
uv run --env-file .env kuberisk-context `
    --split dev `
    --variants 5 `
    --seed 42 `
    --llm `
    --output results/context-dev.jsonl
```

Для финальной оценки используй `--split test`. Набор `dev` предназначен для разработки и настройки, а `test` — для отдельной проверки. Не подбирай промпт по тестовой выборке.

Команда сохраняет:

- `*.dataset.jsonl` — исходные сценарии;
- `*.jsonl` — результат каждого сценария;
- `*.summary.json` — SHA-256, число случаев, метрики, latency и статусы LLM.

## 3. Runtime captures

```powershell
uv run --env-file .env kuberisk-live `
    --captures captures/kuberisk-captures-v040 `
    --llm `
    --output results/live.jsonl
```

Нормализованные события сохраняются рядом в директории `*.normalized`.

## 4. Эксперименты в K3s

Runtime-скрипт находится в `lab/run-runtime.sh` и запускается на узле, где есть `kubectl` и доступ к кластеру:

```bash
cd /root/kuberisk/lab

MODE=dry REPEATS=1 KEEP_PODS=0 \
  bash run-runtime.sh /root/kr-dry-run
```

После проверки dry-run:

```bash
MODE=active REPEATS=1 KEEP_PODS=0 \
  bash run-runtime.sh /root/kr-active-run
```

Проверка перезапуска Controller во время сценария блокировки:

```bash
MODE=active REPEATS=1 KEEP_PODS=0 RESTART_DURING_BLOCK=1 \
  bash run-runtime.sh /root/kr-active-restart
```

Каждому запуску указывай новую директорию: скрипт не перезаписывает существующие результаты.

## Метрики и интерпретация

- `TP`, `TN`, `FP`, `FN` — матрица ошибок классификации.
- `accuracy`, `precision`, `recall`, `F1` — качество классификации на размеченных случаях.
- `mean_event_to_incident_s` — среднее время от первого события до регистрации инцидента.
- `mean_llm_ms` — среднее время ответа LLM.
- `actual_block_and_recovery` — число сценариев, где фактически сработала блокировка и подтверждено восстановление.
- `false_policy_creations` — число политик, созданных для сценариев, где блокировка не ожидалась.
- `failed_checks` — список проваленных проверок эксперимента.

Повторение одного и того же набора повышает уверенность в воспроизводимости, но не создаёт новые независимые типы атак. Точность 100% на небольшой лабораторной выборке нельзя трактовать как 100% точность обнаружения атак в произвольном кластере.
