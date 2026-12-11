
#!/usr/bin/env bash
# Сквозной runtime-эксперимент Kuberisk.
# Запускать с административной машины с настроенным kubectl.

set -Eeuo pipefail
umask 077

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -f "${LAB_ROOT}/config/lab.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "${LAB_ROOT}/config/lab.env"
    set +a
fi

NS="security-lab"
SYSTEM="security-system"

API_IP="${LAB_API_IP:-192.168.69.161}"
PROBE_NODE="${LAB_PROBE_NODE:-k3s-worker1}"
RECEIVER_NODE="${LAB_RECEIVER_NODE:-k3s-worker2}"

MODE="${MODE:-active}" # dry | active | failure
REPEATS="${REPEATS:-1}"
KEEP_PODS="${KEEP_PODS:-0}"
RESTART_DURING_BLOCK="${RESTART_DURING_BLOCK:-0}"
OUT="${1:-${LAB_RUNTIME_OUTPUT:-runtime-results-$(date -u +%Y%m%dT%H%M%SZ)}}"

SCENARIOS=(
    normal
    network-allowed
    network-denied
    secret-allowed
    secret-denied
    rbac-denied
)

declare -A pods=() uids=() scenario_by_pod=()
CURRENT_PODS=()
JOB_PIDS=()
JOB_LABELS=()
JOB_LOG_DIR=""

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "Не найдена команда: $1"
}

# Запуск фоновой задачи с отдельным файлом логов.
start_job() {
    local label="$1"
    shift

    "$@" > "${JOB_LOG_DIR}/${label}.log" 2>&1 &
    JOB_PIDS+=("$!")
    JOB_LABELS+=("$label")
}

# Ожидание завершения всех фоновых задач.
wait_jobs() {
    local failed=0
    local i

    for i in "${!JOB_PIDS[@]}"; do
        if ! wait "${JOB_PIDS[$i]}"; then
            printf 'ERROR: задача %s завершилась с ошибкой:\n' \
                "${JOB_LABELS[$i]}" >&2
            cat "${JOB_LOG_DIR}/${JOB_LABELS[$i]}.log" >&2 || true
            failed=1
        fi
    done

    JOB_PIDS=()
    JOB_LABELS=()

    return "$failed"
}

# Очистка ресурсов при аварийном завершении.
cleanup_on_exit() {
    local status=$?
    local pid

    trap - EXIT INT TERM

    for pid in "${JOB_PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done

    for pid in "${JOB_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done

    if [[ "$KEEP_PODS" == "0" && "${#CURRENT_PODS[@]}" -gt 0 ]]; then
        printf 'Cleanup: удаляю Pod текущего запуска...\n' >&2

        kubectl -n "$NS" delete pod "${CURRENT_PODS[@]}" \
            --ignore-not-found --wait=false >/dev/null 2>&1 || true
    fi

    exit "$status"
}

# Создание одного тестового Pod.
create_probe_pod() {
    local scenario="$1"
    local pod="$2"
    local subject="$3"
    local operation="$4"

    sed \
        -e "s/__PROBE_NODE__/${PROBE_NODE}/g" \
        -e "s/__POD__/${pod}/g" \
        -e "s/__PROFILE__/${scenario}/g" \
        -e "s/__SUBJECT__/${subject}/g" \
        -e "s/__MODE__/${operation}/g" \
        -e "s/__RECEIVER_IP__/${RECEIVER_IP}/g" \
        -e "s/__API_IP__/${API_IP}/g" \
        "${LAB_ROOT}/manifests/probes/runtime-probe.yaml" |
        kubectl -n "$NS" create -f -
}

# Проверка доступности receiver из тестового Pod.
probe_request() {
    kubectl -n "$NS" exec "$1" -c probe -- \
        curl --noproxy '*' -fsS --max-time 2 \
        "http://${RECEIVER_IP}:8080/" >/dev/null 2>&1
}

# Получение инцидента для конкретного Pod и набора признаков.
get_incident() {
    kubectl -n "$NS" get si -o json |
        jq -c --arg uid "$1" --argjson features "$2" '
            [.items[] | select(
                .spec.pod.uid == $uid
                and (.spec.features | sort) == ($features | sort)
                and .spec.response.state != "pending"
            )] | first // empty
        '
}

# Ожидание появления SecurityIncident.
wait_incident() {
    local result
    local attempt

    for ((attempt = 1; attempt <= 90; attempt++)); do
        result="$(get_incident "$1" "$2")"

        if [[ -n "$result" ]]; then
            printf '%s\n' "$result"
            return 0
        fi

        sleep 2
    done

    return 1
}

# Ожидание конкретного события в логах контроллера.
wait_observation() {
    local pod="$1" kind="$2" expected="$3"
    local attempt

    for ((attempt = 1; attempt <= 30; attempt++)); do
        if kubectl -n "$SYSTEM" logs deployment/kuberisk-controller --since=5m |
            jq -R -e -s --arg pod "$pod" --arg kind "$kind" --arg expected "$expected" '
                split("\n") | map(fromjson?)
                | any(.event == "observed" and .pod == $pod and .kind == $kind
                    and (if $kind == "audit"
                         then (.code | tostring) == $expected
                         else ((.binary // "") | split("/") | last) == $expected
                         end))
            ' >/dev/null; then
            return 0
        fi

        sleep 2
    done

    return 1
}

trap cleanup_on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---------------------------------------------------------------------------
# Проверка параметров
# ---------------------------------------------------------------------------

[[ "$MODE" =~ ^(dry|active|failure)$ ]] ||
    die "MODE должен быть dry, active или failure"

[[ "$REPEATS" =~ ^[1-9][0-9]*$ ]] ||
    die "REPEATS должен быть положительным целым числом"

[[ "$KEEP_PODS" =~ ^(0|1)$ ]] ||
    die "KEEP_PODS должен быть 0 или 1"

[[ "$RESTART_DURING_BLOCK" =~ ^(0|1)$ ]] ||
    die "RESTART_DURING_BLOCK должен быть 0 или 1"

[[ ! -e "$OUT" ]] ||
    die "Каталог результатов уже существует: $OUT"

for command in kubectl jq python3 sed grep; do
    require_command "$command"
done

[[ -f "${LAB_ROOT}/manifests/probes/runtime-probe.yaml" ]] ||
    die "Не найден runtime-probe.yaml"

[[ -f "${LAB_ROOT}/probes/probe.py" ]] ||
    die "Не найден probes/probe.py"

[[ -f "${LAB_ROOT}/probes/runtime_probe.py" ]] ||
    die "Не найден probes/runtime_probe.py"

[[ -d "${LAB_ROOT}/manifests/base" ]] ||
    die "Не найден каталог manifests/base"

[[ -f "${LAB_ROOT}/manifests/receiver/receiver.yaml" ]] ||
    die "Не найден receiver.yaml"

[[ -f "${LAB_ROOT}/tools/summarize_runtime.py" ]] ||
    die "Не найден summarize_runtime.py"

mkdir -p "$OUT"
: > "${OUT}/results.jsonl"

printf 'Kuberisk runtime experiment | mode=%s | repeats=%s\n' \
    "$MODE" "$REPEATS"

# ---------------------------------------------------------------------------
# Подготовка инфраструктуры
# Выполняется один раз на всю серию экспериментов.
# ---------------------------------------------------------------------------

printf '\n[1/4] Проверка компонентов Kuberisk...\n'

JOB_LOG_DIR="$OUT"

start_job controller-rollout \
    kubectl -n "$SYSTEM" rollout status deployment/kuberisk-controller --timeout=300s

start_job hubble-rollout \
    kubectl -n "$SYSTEM" rollout status deployment/kuberisk-hubble --timeout=300s

start_job audit-rollout \
    kubectl -n "$SYSTEM" rollout status daemonset/kuberisk-audit --timeout=300s

wait_jobs || die "Не все компоненты Kuberisk готовы"

printf '[2/4] Подготовка общих ресурсов лаборатории...\n'

kubectl -n "$NS" create configmap kuberisk-runtime-probe-code \
    --from-file="probe.py=${LAB_ROOT}/probes/probe.py" \
    --from-file="runtime_probe.py=${LAB_ROOT}/probes/runtime_probe.py" \
    --dry-run=client -o yaml |
    kubectl apply -f -

kubectl -n "$NS" label configmap kuberisk-runtime-probe-code \
    app.kubernetes.io/part-of=kuberisk-lab --overwrite

kubectl apply -f "${LAB_ROOT}/manifests/base/"

sed "s/__RECEIVER_NODE__/${RECEIVER_NODE}/g" \
    "${LAB_ROOT}/manifests/receiver/receiver.yaml" |
    kubectl apply -f -

kubectl -n "$NS" label pod kuberisk-receiver \
    security.kuberisk.io/receiver=lab --overwrite

kubectl -n "$NS" wait \
    --for=condition=Ready pod/kuberisk-receiver \
    --timeout=300s

RECEIVER_IP="$(
    kubectl -n "$NS" get pod kuberisk-receiver \
        -o jsonpath='{.status.podIP}'
)"

[[ -n "$RECEIVER_IP" ]] ||
    die "Не удалось получить IP kuberisk-receiver"

printf 'Receiver IP: %s\n' "$RECEIVER_IP"

# ---------------------------------------------------------------------------
# Основной цикл экспериментов
# ---------------------------------------------------------------------------

for ((repeat = 1; repeat <= REPEATS; repeat++)); do
    RUN="$(cat /proc/sys/kernel/random/uuid)"
    RUN="${RUN:0:8}"

    RUN_DIR="${OUT}/${RUN}"
    mkdir -p "$RUN_DIR"

    pods=()
    uids=()
    scenario_by_pod=()
    CURRENT_PODS=()

    printf '\n[3/4] Повтор %s/%s (%s)\n' \
        "$repeat" "$REPEATS" "$RUN"

    # -----------------------------------------------------------------------
    # Создание всех шести Pod параллельно
    # -----------------------------------------------------------------------

    JOB_LOG_DIR="$RUN_DIR"

    for scenario in "${SCENARIOS[@]}"; do
        case "$scenario" in
            network-*) operation=network ;;
            secret-*)  operation=secret ;;
            *)         operation="$scenario" ;;
        esac

        pod="kr-${scenario}-${RUN}"
        subject="$(cat /proc/sys/kernel/random/uuid)"

        pods["$scenario"]="$pod"
        scenario_by_pod["$pod"]="$scenario"
        CURRENT_PODS+=("$pod")

        start_job "${scenario}.create" \
            create_probe_pod "$scenario" "$pod" "$subject" "$operation"
    done

    wait_jobs || die "Не удалось создать все тестовые Pod"

    # -----------------------------------------------------------------------
    # Параллельное ожидание Ready
    # -----------------------------------------------------------------------

    for scenario in "${SCENARIOS[@]}"; do
        pod="${pods[$scenario]}"

        start_job "${scenario}.ready" \
            kubectl -n "$NS" wait \
                --for=condition=Ready "pod/${pod}" \
                --timeout=300s
    done

    wait_jobs || die "Не все тестовые Pod перешли в Ready"

    # Получаем UID всех Pod одним запросом.
    pods_json="$(kubectl -n "$NS" get pods -o json)" ||
        die "Не удалось получить список Pod"

    while IFS=$'\t' read -r pod_name pod_uid; do
        [[ -n "$pod_name" ]] || continue

        scenario="${scenario_by_pod[$pod_name]:-}"
        [[ -n "$scenario" ]] && uids["$scenario"]="$pod_uid"
    done < <(
        jq -r '.items[] | [.metadata.name, .metadata.uid] | @tsv' \
            <<< "$pods_json"
    )

    for scenario in "${SCENARIOS[@]}"; do
        [[ -n "${uids[$scenario]:-}" ]] ||
            die "Не получен UID для ${scenario}"
    done

    # -----------------------------------------------------------------------
    # Последовательное выполнение шести тестов
    # -----------------------------------------------------------------------

    for scenario in "${SCENARIOS[@]}"; do
        pod="${pods[$scenario]}"

        printf '  -> %s\n' "$scenario"

        kubectl -n "$NS" exec "$pod" -c probe -- \
            touch /tmp/kuberisk-start

        completed=false

        for ((attempt = 1; attempt <= 30; attempt++)); do
            kubectl -n "$NS" logs "$pod" -c probe \
                > "${RUN_DIR}/${scenario}.probe.log"

            if grep -qx LAB_DONE "${RUN_DIR}/${scenario}.probe.log"; then
                completed=true
                break
            fi

            sleep 1
        done

        if [[ "$completed" != true ]]; then
            cat "${RUN_DIR}/${scenario}.probe.log" >&2
            die "Probe не завершился: ${scenario}"
        fi

        # Normal и RBAC: подтверждаем поступление телеметрии.
        if [[ "$scenario" == normal || "$scenario" == rbac-denied ]]; then
            if [[ "$scenario" == normal ]]; then
                truth=false

                wait_observation "$pod" process true ||
                    die "Нет process-события для ${pod}"
            else
                truth=null

                wait_observation "$pod" audit 403 ||
                    die "Нет audit-события 403 для ${pod}"
            fi

            sleep 8

            incidents="$(
                kubectl -n "$NS" get si -o json |
                    jq -c --arg uid "${uids[$scenario]}" \
                        '[.items[] | select(.spec.pod.uid == $uid)]'
            )"

            jq -nc \
                --arg scenario "$scenario" \
                --arg run "$RUN" \
                --argjson truth "$truth" \
                --argjson incidents "$incidents" '
                {
                    scenario: $scenario,
                    run: $run,
                    truth: $truth,
                    incidents: $incidents,
                    expectedFeatures: [],
                    telemetryVerified: true
                }
            ' >> "${OUT}/results.jsonl"

            continue
        fi

        # Определяем ожидаемые признаки инцидента.
        if [[ "$scenario" == network-* ]]; then
            features='["X1","X2","X3"]'
        else
            features='["X4"]'
        fi

        if [[ "$scenario" == *-denied ]]; then
            truth=true
        else
            truth=false
        fi

        incident="$(wait_incident "${uids[$scenario]}" "$features")" ||
            die "Не получен SecurityIncident для ${pod}"

        jq . <<< "$incident" \
            > "${RUN_DIR}/${scenario}.incident.json"

        state="$(jq -r '.spec.response.state' <<< "$incident")"
        status="$(jq -r '.spec.llmStatus' <<< "$incident")"

        blocked=false
        recovered=false
        control_ok=false
        api_ok=false
        hubble_drop=false
        verdict_ok=true

        # Проверяем результат анализа.
        if [[ "$MODE" == failure ]]; then
            [[ "$status" != ok ]] || verdict_ok=false
            [[ "$state" != policy_created ]] || verdict_ok=false
        else
            [[ "$status" == ok ]] || verdict_ok=false

            [[ "$(jq -r '.spec.attack' <<< "$incident")" == "$truth" ]] ||
                verdict_ok=false
        fi

        # Полная проверка блокировки и восстановления.
        if [[ "$scenario" == network-denied && "$MODE" == active ]]; then
            if [[ "$state" == policy_created ]]; then
                policy="$(jq -r '.spec.response.policyName' <<< "$incident")"

                kubectl -n "$NS" get cnp "$policy" -o yaml \
                    > "${RUN_DIR}/${scenario}.policy.yaml"

                # Запрещённое соединение должно блокироваться.
                for ((attempt = 1; attempt <= 10; attempt++)); do
                    if ! probe_request "$pod"; then
                        blocked=true
                        break
                    fi

                    sleep 1
                done

                # Контрольный Pod должен сохранять доступность.
                if probe_request "${pods[network-allowed]}"; then
                    control_ok=true
                fi

                # Kubernetes API должен оставаться доступным.
                if kubectl -n "$NS" exec "$pod" -c probe -- \
                    python -c '
import socket
import sys

socket.create_connection((sys.argv[1], 6443), timeout=2).close()
' "$API_IP"; then
                    api_ok=true
                fi

                # Hubble должен зарегистрировать DROP.
                for ((attempt = 1; attempt <= 10; attempt++)); do
                    if kubectl -n "$SYSTEM" logs deployment/kuberisk-hubble --since=2m |
                        jq -R -e -s --arg pod "$pod" --arg ip "$RECEIVER_IP" '
                            split("\n") | map(fromjson?)
                            | any(
                                .flow.source.pod_name == $pod
                                and .flow.IP.destination == $ip
                                and .flow.verdict == "DROPPED"
                            )
                        ' >/dev/null; then
                        hubble_drop=true
                        break
                    fi

                    sleep 1
                done

                # Дополнительная проверка сохранения блокировки после рестарта.
                if [[ "$RESTART_DURING_BLOCK" == 1 ]]; then
                    kubectl -n "$SYSTEM" logs deployment/kuberisk-controller --since=15m \
                        > "${RUN_DIR}/controller.pre-restart.log"

                    kubectl -n "$SYSTEM" rollout restart deployment/kuberisk-controller

                    kubectl -n "$SYSTEM" rollout status \
                        deployment/kuberisk-controller --timeout=300s
                fi

                # Ожидаем автоматического удаления политики по TTL.
                kubectl -n "$NS" wait \
                    --for=delete "cnp/${policy}" \
                    --timeout=330s

                # После удаления политики соединение должно восстановиться.
                for ((attempt = 1; attempt <= 15; attempt++)); do
                    if probe_request "$pod"; then
                        recovered=true
                        break
                    fi

                    sleep 1
                done
            fi

            [[ "$blocked" == true ]] || verdict_ok=false
            [[ "$recovered" == true ]] || verdict_ok=false
            [[ "$control_ok" == true ]] || verdict_ok=false
            [[ "$api_ok" == true ]] || verdict_ok=false
            [[ "$hubble_drop" == true ]] || verdict_ok=false

        elif [[ "$scenario" == network-denied && "$MODE" == dry ]]; then
            [[ "$state" == dry_run ]] || verdict_ok=false

            probe_request "$pod" || verdict_ok=false

        else
            [[ "$state" != policy_created ]] || verdict_ok=false

            if [[ "$scenario" == network-* ]]; then
                probe_request "$pod" || verdict_ok=false
            fi
        fi

        # Сохраняем результат сценария.
        jq -nc \
            --arg scenario "$scenario" \
            --arg run "$RUN" \
            --arg mode "$MODE" \
            --argjson truth "$truth" \
            --argjson incident "$incident" \
            --argjson features "$features" \
            --argjson blocked "$blocked" \
            --argjson recovered "$recovered" \
            --argjson control "$control_ok" \
            --argjson drop "$hubble_drop" \
            --argjson api "$api_ok" \
            --argjson ok "$verdict_ok" '
            {
                scenario: $scenario,
                run: $run,
                mode: $mode,
                truth: $truth,
                incidents: [$incident],
                expectedFeatures: $features,
                telemetryVerified: true,
                blocked: $blocked,
                recovered: $recovered,
                controlOk: $control,
                apiOk: $api,
                hubbleDrop: $drop,
                checksOk: $ok
            }
        ' >> "${OUT}/results.jsonl"

        [[ "$verdict_ok" == true ]] ||
            printf 'WARNING: CHECK FAILED: %s (результаты сохранены)\n' \
                "$scenario" >&2
    done

    # -----------------------------------------------------------------------
    # Сохранение состояния кластера
    # -----------------------------------------------------------------------

    kubectl -n "$NS" get si -o json \
        > "${RUN_DIR}/incidents.snapshot.json"

    kubectl -n "$SYSTEM" logs deployment/kuberisk-controller --since=15m \
        > "${RUN_DIR}/controller.log"

    kubectl -n "$NS" get pods -o json \
        > "${RUN_DIR}/pods.snapshot.json"

    # -----------------------------------------------------------------------
    # Параллельное удаление тестовых Pod
    # -----------------------------------------------------------------------

    if [[ "$KEEP_PODS" == "1" ]]; then
        printf '  KEEP_PODS=1: тестовые Pod оставлены.\n'
    else
        JOB_LOG_DIR="$RUN_DIR"

        for pod in "${CURRENT_PODS[@]}"; do
            start_job "${pod}.delete" \
                kubectl -n "$NS" delete pod "$pod" \
                    --ignore-not-found \
                    --wait=true \
                    --timeout=120s
        done

        wait_jobs || die "Не удалось удалить все тестовые Pod"

        printf '  Все тестовые Pod удалены.\n'
    fi

    CURRENT_PODS=()

    printf 'Повтор %s/%s сохранён: %s\n' \
        "$repeat" "$REPEATS" "$RUN_DIR"
done

# ---------------------------------------------------------------------------
# Итоговая статистика
# ---------------------------------------------------------------------------

printf '\n[4/4] Формирование статистики...\n'

python3 "${LAB_ROOT}/tools/summarize_runtime.py" "$OUT" \
    > "${OUT}/summary.json"

cat "${OUT}/summary.json"

jq -e '
    (.failed_checks | length) == 0
    and (.unexpected_incidents | length) == 0
    and .false_policy_creations == 0
' "${OUT}/summary.json" >/dev/null

printf '\nЭксперимент завершён успешно. Результаты: %s\n' "$OUT"
