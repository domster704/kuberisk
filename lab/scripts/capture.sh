#!/usr/bin/env bash

set -euo pipefail
umask 077

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -f "${LAB_ROOT}/config/lab.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "${LAB_ROOT}/config/lab.env"
    set +a
fi

OUT="${1:-${LAB_CAPTURE_OUTPUT:-/root/kuberisk-captures-v040}}"
NS="security-lab"
NODE="${LAB_PROBE_NODE:-k3s-worker1}"
RECEIVER_NODE="${LAB_RECEIVER_NODE:-k3s-worker2}"
API_IP="${LAB_API_IP:-192.168.69.161}"

ACTOR="system:serviceaccount:${NS}:kuberisk-probe"
AUDIT_LOG="${LAB_AUDIT_LOG:-/var/lib/rancher/k3s/server/logs/audit.log}"

if [[ "$(hostname -s)" != "k3s-cp1" ]]; then
    echo "Запусти скрипт на k3s-cp1"
    exit 1
fi

if [[ ! -r "$AUDIT_LOG" ]]; then
    echo "Журнал Kubernetes Audit недоступен: $AUDIT_LOG"
    exit 1
fi

command -v kubectl >/dev/null
command -v jq >/dev/null

if [[ -e "$OUT" ]]; then
    echo "Директория уже существует: $OUT"
    echo "Укажи новый путь, чтобы не перезаписывать эксперимент"
    exit 1
fi

mkdir -p "$OUT"
OUT="$(realpath "$OUT")"

echo "Проверка локального Kubernetes API..."

kubectl --server="https://${API_IP}:6443" \
    get --raw=/readyz >/dev/null

echo "Проверка источников телеметрии..."

TETRAGON_POD="$(
    kubectl -n kube-system get pods \
        -l app.kubernetes.io/name=tetragon \
        --field-selector="spec.nodeName=${NODE}" \
        -o jsonpath='{.items[0].metadata.name}'
)"

CILIUM_POD="$(
    kubectl -n kube-system get pods \
        -l k8s-app=cilium \
        --field-selector="spec.nodeName=${NODE}" \
        -o jsonpath='{.items[0].metadata.name}'
)"

RELAY_IP="$(
    kubectl -n kube-system get svc hubble-relay \
        -o jsonpath='{.spec.clusterIP}'
)"

test -n "$TETRAGON_POD"
test -n "$CILIUM_POD"
test -n "$RELAY_IP"

if [[ -n "${HUBBLE_SERVER:-}" ]]; then
    HUBBLE=(hubble --server "$HUBBLE_SERVER")
else
    HUBBLE=(
        kubectl -n kube-system
        exec "$CILIUM_POD"
        -c cilium-agent
        --
        hubble --server "${RELAY_IP}:80"
    )
fi

timeout 30s "${HUBBLE[@]}" status

echo "Создание лабораторного окружения..."

kubectl -n "$NS" create configmap kuberisk-probe-code \
    --from-file="probe.py=${LAB_ROOT}/probes/probe.py" \
    --dry-run=client -o yaml |
    kubectl apply -f -

kubectl -n "$NS" label configmap kuberisk-probe-code \
    app.kubernetes.io/part-of=kuberisk-lab \
    --overwrite

kubectl apply -f "${LAB_ROOT}/manifests/base/"

sed "s/__RECEIVER_NODE__/${RECEIVER_NODE}/g" \
    "${LAB_ROOT}/manifests/receiver/receiver.yaml" |
    kubectl apply -f -

kubectl -n "$NS" wait \
    --for=condition=Ready \
    pod/kuberisk-receiver \
    --timeout=300s

RECEIVER_IP="$(
    kubectl -n "$NS" get pod kuberisk-receiver \
        -o jsonpath='{.status.podIP}'
)"

test -n "$RECEIVER_IP"

run_experiment() {
    local scenario="$1"
    local mode="$2"

    local dir="${OUT}/${scenario}"

    mkdir -p "$dir"

    echo
    echo "======================================"
    echo "Эксперимент: ${scenario}"
    echo "======================================"

    local pod

    pod="$(
        sed \
            -e "s/__MODE__/${mode}/g" \
            -e "s/__RECEIVER_IP__/${RECEIVER_IP}/g" \
            -e "s/__API_IP__/${API_IP}/g" \
            <(sed \
                -e "s/__PROBE_NODE__/${NODE}/g" \
                "${LAB_ROOT}/manifests/probes/capture-probe.yaml") |
        kubectl create -f - \
            -o jsonpath='{.metadata.name}'
    )"

    echo "Создан Pod: $pod"

    kubectl -n "$NS" wait \
        --for=condition=Ready \
        "pod/${pod}" \
        --timeout=300s

    local pod_json
    local uid
    local pod_ip
    local image_id

    pod_json="$(
        kubectl -n "$NS" get pod "$pod" -o json
    )"

    uid="$(jq -r '.metadata.uid' <<< "$pod_json")"
    pod_ip="$(jq -r '.status.podIP' <<< "$pod_json")"

    image_id="$(
        jq -r '.status.containerStatuses[0].imageID' \
            <<< "$pod_json"
    )"

    local started
    local finished

    started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

    echo "Запуск лабораторной операции..."

    kubectl -n "$NS" exec "$pod" \
        -c probe \
        -- touch /tmp/kuberisk-start

    local completed=false

    for ((i = 0; i < 30; i++)); do
        kubectl -n "$NS" logs "$pod" \
            -c probe > "${dir}/probe.log"

        if grep -qx 'LAB_DONE' "${dir}/probe.log"; then
            completed=true
            break
        fi

        sleep 1
    done

    if [[ "$completed" != true ]]; then
        cat "${dir}/probe.log"
        echo "Лабораторная операция не завершилась"
        echo "Pod оставлен для диагностики: $pod"
        exit 1
    fi

    sleep 2

    finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

    jq -n \
        --arg scenario "$scenario" \
        --arg namespace "$NS" \
        --arg pod_name "$pod" \
        --arg pod_uid "$uid" \
        --arg pod_ip "$pod_ip" \
        --arg node_name "$NODE" \
        --arg actor "$ACTOR" \
        --arg api_ip "$API_IP" \
        --arg receiver_ip "$RECEIVER_IP" \
        --arg started_at "$started" \
        --arg finished_at "$finished" \
        --arg image_id "$image_id" \
        '{
            scenario: $scenario,
            namespace: $namespace,
            pod_name: $pod_name,
            pod_uid: $pod_uid,
            pod_ip: $pod_ip,
            node_name: $node_name,
            actor: $actor,
            api_ip: $api_ip,
            receiver_ip: $receiver_ip,
            started_at: $started_at,
            finished_at: $finished_at,
            image_id: $image_id
        }' > "${dir}/metadata.json"

    echo "Получение Hubble..."

    timeout 30s "${HUBBLE[@]}" observe \
        --from-pod "${NS}/${pod}" \
        --since "$started" \
        --until "$finished" \
        --output jsonpb \
        > "${dir}/hubble.jsonl"

    echo "Получение Tetragon..."

    kubectl -n kube-system logs "$TETRAGON_POD" \
        -c export-stdout \
        --since-time="$started" |
    jq -c --arg uid "$uid" '
        select(.process_exec.process.pod.uid == $uid) |
        {
            time,
            node_name,
            process_exec: {
                process: (
                    .process_exec.process |
                    {
                        exec_id,
                        binary,
                        parent_exec_id,
                        pod: {
                            uid: .pod.uid,
                            namespace: .pod.namespace,
                            name: .pod.name
                        }
                    }
                ),
                parent: (
                    .process_exec.parent // {} |
                    {exec_id, binary}
                )
            }
        }
    ' > "${dir}/tetragon.jsonl"

    echo "Получение Kubernetes Audit..."

    jq -c \
        --arg ns "$NS" \
        --arg actor "$ACTOR" \
        --arg uid "$uid" '
        select(
            .stage == "ResponseComplete"
            and .user.username == $actor
            and .objectRef.namespace == $ns
            and .objectRef.resource == "secrets"
        ) |
        select(
            (
                .user.extra[
                    "authentication.kubernetes.io/pod-uid"
                ] // []
            ) as $ids |
            (
                ($ids | length) == 0
                or ($ids | index($uid)) != null
            )
        ) |
        {
            auditID,
            level,
            stage,
            verb,
            stageTimestamp,
            objectRef,
            responseStatus,
            impersonatedUser,
            user: {
                username: .user.username,
                extra: {
                    "authentication.kubernetes.io/pod-uid":
                        .user.extra[
                            "authentication.kubernetes.io/pod-uid"
                        ],
                    "authentication.kubernetes.io/pod-name":
                        .user.extra[
                            "authentication.kubernetes.io/pod-name"
                        ]
                }
            }
        }
    ' "$AUDIT_LOG" > "${dir}/audit.jsonl"

    echo "Количество записей:"

    wc -l \
        "${dir}/tetragon.jsonl" \
        "${dir}/hubble.jsonl" \
        "${dir}/audit.jsonl"

    kubectl -n "$NS" delete pod "$pod" --wait=true

    echo "Эксперимент сохранён: $dir"
}

run_experiment "normal" "normal"

run_experiment "network-allowed" "network"
run_experiment "network-denied" "network"

run_experiment "secret-allowed" "secret"
run_experiment "secret-denied" "secret"

run_experiment "rbac-denied" "rbac-denied"

echo
echo "Все экспериментальные данные сохранены:"
echo "$OUT"