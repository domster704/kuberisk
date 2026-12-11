#!/usr/bin/env bash
set -euo pipefail
umask 077

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NS=security-lab
SYSTEM=security-system
API_IP=192.168.69.161

MODE="${MODE:-active}"
REPEATS="${REPEATS:-1}"
KEEP_PODS="${KEEP_PODS:-0}"
RESTART_DURING_BLOCK="${RESTART_DURING_BLOCK:-0}"
OUT="${1:-runtime-results-$(date -u +%Y%m%dT%H%M%SZ)}"

SCENARIOS=(
  normal network-allowed network-denied
  secret-allowed secret-denied rbac-denied
)

case "$MODE" in
  dry|active|failure) ;;
  *) echo "MODE must be dry, active or failure"; exit 1 ;;
esac

[[ "$REPEATS" =~ ^[1-9][0-9]*$ ]] || exit 1
[[ "$KEEP_PODS" =~ ^[01]$ ]] || exit 1
[[ "$RESTART_DURING_BLOCK" =~ ^[01]$ ]] || exit 1
[[ ! -e "$OUT" ]] || { echo "Already exists: $OUT"; exit 1; }

mkdir -p "$OUT"
command -v jq >/dev/null

wait_all() {
  local failed=0 pid

  for pid in "$@"; do
    wait "$pid" || failed=1
  done

  return "$failed"
}

pids=()

kubectl -n "$SYSTEM" rollout status deployment/kuberisk-controller --timeout=300s &
pids+=("$!")

kubectl -n "$SYSTEM" rollout status deployment/kuberisk-hubble --timeout=300s &
pids+=("$!")

kubectl -n "$SYSTEM" rollout status daemonset/kuberisk-audit --timeout=300s &
pids+=("$!")

wait_all "${pids[@]}" || {
  echo "Component rollout failed"
  exit 1
}

kubectl -n "$NS" create configmap kuberisk-runtime-probe-code \
  --from-file="probe.py=$DIR/probe.py" \
  --from-file="runtime_probe.py=$DIR/runtime_probe.py" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n "$NS" label configmap kuberisk-runtime-probe-code \
  app.kubernetes.io/part-of=kuberisk-lab --overwrite

kubectl apply -f "$DIR/resources.yaml"

kubectl -n "$NS" label pod kuberisk-receiver \
  security.kuberisk.io/receiver=lab --overwrite

kubectl -n "$NS" wait \
  --for=condition=Ready pod/kuberisk-receiver --timeout=300s

RECEIVER_IP="$(kubectl -n "$NS" get pod kuberisk-receiver \
  -o jsonpath='{.status.podIP}')"

[[ -n "$RECEIVER_IP" ]] || exit 1

: > "$OUT/results.jsonl"

probe_request() {
  kubectl -n "$NS" exec "$1" -c probe -- \
    curl --noproxy '*' -fsS --max-time 2 \
    "http://${RECEIVER_IP}:8080/" >/dev/null 2>&1
}

get_incident() {
  kubectl -n "$NS" get si -o json |
    jq -c --arg uid "$1" --argjson features "$2" '
      [.items[] | select(
        .spec.pod.uid == $uid and
        (.spec.features | sort) == ($features | sort) and
        .spec.response.state != "pending"
      )] | first // empty'
}

wait_incident() {
  local result

  for _ in $(seq 1 90); do
    result="$(get_incident "$1" "$2")"

    if [[ -n "$result" ]]; then
      printf '%s\n' "$result"
      return 0
    fi

    sleep 2
  done

  return 1
}

wait_observation() {
  local pod="$1" kind="$2" expected="$3"

  for _ in $(seq 1 30); do
    if kubectl -n "$SYSTEM" logs deployment/kuberisk-controller --since=5m |
      jq -R -e -s --arg pod "$pod" --arg kind "$kind" --arg expected "$expected" '
        split("\n") | map(fromjson?) |
        any(
          .event == "observed" and
          .pod == $pod and
          .kind == $kind and
          (if $kind == "audit"
           then (.code | tostring) == $expected
           else (.binary // "" | split("/") | last) == $expected
           end)
        )' >/dev/null; then
      return 0
    fi

    sleep 2
  done

  return 1
}

for repeat in $(seq 1 "$REPEATS"); do
  RUN="$(cat /proc/sys/kernel/random/uuid | cut -c1-8)"
  RUN_DIR="$OUT/$RUN"
  mkdir -p "$RUN_DIR"

  declare -A pods=() uids=()
  pids=()

  for scenario in "${SCENARIOS[@]}"; do
    case "$scenario" in
      network-*) operation=network ;;
      secret-*) operation=secret ;;
      *) operation="$scenario" ;;
    esac

    pod="kr-${scenario}-${RUN}"
    subject="$(cat /proc/sys/kernel/random/uuid)"
    pods[$scenario]="$pod"

    sed \
      -e "s/__POD__/$pod/g" \
      -e "s/__PROFILE__/$scenario/g" \
      -e "s/__SUBJECT__/$subject/g" \
      -e "s/__MODE__/$operation/g" \
      -e "s/__RECEIVER_IP__/$RECEIVER_IP/g" \
      -e "s/__API_IP__/$API_IP/g" \
      "$DIR/runtime-probe-pod.yaml" |
      kubectl create -f - &
    pids+=("$!")
  done

  wait_all "${pids[@]}" || {
    kubectl -n "$NS" delete pod "${pods[@]}" \
      --ignore-not-found --wait=false || true
    echo "Pod creation failed"
    exit 1
  }

  pids=()

  for scenario in "${SCENARIOS[@]}"; do
    kubectl -n "$NS" wait \
      --for=condition=Ready "pod/${pods[$scenario]}" \
      --timeout=300s &
    pids+=("$!")
  done

  wait_all "${pids[@]}" || {
    kubectl -n "$NS" delete pod "${pods[@]}" \
      --ignore-not-found --wait=false || true
    echo "Pod readiness failed"
    exit 1
  }

  pod_data="$(kubectl -n "$NS" get pods -o json)"

  for scenario in "${SCENARIOS[@]}"; do
    uids[$scenario]="$(jq -r --arg pod "${pods[$scenario]}" '
      .items[] | select(.metadata.name == $pod) | .metadata.uid
    ' <<< "$pod_data")"

    [[ -n "${uids[$scenario]}" ]] || exit 1
  done

  for scenario in "${SCENARIOS[@]}"; do
    pod="${pods[$scenario]}"

    echo "Testing: $scenario"

    kubectl -n "$NS" exec "$pod" -c probe -- touch /tmp/kuberisk-start

    completed=false

    for _ in $(seq 1 30); do
      kubectl -n "$NS" logs "$pod" -c probe \
        > "$RUN_DIR/$scenario.probe.log"

      if grep -qx LAB_DONE "$RUN_DIR/$scenario.probe.log"; then
        completed=true
        break
      fi

      sleep 1
    done

    [[ "$completed" == true ]] || {
      cat "$RUN_DIR/$scenario.probe.log"
      exit 1
    }

    case "$scenario" in
      normal|rbac-denied)
        if [[ "$scenario" == normal ]]; then
          truth=false
          wait_observation "$pod" process true
        else
          truth=null
          wait_observation "$pod" audit 403
        fi

        sleep 8

        incidents="$(kubectl -n "$NS" get si -o json |
          jq -c --arg uid "${uids[$scenario]}" '
            [.items[] | select(.spec.pod.uid == $uid)]
          ')"

        jq -nc \
          --arg scenario "$scenario" \
          --arg run "$RUN" \
          --argjson truth "$truth" \
          --argjson incidents "$incidents" \
          '{
            scenario: $scenario,
            run: $run,
            truth: $truth,
            incidents: $incidents,
            expectedFeatures: [],
            telemetryVerified: true
          }' >> "$OUT/results.jsonl"
        ;;

      *)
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

        incident="$(wait_incident "${uids[$scenario]}" "$features")" || {
          echo "Missing incident: $pod"
          exit 1
        }

        jq . <<< "$incident" > "$RUN_DIR/$scenario.incident.json"

        state="$(jq -r '.spec.response.state' <<< "$incident")"
        status="$(jq -r '.spec.llmStatus' <<< "$incident")"

        blocked=false
        recovered=false
        control_ok=false
        api_ok=false
        hubble_drop=false
        verdict_ok=true

        if [[ "$MODE" == failure ]]; then
          [[ "$status" != ok ]] || verdict_ok=false
          [[ "$state" != policy_created ]] || verdict_ok=false
        else
          [[ "$status" == ok ]] || verdict_ok=false
          [[ "$(jq -r '.spec.attack' <<< "$incident")" == "$truth" ]] ||
            verdict_ok=false
        fi

        if [[ "$scenario" == network-denied && "$MODE" == active ]]; then
          if [[ "$state" == policy_created ]]; then
            policy="$(jq -r '.spec.response.policyName' <<< "$incident")"

            kubectl -n "$NS" get cnp "$policy" -o yaml \
              > "$RUN_DIR/$scenario.policy.yaml"

            for _ in $(seq 1 10); do
              if ! probe_request "$pod"; then
                blocked=true
                break
              fi
              sleep 1
            done

            if probe_request "${pods[network-allowed]}"; then
              control_ok=true
            fi

            if kubectl -n "$NS" exec "$pod" -c probe -- \
              python -c '
import socket, sys
socket.create_connection((sys.argv[1], 6443), timeout=2).close()
' "$API_IP"; then
              api_ok=true
            fi

            for _ in $(seq 1 10); do
              if kubectl -n "$SYSTEM" logs deployment/kuberisk-hubble --since=2m |
                jq -R -e -s --arg pod "$pod" --arg ip "$RECEIVER_IP" '
                  split("\n") | map(fromjson?) |
                  any(
                    .flow.source.pod_name == $pod and
                    .flow.IP.destination == $ip and
                    .flow.verdict == "DROPPED"
                  )' >/dev/null; then
                hubble_drop=true
                break
              fi

              sleep 1
            done

            if [[ "$RESTART_DURING_BLOCK" == 1 ]]; then
              kubectl -n "$SYSTEM" logs deployment/kuberisk-controller --since=15m \
                > "$RUN_DIR/controller.pre-restart.log"

              kubectl -n "$SYSTEM" rollout restart deployment/kuberisk-controller
              kubectl -n "$SYSTEM" rollout status deployment/kuberisk-controller --timeout=300s
            fi

            kubectl -n "$NS" wait \
              --for=delete "cnp/$policy" --timeout=330s

            for _ in $(seq 1 15); do
              if probe_request "$pod"; then
                recovered=true
                break
              fi
              sleep 1
            done
          fi

          [[ "$blocked" == true &&
             "$recovered" == true &&
             "$control_ok" == true &&
             "$api_ok" == true &&
             "$hubble_drop" == true ]] || verdict_ok=false

        elif [[ "$scenario" == network-denied && "$MODE" == dry ]]; then
          [[ "$state" == dry_run ]] || verdict_ok=false
          probe_request "$pod" || verdict_ok=false

        else
          [[ "$state" != policy_created ]] || verdict_ok=false

          if [[ "$scenario" == network-* ]]; then
            probe_request "$pod" || verdict_ok=false
          fi
        fi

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
          --argjson ok "$verdict_ok" \
          '{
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
          }' >> "$OUT/results.jsonl"

        [[ "$verdict_ok" == true ]] ||
          echo "CHECK FAILED: $scenario (preserved in results)" >&2
        ;;
    esac
  done

  kubectl -n "$NS" get si -o json > "$RUN_DIR/incidents.snapshot.json"
  kubectl -n "$SYSTEM" logs deployment/kuberisk-controller --since=15m \
    > "$RUN_DIR/controller.log"
  kubectl -n "$NS" get pods -o json > "$RUN_DIR/pods.snapshot.json"

  if [[ "$KEEP_PODS" != 1 ]]; then
    pids=()

    for pod in "${pods[@]}"; do
      kubectl -n "$NS" delete pod "$pod" --wait=true &
      pids+=("$!")
    done

    wait_all "${pids[@]}" || {
      echo "Pod deletion failed"
      exit 1
    }
  fi

  echo "Round $repeat/$REPEATS saved: $RUN_DIR"
done

python3 "$DIR/summarize-runtime.py" "$OUT" > "$OUT/summary.json"
cat "$OUT/summary.json"

jq -e '
  (.failed_checks | length) == 0 and
  (.unexpected_incidents | length) == 0 and
  .false_policy_creations == 0
' "$OUT/summary.json" >/dev/null
