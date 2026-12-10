# Сборка и интеграция в K3s через GitOps

## Версии

После этого рефакторинга используется версия `0.5.1`:

- `pyproject.toml`: `0.5.1`;
- `charts/kuberisk/Chart.yaml`: `version` и `appVersion` `0.5.1`;
- `charts/kuberisk/values.yaml`: image tag `0.5.1`.

GitOps values — отдельный репозиторий. Его нужно обновить отдельно.

## 1. Проверка на Windows

```powershell
uv lock
uv sync
uv run ruff format .
uv run ruff check .
uv run pytest -q
```

Проверь, что `.env` не попал в Git:

```powershell
git status --short
```

Закоммить и отправь изменения в ветку `master` репозитория KubeRisk:

```powershell
git status --short
git add -A
git commit -m "refactor: reorganize KubeRisk 0.5.1"
git push origin master
```

Для настроенного SSH alias пользователя remote должен иметь вид:

```text
git@kuberisk.github.com:domster704/kuberisk.git
```

## 2. Обновление исходников на cp1

На `k3s-cp1`:

```bash
cd /root/kuberisk
git pull --ff-only
```

Проверить chart:

```bash
helm lint charts/kuberisk --namespace security-system
helm template kuberisk charts/kuberisk \
  --namespace security-system \
  --set response.enabled=false \
  > /root/kuberisk-rendered-dry.yaml
```

## 3. Сборка образа на Windows

В PowerShell из корня репозитория:

```powershell
docker build --platform linux/amd64 -t kuberisk:0.5.1 .
docker save -o .\kuberisk-0.5.1.tar kuberisk:0.5.1
```

Передай архив на control-plane узел (замени IP на адрес своего `k3s-cp1`):

```powershell
scp .\kuberisk-0.5.1.tar root@192.168.69.161:/root/
```

## 4. Импорт образа на все узлы K3s

Выполняется на `k3s-cp1`. При `image.pullPolicy: Never` образ должен находиться в containerd каждого узла, на котором
может быть запущен Pod.

```bash
set -eu

IMAGE_TAR=/root/kuberisk-0.5.1.tar
NODES=$(kubectl get nodes -o jsonpath='{range .items[*]}{.status.addresses[?(@.type=="InternalIP")].address}{"\n"}{end}')
LOCAL_IP=$(kubectl get node "$(hostname -s)" \
  -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')

for ip in $NODES; do
    echo "========== $ip =========="

    if [ "$ip" = "$LOCAL_IP" ]; then
        k3s ctr images import "$IMAGE_TAR"
    else
        scp "$IMAGE_TAR" root@"$ip":/root/kuberisk-0.5.1.tar
        ssh root@"$ip" \
          'k3s ctr images import /root/kuberisk-0.5.1.tar && rm -f /root/kuberisk-0.5.1.tar'
    fi
done

rm -f "$IMAGE_TAR"
```

Убедись, что импорт завершился на каждом узле без ошибки.

## 5. Обновление GitOps values

В репозитории GitOps измени файл:

```text
clusters/homelab/infrastructure/security/kuberisk/values.yaml
```

Поменяй только image tag:

```yaml
image:
  repository: kuberisk
  tag: "0.5.1"
  pullPolicy: Never
```

На сервере:

```bash
cd /root/gitops
git add clusters/homelab/infrastructure/security/kuberisk/values.yaml
git commit -m "chore(kuberisk): update image to 0.5.1"
git push origin main
```

ArgoCD Application `kuberisk` отслеживает ветку `main`. Не добавляй API-ключ в values: он должен оставаться в Kubernetes
Secret `kuberisk-llm`.

## 6. Проверка ArgoCD и rollout

На cp1:

```bash
kubectl -n argocd get application kuberisk

kubectl -n security-system rollout status deployment/kuberisk-controller
kubectl -n security-system rollout status deployment/kuberisk-hubble
kubectl -n security-system rollout status daemonset/kuberisk-audit

kubectl -n security-system get pods -o wide
```

Проверь используемый образ:

```bash
kubectl -n security-system get deployment kuberisk-controller \
  -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'

kubectl -n security-system get daemonset kuberisk-audit \
  -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'
```

Проверь RBAC:

```bash
SA=system:serviceaccount:security-system:kuberisk-controller

kubectl auth can-i get pods --as="$SA" -n security-lab
kubectl auth can-i create securityincidents.security.kuberisk.io --as="$SA" -n security-lab
kubectl auth can-i create ciliumnetworkpolicies.cilium.io --as="$SA" -n security-lab
```

Последняя команда должна возвращать `no` при `response.enabled: false` и `yes` при `response.enabled: true`.

## 7. Повторный прогон

После rollout сначала запусти dry-run, затем active и restart-during-block эксперименты. Используй новые директории для
результатов. Команды и критерии описаны в [experiments.md](experiments.md).

## Важно

- Не запускай `helm upgrade` вручную поверх ArgoCD: источником истины остаётся GitOps.
- Не меняй Cilium, Tetragon и Hubble только ради обновления KubeRisk.
- Не меняй `response.enabled` на `true`, пока не проверены образ, конфигурация, RBAC и dry-run.
- Если сборка выполняется не на cp1, передавай архив на cp1 и импортируй его в containerd всех узлов.
