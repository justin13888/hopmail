#!/usr/bin/env bash
# Lints the Helm charts and validates what they render, and the example for Flux, against the
# Kubernetes schemas (and the Prometheus Operator's and Flux's, from the CRDs catalog).
set -euo pipefail
cd "$(dirname "$0")/.."

validate() {
  kubeconform -strict -summary -kubernetes-version 1.29.0 \
    -schema-location default \
    -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
}

for role in relay drain server; do
  chart=charts/hopmail-$role
  values=$chart/ci/$role-values.yaml
  helm lint --strict "$chart" -f "$values"
  echo "chart: rendering $chart with $values"
  helm template ci "$chart" -f "$values" --kube-version 1.29.0 | validate
done

chart=charts/hopmail-server
server() {
  helm template ci "$chart" -f "$chart/ci/server-values.yaml" --kube-version 1.29.0 "$@"
}
fail() {
  echo "chart: $chart $1" >&2
  exit 1
}

# What would put two stores on one volume, or a key in the values, doesn't render.
key=HOPROOT1-AAAA-BBBB-CCCC-DDDD
for wrong in replicas=2 replicaCount=2 persistence.enabled=false secrets.rootKey= \
  "secrets.rootKey=$key" "secrets.tls=$key" "secrets.serviceCa=$key"; do
  if server --set "$wrong" >/dev/null 2>&1; then
    fail "takes $wrong"
  fi
done

# Uninstalling leaves the mail, and a pod that was never ready is replaced all the same.
all=$(server)
claim=$(server -s templates/claim.yaml)
grep -qx '    helm.sh/resource-policy: keep' <<<"$claim" || fail "doesn't keep its claim"
grep -qx '  podManagementPolicy: Parallel' <<<"$all" || fail "isn't podManagementPolicy: Parallel"

# With a claim that's there already, the chart makes none and mounts that one.
all=$(server --set persistence.existingClaim=there)
if grep -qx 'kind: PersistentVolumeClaim' <<<"$all"; then fail "makes a claim beside existingClaim"; fi
grep -qx ' *claimName: there' <<<"$all" || fail "doesn't mount existingClaim"

# A front end whose port is null is in no Service, policy or pod.
for role in imap jmap lmtp; do
  all=$(server --set "ports.$role=null")
  validate <<<"$all" >/dev/null || fail "renders something invalid without $role"
  if grep -Ex " *(- )?(name|port|targetPort): $role" <<<"$all"; then fail "still has the port of $role"; fi
done

# The pods that take a backup and restore one.
for pod in files restore; do
  echo "chart: $chart/examples/$pod.yaml"
  validate <"$chart/examples/$pod.yaml"
done

# The example for Flux: its manifests, then its values, which Flux's schema doesn't look into. They're
# the last key of the last document.
flux=$chart/examples/flux.yaml
echo "chart: $flux"
validate <"$flux"
sed '1,/^  values:$/d; s/^    //' "$flux" | helm template hopmail "$chart" -n mail --kube-version 1.29.0 -f - | validate
