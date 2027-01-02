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

# What would put two stores on one volume, or a key in the values, doesn't render.
chart=charts/hopmail-server
for wrong in replicas=2 replicaCount=2 secrets.rootKey= persistence.enabled=false; do
  if helm template ci "$chart" -f "$chart/ci/server-values.yaml" --set "$wrong" >/dev/null 2>&1; then
    echo "chart: $chart takes $wrong" >&2
    exit 1
  fi
done

echo "chart: $chart/examples/flux.yaml"
validate <"$chart/examples/flux.yaml"
