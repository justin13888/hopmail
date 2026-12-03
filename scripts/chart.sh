#!/usr/bin/env bash
# Lints both Helm charts and validates what they render against the Kubernetes schemas (and the
# Prometheus Operator's, from the CRDs catalog).
set -euo pipefail
cd "$(dirname "$0")/.."

for role in relay drain; do
  chart=charts/hopmail-$role
  values=$chart/ci/$role-values.yaml
  helm lint --strict "$chart" -f "$values"
  echo "chart: rendering $chart with $values"
  helm template ci "$chart" -f "$values" --kube-version 1.29.0 |
    kubeconform -strict -summary -kubernetes-version 1.29.0 \
      -schema-location default \
      -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
done
