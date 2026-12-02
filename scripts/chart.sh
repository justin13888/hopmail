#!/usr/bin/env bash
# Lints the Helm chart and validates what it renders, for both roles, against the Kubernetes
# schemas (and the Prometheus Operator's, from the CRDs catalog).
set -euo pipefail
cd "$(dirname "$0")/.."

chart=charts/hopmail
helm lint --strict "$chart" -f "$chart/ci/queue-values.yaml"
helm lint --strict "$chart" -f "$chart/ci/drain-values.yaml"
for values in "$chart"/ci/*-values.yaml; do
  echo "chart: rendering with $values"
  helm template ci "$chart" -f "$values" --kube-version 1.29.0 |
    kubeconform -strict -summary -kubernetes-version 1.29.0 \
      -schema-location default \
      -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
done
