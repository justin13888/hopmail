{{/* Short enough for a Service's suffix, and for the hash that a StatefulSet adds in a label. */}}
{{- define "hopmail.name" -}}
{{- printf "%s-server" (.Release.Name | trunc 45 | trimSuffix "-") -}}
{{- end -}}

{{- define "hopmail.claim" -}}
{{- .Values.persistence.existingClaim | default (include "hopmail.name" .) -}}
{{- end -}}

{{- define "hopmail.selector" -}}
app.kubernetes.io/name: hopmail-server
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end -}}

{{- define "hopmail.labels" -}}
{{ include "hopmail.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "hopmail.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end -}}
