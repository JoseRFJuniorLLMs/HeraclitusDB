{{- define "heraclitus.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "heraclitus.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "heraclitus.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "heraclitus.labels" -}}
app.kubernetes.io/name: {{ include "heraclitus.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "heraclitus.selectorLabels" -}}
app.kubernetes.io/name: {{ include "heraclitus.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Os nomes por que o Service e cada réplica respondem, para o certificado. */}}
{{- define "heraclitus.tlsNames" -}}
{{- $n := include "heraclitus.fullname" . -}}
{{- $ns := .Release.Namespace -}}
{{- $nomes := list $n (printf "%s.%s" $n $ns) (printf "%s.%s.svc" $n $ns) (printf "%s.%s.svc.cluster.local" $n $ns) (printf "*.%s-headless.%s.svc.cluster.local" $n $ns) -}}
{{- join "," (concat $nomes .Values.tls.extraNames) -}}
{{- end }}
