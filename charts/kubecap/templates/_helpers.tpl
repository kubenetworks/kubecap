{{- define "kubecap.serverName" -}}
{{ .Release.Name }}-server
{{- end -}}
{{- define "kubecap.agentName" -}}
{{ .Release.Name }}-agent
{{- end -}}
{{- define "kubecap.tlsSecretName" -}}
{{ .Release.Name }}-mtls
{{- end -}}
{{- define "kubecap.clickhouseName" -}}
{{ .Release.Name }}-clickhouse
{{- end -}}
{{- define "kubecap.serverLabels" -}}
app.kubernetes.io/name: {{ include "kubecap.serverName" . }}
app.kubernetes.io/component: server
app.kubernetes.io/part-of: kubecap
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "kubecap.releaseVersion" -}}
{{- $version := default .Chart.AppVersion .Values.releaseVersion | trim -}}
{{- if or (empty $version) (eq $version "dev") }}{{ fail "releaseVersion must be a non-dev release identity; omit it to use Chart.appVersion" }}{{ end -}}
{{ $version }}
{{- end -}}
{{- define "kubecap.agentLabels" -}}
app.kubernetes.io/name: {{ include "kubecap.agentName" . }}
app.kubernetes.io/component: agent
app.kubernetes.io/part-of: kubecap
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
