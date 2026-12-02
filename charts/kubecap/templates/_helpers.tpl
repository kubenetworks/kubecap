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
{{- define "kubecap.agentLabels" -}}
app.kubernetes.io/name: {{ include "kubecap.agentName" . }}
app.kubernetes.io/component: agent
app.kubernetes.io/part-of: kubecap
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
