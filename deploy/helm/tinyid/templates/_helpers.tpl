{{- define "tinyid.fullname" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tinyid.labels" -}}
app.kubernetes.io/name: tinyid
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
