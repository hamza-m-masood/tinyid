{{- define "goidc.fullname" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "goidc.labels" -}}
app.kubernetes.io/name: goidc
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
