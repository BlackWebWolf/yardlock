{{- define "yardlock.fullname" -}}
{{- if .Values.fullnameOverride -}}{{ .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else -}}{{ $n := default .Chart.Name .Values.nameOverride }}{{ if contains $n .Release.Name }}{{ .Release.Name | trunc 63 | trimSuffix "-" }}{{ else }}{{ printf "%s-%s" .Release.Name $n | trunc 63 | trimSuffix "-" }}{{ end }}
{{- end -}}
{{- end -}}

{{- define "yardlock.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: yardlock
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* selector labels: call with (dict "ctx" . "component" "gateway") */}}
{{- define "yardlock.selector" -}}
app.kubernetes.io/name: yardlock
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* image ref: call with (dict "img" .Values.image.gateway "ctx" .); digest wins over tag */}}
{{- define "yardlock.image" -}}
{{- if .img.digest -}}{{ .img.repository }}@{{ .img.digest }}
{{- else -}}{{ .img.repository }}:{{ default .ctx.Chart.AppVersion .img.tag }}{{- end -}}
{{- end -}}

{{- define "yardlock.gatewaySA" -}}
{{- if .Values.gateway.serviceAccount.create }}{{ default (printf "%s-gateway" (include "yardlock.fullname" .)) .Values.gateway.serviceAccount.name }}{{ else }}{{ default "default" .Values.gateway.serviceAccount.name }}{{ end -}}
{{- end -}}

{{- define "yardlock.workerSA" -}}
{{- if .Values.worker.serviceAccount.create }}{{ default (printf "%s-worker" (include "yardlock.fullname" .)) .Values.worker.serviceAccount.name }}{{ else }}{{ default "default" .Values.worker.serviceAccount.name }}{{ end -}}
{{- end -}}

{{- define "yardlock.containerSecurityContext" -}}
allowPrivilegeEscalation: false
privileged: false
readOnlyRootFilesystem: true
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
capabilities:
  drop: ["ALL"]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "yardlock.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* env shared by every yardlock container that reads config */}}
{{- define "yardlock.commonEnv" -}}
- {name: YARDLOCK_LOG_LEVEL, value: {{ .Values.config.logLevel | quote }}}
- {name: YARDLOCK_LISTEN_ADDR, value: {{ printf ":%v" .Values.config.listenPort | quote }}}
- {name: YARDLOCK_METRICS_ADDR, value: {{ printf ":%v" .Values.config.metricsPort | quote }}}
- {name: YARDLOCK_REQUEST_TIMEOUT, value: {{ .Values.config.requestTimeout | quote }}}
- {name: YARDLOCK_SHUTDOWN_TIMEOUT, value: {{ .Values.config.shutdownTimeout | quote }}}
- {name: YARDLOCK_S3_REGION, value: {{ .Values.config.s3.region | quote }}}
{{- with .Values.config.s3.endpoint }}
- {name: YARDLOCK_S3_ENDPOINT, value: {{ . | quote }}}
{{- end }}
{{- end -}}
