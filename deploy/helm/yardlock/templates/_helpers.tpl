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

{{/* image ref: call with (dict "img" .Values.image.gateway "ctx" .); digest wins over tag; release tags carry a v */}}
{{- define "yardlock.image" -}}
{{- if .img.digest -}}{{ .img.repository }}@{{ .img.digest }}
{{- else -}}{{ .img.repository }}:{{ default (printf "v%s" (trimPrefix "v" .ctx.Chart.AppVersion)) .img.tag }}{{- end -}}
{{- end -}}

{{- define "yardlock.gatewaySA" -}}
{{- if .Values.gateway.serviceAccount.create }}{{ default (printf "%s-gateway" (include "yardlock.fullname" .)) .Values.gateway.serviceAccount.name }}{{ else }}{{ default "default" .Values.gateway.serviceAccount.name }}{{ end -}}
{{- end -}}

{{- define "yardlock.workerSA" -}}
{{- if .Values.worker.serviceAccount.create }}{{ default (printf "%s-worker" (include "yardlock.fullname" .)) .Values.worker.serviceAccount.name }}{{ else }}{{ default "default" .Values.worker.serviceAccount.name }}{{ end -}}
{{- end -}}

{{- define "yardlock.auditAnchorSA" -}}
{{- if .Values.auditAnchor.serviceAccount.create }}{{ default (printf "%s-audit-anchor" (include "yardlock.fullname" .)) .Values.auditAnchor.serviceAccount.name }}{{ else }}{{ default "default" .Values.auditAnchor.serviceAccount.name }}{{ end -}}
{{- end -}}

{{/* secretKeyRef env entry: call with (dict "env" "<variable>" "ref" .Values.secrets.<name>) */}}
{{- define "yardlock.secretEnv" -}}
- name: {{ .env }}
  valueFrom: {secretKeyRef: {name: {{ .ref.name }}, key: {{ .ref.key }}}}
{{- end -}}

{{/* Fails rendering when two DB roles share a Secret key: the scan role must never get another
     role's DSN, and the owner DSN stays out of the runtime pods (docs/security/review-2026-12.md). */}}
{{- define "yardlock.validateDatabaseSecrets" -}}
{{- $s := .Values.secrets -}}
{{- $refs := dict "migrateDatabaseDsn" $s.migrateDatabaseDsn "databaseDsn" $s.databaseDsn "jobsDatabaseDsn" $s.jobsDatabaseDsn "scanDatabaseDsn" $s.scanDatabaseDsn "auditDatabaseDsn" $s.auditDatabaseDsn -}}
{{- $seen := dict -}}
{{- range $k := keys $refs | sortAlpha -}}
{{- $r := get $refs $k -}}
{{- $id := printf "%s/%s" $r.name $r.key -}}
{{- if hasKey $seen $id -}}
{{- fail (printf "secrets.%s and secrets.%s both point at %s: every database role needs its own DSN Secret" (get $seen $id) $k $id) -}}
{{- end -}}
{{- $_ := set $seen $id $k -}}
{{- end -}}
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

{{/* pod annotations of gateway/jobs: call with (dict "ctx" . "extra" .Values.<component>.podAnnotations) */}}
{{- define "yardlock.appPodAnnotations" -}}
{{- $a := deepCopy (.extra | default dict) -}}
{{- with .ctx.Values.config.feeds }}{{ $_ := set $a "checksum/feeds" (toYaml . | sha256sum) }}{{ end -}}
{{- with .ctx.Values.config.scan.checks }}{{ $_ := set $a "checksum/checks" (toYaml . | sha256sum) }}{{ end -}}
{{- with $a }}
annotations: {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* env shared by every yardlock container that reads config */}}
{{- define "yardlock.commonEnv" -}}
- {name: YARDLOCK_LOG_LEVEL, value: {{ .Values.config.logLevel | quote }}}
- {name: YARDLOCK_LISTEN_ADDR, value: {{ printf ":%v" .Values.config.listenPort | quote }}}
- {name: YARDLOCK_METRICS_ADDR, value: {{ printf ":%v" .Values.config.metricsPort | quote }}}
- {name: YARDLOCK_REQUEST_TIMEOUT, value: {{ .Values.config.requestTimeout | quote }}}
- {name: YARDLOCK_SHUTDOWN_TIMEOUT, value: {{ .Values.config.shutdownTimeout | quote }}}
- {name: YARDLOCK_BLOB_BACKEND, value: {{ .Values.config.blobBackend | quote }}}
- {name: YARDLOCK_BLOB_DOWNLOADS, value: {{ .Values.config.blobDownloads | quote }}}
- {name: YARDLOCK_S3_BUCKET, value: {{ .Values.config.s3.bucket | quote }}}
- {name: YARDLOCK_S3_REGION, value: {{ .Values.config.s3.region | quote }}}
{{- with .Values.config.s3.endpoint }}
- {name: YARDLOCK_S3_ENDPOINT, value: {{ . | quote }}}
{{- end }}
{{- with .Values.config.s3.pathStyle | toString }}
- {name: YARDLOCK_S3_PATH_STYLE, value: {{ . | quote }}}
{{- end }}
- {name: YARDLOCK_FORMATS, value: {{ join "," .Values.config.formats | quote }}}
{{- end -}}

{{/* OpenTelemetry export (telemetry.otlp); nothing when no endpoint is configured */}}
{{- define "yardlock.telemetryEnv" -}}
{{- $o := .Values.telemetry.otlp -}}
{{- if $o.useHostIP }}
- name: HOST_IP
  valueFrom: {fieldRef: {fieldPath: status.hostIP}}
- {name: OTEL_EXPORTER_OTLP_ENDPOINT, value: {{ printf "http://$(HOST_IP):%v" $o.port | quote }}}
{{- else if $o.endpoint }}
- {name: OTEL_EXPORTER_OTLP_ENDPOINT, value: {{ $o.endpoint | quote }}}
{{- end }}
{{- if or $o.useHostIP $o.endpoint }}
- {name: OTEL_METRIC_EXPORT_INTERVAL, value: {{ $o.exportInterval | quote }}}
{{- with $o.metricsTemporality }}
- {name: OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE, value: {{ . | quote }}}
{{- end }}
{{- if not $o.traces }}
- {name: OTEL_TRACES_EXPORTER, value: none}
{{- end }}
{{- if $o.headersSecret.name }}
{{ include "yardlock.secretEnv" (dict "env" "OTEL_EXPORTER_OTLP_HEADERS" "ref" $o.headersSecret) }}
{{- end }}
{{- end }}
{{- with .Values.telemetry.resourceAttributes }}
- {name: OTEL_RESOURCE_ATTRIBUTES, value: {{ . | quote }}}
{{- end }}
{{- end -}}

{{/* NetworkPolicy egress rule to the OTLP endpoint (networkPolicy.otlp), as list items under egress: */}}
{{- define "yardlock.otlpEgress" -}}
{{- $o := .Values.telemetry.otlp -}}
{{- $np := .Values.networkPolicy.otlp -}}
{{- if and (or $o.endpoint $o.useHostIP) (or $np.cidrs $np.namespaceLabels $np.podLabels) }}
- to:
    {{- range $np.cidrs }}
    - ipBlock: {cidr: {{ . | quote }}}
    {{- end }}
    {{- $peer := dict }}
    {{- with $np.namespaceLabels }}{{ $_ := set $peer "namespaceSelector" (dict "matchLabels" .) }}{{ end }}
    {{- with $np.podLabels }}{{ $_ := set $peer "podSelector" (dict "matchLabels" .) }}{{ end }}
    {{- if $peer }}
    - {{ toYaml $peer | indent 6 | trim }}
    {{- end }}
  ports:
    - {protocol: TCP, port: {{ $o.port }}}
{{- end }}
{{- end -}}

{{/* env of the gateway and the jobs worker (both hold gateway credentials) */}}
{{- define "yardlock.appEnv" -}}
- {name: YARDLOCK_PUBLIC_URL, value: {{ .Values.config.publicUrl | quote }}}
- {name: YARDLOCK_SESSION_TTL, value: {{ .Values.config.session.ttl | quote }}}
- {name: YARDLOCK_SESSION_IDLE_TIMEOUT, value: {{ .Values.config.session.idleTimeout | quote }}}
- {name: YARDLOCK_SESSION_GROUP_RECHECK, value: {{ .Values.config.session.groupRecheck | quote }}}
- {name: YARDLOCK_API_TOKEN_MAX_TTL, value: {{ .Values.config.apiTokens.maxTTL | quote }}}
- {name: YARDLOCK_API_TOKEN_MAX_ACTIVE, value: {{ .Values.config.apiTokens.maxActive | quote }}}
- {name: YARDLOCK_POLICY_FILE, value: /etc/yardlock/policy/policy.yaml}
- {name: YARDLOCK_TERRAFORM_HOSTNAME, value: {{ .Values.config.terraform.hostname | quote }}}
- {name: YARDLOCK_TERRAFORM_UPSTREAM, value: {{ .Values.config.terraform.upstream | quote }}}
- {name: YARDLOCK_TERRAFORM_MODULE_UPSTREAM, value: {{ .Values.config.terraformModule.upstream | quote }}}
- {name: YARDLOCK_NPM_UPSTREAM, value: {{ .Values.config.npm.upstream | quote }}}
- {name: YARDLOCK_NPM_ALLOW_UNSIGNED, value: {{ .Values.config.npm.allowUnsigned | quote }}}
- {name: YARDLOCK_GO_UPSTREAM, value: {{ .Values.config.go.upstream | quote }}}
- {name: YARDLOCK_GO_SUMDB, value: {{ .Values.config.go.sumdb | quote }}}
{{- with .Values.config.feedModes }}
- name: YARDLOCK_FEED_MODES
  value: {{ $e := list }}{{ range $k, $v := . }}{{ $e = append $e (printf "%s=%s" $k $v) }}{{ end }}{{ join "," $e | quote }}
{{- end }}
{{- if .Values.config.allowShadowProtected }}
- {name: YARDLOCK_ALLOW_SHADOW_PROTECTED, value: "true"}
{{- end }}
{{- with .Values.config.oci.endpoints }}
- name: YARDLOCK_OCI_ENDPOINTS
  value: {{ $e := list }}{{ range $k, $v := . }}{{ $e = append $e (printf "%s=%s" $k $v) }}{{ end }}{{ join "," $e | quote }}
{{- end }}
{{- with .Values.config.oci.platforms }}
- {name: YARDLOCK_OCI_PLATFORMS, value: {{ join "," . | quote }}}
{{- end }}
{{- with .Values.config.helm.repositories }}
- name: YARDLOCK_HELM_REPOSITORIES
  value: {{ $e := list }}{{ range $k, $v := . }}{{ $e = append $e (printf "%s=%s" $k $v) }}{{ end }}{{ join "," $e | quote }}
{{- end }}
{{- if .Values.files.helmKeyring.name }}
- {name: YARDLOCK_HELM_KEYRING_FILE, value: /etc/yardlock/helm/pubring.gpg}
{{- end }}
{{- with .Values.config.scan.trustedKeys }}
- {name: YARDLOCK_SCAN_TRUSTED_KEYS, value: {{ join "," . | quote }}}
{{- end }}
- {name: YARDLOCK_SCAN_LARGE_MIN_SIZE, value: {{ .Values.config.scan.largeMinSize | quote }}}
- {name: YARDLOCK_SCAN_LARGE_FORMATS, value: {{ join "," .Values.config.scan.largeFormats | quote }}}
{{- if .Values.config.feeds }}
- {name: YARDLOCK_FEEDS_FILE, value: /etc/yardlock/feeds/feeds.yaml}
{{- end }}
{{- include "yardlock.checksEnv" . }}
{{- if .Values.files.rawArtifacts.name }}
- {name: YARDLOCK_RAW_ARTIFACTS_FILE, value: /etc/yardlock/raw/artifacts.json}
{{- end }}
{{- if .Values.files.npmKeys.name }}
- {name: YARDLOCK_NPM_KEYS_FILE, value: /etc/yardlock/npm/keys.json}
{{- end }}
{{- if .Values.secrets.notifySinks.name }}
- {name: YARDLOCK_NOTIFY_SINKS_FILE, value: /var/run/yardlock/notify/sinks.json}
{{- end }}
{{- with .Values.config.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* check settings config.scan.settings may set: every setting the built-in checks declare except the ones the
chart sets itself (VULN_CACHE_DIR). internal/config/chart_scan_settings_test.go keeps the list in sync. */}}
{{- define "yardlock.scanSettingNames" -}}
GRYPE_BINARY,GRYPE_DB_MAX_AGE,GRYPE_FAIL_SEVERITY,GRYPE_WARN_SEVERITY,OSV_BINARY,OSV_FAIL_SEVERITY,OSV_WARN_SEVERITY,TRIVY_BINARY,TRIVY_CONFIG_FAIL_SEVERITY,TRIVY_CONFIG_WARN_SEVERITY,TRIVY_FAIL_SEVERITY,TRIVY_WARN_SEVERITY
{{- end -}}

{{/* scan worker only: config.scan.settings as YARDLOCK_<KEY> and worker.extraEnv (never YARDLOCK_*) */}}
{{- define "yardlock.scanWorkerEnv" -}}
{{- $known := include "yardlock.scanSettingNames" . | splitList "," }}
{{- range $k, $v := .Values.config.scan.settings }}
{{- $key := trimPrefix "YARDLOCK_" $k }}
{{- if not (has $key $known) }}
{{- fail (printf "config.scan.settings: %s is not a check setting (known: %s)" $k (join ", " $known)) }}
{{- end }}
- {name: {{ printf "YARDLOCK_%s" $key }}, value: {{ $v | toString | quote }}}
{{- end }}
{{- range .Values.worker.extraEnv }}
{{- if hasPrefix "YARDLOCK_" .name }}
{{- fail (printf "worker.extraEnv: %s: set check settings in config.scan.settings; other YARDLOCK_ variables are chart-managed" .name) }}
{{- end }}
{{- end }}
{{- with .Values.worker.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* external checks (config.scan.checks): one file for every role, so policy and scan worker agree */}}
{{- define "yardlock.checksEnv" -}}
{{- if .Values.config.scan.checks }}
- {name: YARDLOCK_CHECKS_FILE, value: /etc/yardlock/checks/checks.yaml}
{{- end }}
{{- end -}}

{{- define "yardlock.checksVolumeMount" -}}
{{- if .Values.config.scan.checks }}
- {name: checks, mountPath: /etc/yardlock/checks, readOnly: true}
{{- end }}
{{- end -}}

{{- define "yardlock.checksVolume" -}}
{{- if .Values.config.scan.checks }}
- name: checks
  configMap: {name: {{ include "yardlock.fullname" . }}-checks, items: [{key: checks.yaml, path: checks.yaml}]}
{{- end }}
{{- end -}}

{{- define "yardlock.appVolumeMounts" -}}
- {name: policy, mountPath: /etc/yardlock/policy, readOnly: true}
{{- include "yardlock.checksVolumeMount" . }}
{{- if .Values.config.feeds }}
- {name: feeds, mountPath: /etc/yardlock/feeds, readOnly: true}
{{- end }}
{{- if .Values.files.rawArtifacts.name }}
- {name: raw-artifacts, mountPath: /etc/yardlock/raw, readOnly: true}
{{- end }}
{{- if .Values.files.npmKeys.name }}
- {name: npm-keys, mountPath: /etc/yardlock/npm, readOnly: true}
{{- end }}
{{- if .Values.files.helmKeyring.name }}
- {name: helm-keyring, mountPath: /etc/yardlock/helm, readOnly: true}
{{- end }}
{{- if .Values.secrets.notifySinks.name }}
- {name: notify-sinks, mountPath: /var/run/yardlock/notify, readOnly: true}
{{- end }}
{{- end -}}

{{- define "yardlock.authVolumeMounts" -}}
{{- if or .Values.config.authProviders .Values.config.staticGroups }}
- {name: auth-config, mountPath: /etc/yardlock/auth, readOnly: true}
{{- end }}
{{- if .Values.secrets.authProviders.name }}
- {name: auth-secrets, mountPath: /var/run/yardlock/auth, readOnly: true}
{{- end }}
{{- end -}}

{{- define "yardlock.authVolumes" -}}
{{- if or .Values.config.authProviders .Values.config.staticGroups }}
- name: auth-config
  configMap: {name: {{ include "yardlock.fullname" . }}-auth}
{{- end }}
{{- with .Values.secrets.authProviders }}{{ if .name }}
- name: auth-secrets
  secret: {secretName: {{ .name }}, defaultMode: 0400, optional: true}
{{- end }}{{ end }}
{{- end -}}

{{- define "yardlock.appVolumes" -}}
- name: policy
  configMap:
    name: {{ .Values.policy.configMap.name }}
    items: [{key: {{ .Values.policy.configMap.key }}, path: policy.yaml}]
{{- include "yardlock.checksVolume" . }}
{{- if .Values.config.feeds }}
- name: feeds
  configMap: {name: {{ include "yardlock.fullname" . }}-feeds, items: [{key: feeds.yaml, path: feeds.yaml}]}
{{- end }}
{{- with .Values.files.rawArtifacts }}{{ if .name }}
- name: raw-artifacts
  configMap: {name: {{ .name }}, items: [{key: {{ .key }}, path: artifacts.json}]}
{{- end }}{{ end }}
{{- with .Values.files.npmKeys }}{{ if .name }}
- name: npm-keys
  configMap: {name: {{ .name }}, items: [{key: {{ .key }}, path: keys.json}]}
{{- end }}{{ end }}
{{- with .Values.files.helmKeyring }}{{ if .name }}
- name: helm-keyring
  configMap: {name: {{ .name }}, items: [{key: {{ .key }}, path: pubring.gpg}]}
{{- end }}{{ end }}
{{- with .Values.secrets.notifySinks }}{{ if .name }}
- name: notify-sinks
  secret: {secretName: {{ .name }}, defaultMode: 0400, items: [{key: {{ .key }}, path: sinks.json}]}
{{- end }}{{ end }}
{{- end -}}

{{/* pod template of the vuln-db refresh CronJob and seed Job */}}
{{- define "yardlock.vulnDbUpdatePod" -}}
metadata:
  labels: {{- include "yardlock.selector" (dict "ctx" . "component" "vuln-db-update") | nindent 4 }}
  {{- with .Values.config.scan.checks }}
  annotations: {checksum/checks: {{ toYaml . | sha256sum }}}
  {{- end }}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext: {{- include "yardlock.podSecurityContext" . | nindent 4 }}
  {{- with .Values.imagePullSecrets }}
  imagePullSecrets: {{- toYaml . | nindent 4 }}
  {{- end }}
  containers:
    - name: vuln-db
      image: {{ include "yardlock.image" (dict "img" .Values.image.scanner "ctx" .) | quote }}
      imagePullPolicy: {{ .Values.image.pullPolicy }}
      args: {{- toYaml .Values.vulnDbUpdate.args | nindent 8 }}
      env:
        - {name: TMPDIR, value: /tmp}
        - {name: YARDLOCK_SCANNERS, value: {{ join "," .Values.config.scan.scanners | quote }}}
        {{- include "yardlock.checksEnv" . | nindent 8 }}
      securityContext: {{- include "yardlock.containerSecurityContext" . | nindent 8 }}
      resources: {{- toYaml .Values.vulnDbUpdate.resources | nindent 8 }}
      volumeMounts:
        - {name: tmp, mountPath: /tmp}
        - {name: vuln-db, mountPath: /var/cache/yardlock/vuln}
        {{- include "yardlock.checksVolumeMount" . | nindent 8 }}
  volumes:
    {{- include "yardlock.checksVolume" . | nindent 4 }}
    - name: tmp
      emptyDir: {sizeLimit: {{ index .Values.vulnDbUpdate.resources.limits "ephemeral-storage" | default "3Gi" }}}
    - name: vuln-db
      persistentVolumeClaim: {claimName: {{ include "yardlock.fullname" . }}-vuln-db}
  {{- with .Values.worker.nodeSelector }}
  nodeSelector: {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .Values.worker.tolerations }}
  tolerations: {{- toYaml . | nindent 4 }}
  {{- end }}
{{- end -}}
