# Observability

Yardlock exports OpenTelemetry metrics and traces, so it can be monitored from Prometheus/Grafana, Datadog or any
OTLP backend. This page covers turning it on, what each metric means, which alerts to set and which trends to watch.

## Turning it on

Every process (gateway `serve`, `worker --role=jobs`, `worker --role=scan`) has one OpenTelemetry meter provider
and exports it two ways:

| Path | When | What you get |
| --- | --- | --- |
| Prometheus pull | always, on `YARDLOCK_METRICS_ADDR` (`:9090`) at `/metrics` | every metric below in Prometheus naming (`yardlock_scan_duration_seconds`), Go runtime and process metrics, `target_info` with the resource attributes |
| OTLP/HTTP push | when `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`) is set | the same metrics in OpenTelemetry naming (`yardlock.scan.duration`), plus traces |

The OTLP push includes the older Prometheus-native metrics (`yardlock_http_*`, `yardlock_digest_mismatch_total`,
blob GC, Go runtime) through the Prometheus bridge, so an OTLP-only backend sees everything without scraping.

Standard OpenTelemetry variables apply:

| Variable | Use |
| --- | --- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Collector base URL, e.g. `http://otel-collector:4318`. Metrics go to `/v1/metrics`, traces to `/v1/traces`. HTTP/protobuf only. |
| `OTEL_EXPORTER_OTLP_HEADERS` | Auth headers for a SaaS endpoint (`api-key=...`). |
| `OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE` | `delta` for Datadog; leave unset (cumulative) for Prometheus, Mimir, Grafana Cloud. |
| `OTEL_METRIC_EXPORT_INTERVAL` | Push interval in ms (default 60000). |
| `OTEL_TRACES_EXPORTER=none` / `OTEL_METRICS_EXPORTER=none` | Push only one of the two signals. |
| `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES` | Override `service.name` (default `yardlock`) or add e.g. `deployment.environment=prod`. |

Resource attributes on every series: `service.name`, `service.version`, `service.instance.id` (the host or pod name)
and `yardlock.role` (`serve`, `jobs`, `scan`). Tell the processes apart with `yardlock.role`.

### Helm

```yaml
metrics:
  serviceMonitor: {enabled: true}    # gateway ServiceMonitor + PodMonitor for jobs and scan workers
  prometheusRule: {enabled: true}    # the alerts below (files/prometheus-rules.yaml)

telemetry:
  otlp:
    endpoint: http://otel-collector.monitoring:4318
    # Datadog Agent or Alloy as a DaemonSet instead:
    # useHostIP: true
    # metricsTemporality: delta       # Datadog
  resourceAttributes: deployment.environment=prod

networkPolicy:
  otlp:                               # the scan workers have no other egress; allow the collector explicitly
    namespaceLabels: {kubernetes.io/metadata.name: monitoring}
    # cidrs: [10.0.0.0/16]            # node CIDRs with useHostIP
```

Outside Kubernetes, load [`deploy/helm/yardlock/files/prometheus-rules.yaml`](../deploy/helm/yardlock/files/prometheus-rules.yaml)
with `rule_files:` or import it into Grafana alerting.

### Datadog

Point the Agent's OTLP receiver (`otlp_config.receiver.protocols.http.endpoint: 0.0.0.0:4318`) at the pods with
`telemetry.otlp.useHostIP: true` and `metricsTemporality: delta`. Metric names keep their OpenTelemetry form
(`yardlock.scan.duration`), histograms arrive as distributions (`p95:yardlock.scan.duration{*} by {check}`) and
attributes become tags (`job.kind`, `feed`). Alternatively, scrape `/metrics` with the Agent's OpenMetrics check; then
use the Prometheus names.

### Traces and logs

With an endpoint set, the gateway traces every HTTP request (W3C `traceparent` is honoured), and the workers trace
every job (`job scan`, `job fetch`, `job evaluate`, ...) with a child span per check (`check trivy`). Log lines
written while a span is active carry `trace_id` and `span_id`, so Grafana (Loki to Tempo) and Datadog link a log line
to its trace.

### Cardinality

Labels are bounded by your configuration, never by traffic: `format`, `feed`, `check`, `job.kind`, `queue`, `rule`
(policy rule ids), `state`, `status`, `outcome`, `result`. Package names, versions and users are never labels. Look
those up in the UI, the audit log or `pull_log`.

## Metrics

Prometheus names are shown; the OTLP name is the same with dots (`yardlock_scan_check_duration_seconds` is
`yardlock.scan.check.duration`, unit `s`). Histograms also have `_bucket`, `_count` and `_sum`.

### Serving builds (gateway)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `yardlock_http_requests_total` | counter | `method`, `route`, `status` | Every HTTP request by chi route pattern. |
| `yardlock_http_request_duration_seconds` | histogram | `method`, `route` | Request latency. Blob downloads include the transfer. |
| `yardlock_pulls_total` | counter | `format`, `feed`, `served` | Artifact downloads of known versions. `served="false"`: refused after lookup (not servable in the feed, digest check failed). |
| `yardlock_blocked_total` | counter | `format`, `feed`, `shadow` | Requests for versions not approved in the feed: the build got "not found" plus a request link. `shadow="true"`: a shadow-mode feed served it anyway. |
| `yardlock_upstream_ratelimit_remaining` | gauge | `registry` | Pulls left in an OCI registry's rate-limit window. |
| `yardlock_oci_tag_moved_total` | counter | | Upstream tags seen pointing at a new digest. |

### Upstream fetching (gateway and jobs)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `yardlock_upstream_fetch_duration_seconds` | histogram | `format`, `result` | One upstream file into quarantine, including the wait for the cross-replica pin lock. `result`: `downloaded`, `cached` (pinned bytes already stored), `mismatch`, `too_large`, `error`. |
| `yardlock_upstream_fetch_bytes_total` | counter | `format` | Bytes downloaded from upstream: egress cost and registry load. |
| `yardlock_digest_mismatch_total` | counter | `format`, `fetcher` | Upstream bytes differ from a pinned digest. Security event, see [digest mismatch](runbooks/digest-mismatch.md). |

### Scanning (scan workers)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `yardlock_scan_duration_seconds` | histogram | `format`, `status` | All applicable checks on one version; `status` is the combined verdict (`pass`, `warn`, `fail`, `error`). |
| `yardlock_scan_check_duration_seconds` | histogram | `check`, `format`, `status`, `error_type` | One check. `error_type` is set when the check produced no verdict: `timeout` (hit `YARDLOCK_SCAN_TIMEOUT`) or `failure` (crashed, missing binary, bad output). |
| `yardlock_scan_artifact_size_bytes` | histogram | `format` | Size of what was scanned. Read it next to scan duration: slow scans of big images are expected, slow scans of small packages are not. |
| `yardlock_scan_verdicts_total` | counter | `format`, `status` | Signed verdicts saved. |

### Jobs and queues (jobs and scan workers)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `yardlock_job_duration_seconds` | histogram | `job_kind`, `queue`, `outcome` | Every River job. `outcome`: `ok`, `retry` (failed, will retry), `discarded` (failed its last attempt), `timeout`, `snoozed` (scan slot busy, no attempt used), `cancelled`, `panic`. |
| `yardlock_job_wait_seconds` | histogram | `job_kind`, `queue` | From a job becoming due to a worker starting it: queueing delay. |
| `yardlock_queue_jobs` | gauge | `queue`, `job_kind`, `state` | Unfinished jobs by state (`available`, `running`, `retryable`, `scheduled`, `pending`). From the jobs worker. |
| `yardlock_queue_oldest_available_age_seconds` | gauge | `queue`, `job_kind` | How long the oldest due job has waited for a worker. The best single "are the workers keeping up" signal. |

### Decisions and backlog (gateway and jobs)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `yardlock_requests_created_total` | counter | `kind` | Requests by kind: `normal`, `seed`, `break_glass`, `renewal`. |
| `yardlock_pipeline_outcomes_total` | counter | `format`, `outcome` | Policy outcomes per request item: `auto_approve`, `needs_review`, `reject`, `hold`. |
| `yardlock_pipeline_rule_hits_total` | counter | `rule`, `outcome` | The rules behind each outcome, so you can see why items are held or sent to review (`pipeline.scan-timeout`, `scan.required-missing`, `pipeline.scan-guard`, your policy rule ids). |
| `yardlock_decisions_total` | counter | `decision`, `decider_kind` | Decisions: `approve`, `reject`, `revoke`, `promotion`, by `system` (policy), `user`, `token`, `pipeline`. |
| `yardlock_decision_latency_seconds` | histogram | `decision`, `decider_kind` | From request creation to the decision on an item. `decider_kind="system"` is policy turnaround; `user` is how long people take. |
| `yardlock_requests_pending` | gauge | `status`, `feed` | Unsettled requests: `open`, `scanning`, `needs_review`. A request for two feeds counts in both. |
| `yardlock_requests_oldest_age_seconds` | gauge | `status`, `feed` | Age of the oldest of them. |
| `yardlock_versions` | gauge | `state` | Versions in the catalog by state. |
| `yardlock_approvals_expiring` | gauge | | Approvals ending within 7 days. |
| `yardlock_policy_reloads_total` | counter | `result` | Policy file reloads; on `error` the previous rules stay in force. |

Gauges read from the database are refreshed at most once a minute, and every jobs replica reports the same value.
Aggregate them with `max`, never `sum`.

### Platform

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `yardlock_db_pool_connections` | gauge | `pool`, `state` | Postgres pool connections: `acquired`, `idle`, `max`. `pool` is `main` or `locks` (first-fetch locks). |
| `yardlock_db_pool_empty_acquires_total` | counter | `pool` | Acquires that waited because the pool was exhausted. |
| `yardlock_db_pool_empty_acquire_wait_seconds_total` | counter | `pool` | Total time spent waiting for a connection. |
| `yardlock_blob_gc_deleted_blobs_total`, `yardlock_blob_gc_reclaimed_bytes_total`, `yardlock_blob_gc_delete_errors_total` | counter | `zone` | Blob GC (jobs worker, when enabled). |
| `yardlock_blob_gc_last_success_timestamp_seconds` | gauge | | End of the last completed blob GC run. |
| `go_*`, `process_*` | | | Go runtime and process (memory, goroutines, GC, open fds). |

## Alerts

The rules ship in [`files/prometheus-rules.yaml`](../deploy/helm/yardlock/files/prometheus-rules.yaml).
`critical` means page now, `warning` means look today, and `info` belongs in the weekly ops review. The thresholds are
starting points; tune them to your review SLO and traffic.

| Alert | Severity | Fires when | Why it matters / first step |
| --- | --- | --- | --- |
| `YardlockDigestMismatch` | critical | any digest mismatch in 15 min | Upstream served different bytes for a pinned version. The pin held, but this is what a hijacked release looks like. [Runbook](runbooks/digest-mismatch.md). |
| `YardlockHTTPErrors` | critical | >5 % of gateway requests are 5xx for 10 min | Builds are failing. Check `/readyz` (database, blob store) and the gateway logs. |
| `YardlockScanBacklogStale` | warning | a scan lane's oldest due job has waited 15 min | Scan workers are down, stuck or too few. Left alone, requests go to people as "scan did not finish in time". |
| `YardlockScanTimeoutsSentToReview` | warning | any item sent to review by the scan watchdog in 1 h | Reviewers are doing work the policy should have done. Fix the scan path first. |
| `YardlockCheckTimingOut` | warning | one check times out on >10 % of scans for 30 min | A check timing out blocks auto-approval. Raise `YARDLOCK_SCAN_TIMEOUT`, route the format to `scan_large`, or fix the check. |
| `YardlockCheckFailing` | warning | one check fails to run on >20 % of scans for 30 min | Missing binary, stale vulnerability DB or bad config: every request goes to review. See "scanner failed" in the scan worker logs. |
| `YardlockJobsDiscarded` | warning | any job failed its last attempt in 1 h | Its request will not move on its own. Find it in `river_job` (state `discarded`), fix the cause, retry it. |
| `YardlockJobErrorRate` | warning | >20 % of a job kind fails for 30 min | Something systematic: upstream down, notification sink rejecting, database errors. |
| `YardlockRequestsNotProgressing` | warning | a request open or scanning for over 1 h | Fetch, scan and policy normally take minutes. Check the jobs worker and the upstream fetch errors. |
| `YardlockReviewStalled` | warning | a feed's oldest review is over 2 days old | Someone is blocked. Check that the feed has approvers and that review notifications reach them. |
| `YardlockPolicyReloadFailed` | warning | a policy reload failed | The old rules still apply, so your change is not live. The log line carries the parse error. |
| `YardlockUpstreamFetchErrors` | warning | >25 % of a format's upstream fetches fail for 15 min | The registry is down, you are rate-limited, or egress is blocked by the network policy. |
| `YardlockUpstreamRateLimitLow` | warning | under 20 pulls left in a registry window | Configure registry credentials to raise the limit before builds start failing. |
| `YardlockDBPoolSaturated` | warning | a pool is >90 % in use for 10 min | Requests are about to queue on the database. |
| `YardlockDBPoolWaiting` | warning | >0.5 s of pool wait per second | They already queue. Raise `pool_max_conns` in the DSN or add replicas, after checking Postgres capacity. |
| `YardlockBuildsBlocked` | info | >20 % of a feed's pulls refused for 30 min | An enforce cut-over or a popular version nobody requested. Check the blocked-pulls view and seed or request what builds need. |
| `YardlockOCITagMoved` | info | an upstream tag moved | Expected for `latest`; worth a look for release tags. |
| `YardlockApprovalsExpiring` | info | over 25 approvals expire within 7 days | Expired versions stop being served. Make sure renewals are being reviewed. |
| `YardlockBlobGCNotRunning` | info | blob GC has not completed for 2 days | Storage grows. Check the `blob_gc` job outcomes. |

Also alert on the platform signals your stack already covers: pod restarts and `up == 0` for the three Deployments,
the audit anchor CronJob's failed runs (the anchor is a short-lived job and has no metrics of its own), and
Postgres and object store health.

Datadog equivalents of the core alerts (OTLP, delta temporality):

| Alert | Datadog monitor query |
| --- | --- |
| Digest mismatch | `sum(last_15m):sum:yardlock_digest_mismatch_total{*}.as_count() > 0` |
| Scan backlog | `max(last_5m):max:yardlock.queue.oldest_available_age{queue:scan*} by {queue} > 900` |
| Check timing out | `sum(last_30m):sum:yardlock.scan.check.duration.count{error.type:timeout} by {check}.as_count() / sum:yardlock.scan.check.duration.count{*} by {check}.as_count() > 0.1` |
| Jobs discarded | `sum(last_1h):sum:yardlock.job.duration.count{outcome:discarded} by {job.kind}.as_count() > 0` |
| Review stalled | `max(last_1h):max:yardlock.requests.oldest_age{status:needs_review} by {feed} > 172800` |

## Trends to watch

Put these on a dashboard and look at them weekly. They do not page anyone, but they show where things are heading.

**Scan speed and capacity**
- p50/p95 scan time per format and per check:
  `histogram_quantile(0.95, sum by (le, check) (rate(yardlock_scan_check_duration_seconds_bucket[1h])))`. A check
  creeping toward `YARDLOCK_SCAN_TIMEOUT` will become timeouts. A jump after a scanner or vulnerability DB update is
  worth checking.
- Scan throughput against artifact size: `rate(yardlock_scan_artifact_size_bytes_sum[1h]) / rate(yardlock_scan_duration_seconds_sum[1h])`
  (bytes scanned per second of scanning).
- Queue wait on the scan lanes: `histogram_quantile(0.95, sum by (le, queue) (rate(yardlock_job_wait_seconds_bucket{job_kind="scan"}[1h])))`.
  Sustained wait means add scan workers (`YARDLOCK_SCAN_CONCURRENCY`, replicas) before the backlog alert fires.
- Snoozed scans: `rate(yardlock_job_duration_seconds_count{job_kind="scan",outcome="snoozed"}[1h])`. Steady snoozing
  means the concurrency cap binds.

**Traffic and adoption**
- Pulls served per format and feed: `sum by (format, feed) (rate(yardlock_pulls_total{served="true"}[1h]))`.
- Refusal ratio per feed (blocked / (blocked + served)). It should fall after an enforce cut-over; if it rises,
  teams are adopting new dependencies faster than they get approved.
- Shadow feeds: `yardlock_blocked_total{shadow="true"}` is what enforce mode would break. Get it near zero before
  switching the feed to enforce (see [shadow mode](runbooks/shadow-mode.md)).
- Upstream egress: `sum by (format) (rate(yardlock_upstream_fetch_bytes_total[1d]))`, and the cache hit ratio
  `result="cached"` / all fetches.

**Approval flow**
- Policy outcome mix: `sum by (outcome) (rate(yardlock_pipeline_outcomes_total[1d]))`. The share of `auto_approve`
  is how much routine work policy takes off people. A falling share means more human load.
- Why things go to review: `topk(10, sum by (rule) (increase(yardlock_pipeline_rule_hits_total{outcome="needs_review"}[7d])))`.
  This shows which rule to tune or which check to fix first.
- Human review latency: `histogram_quantile(0.5, sum by (le) (rate(yardlock_decision_latency_seconds_bucket{decider_kind="user"}[7d])))`.
  This is your review SLO; set `YardlockReviewStalled` from it.
- Review backlog per feed: `max by (feed) (yardlock_requests_pending{status="needs_review"})`.
- Break-glass use: `increase(yardlock_requests_created_total{kind="break_glass"}[7d])`. Should be rare. A trend
  up means the normal path is too slow.
- Approvals expiring and catalog growth: `yardlock_approvals_expiring`, `yardlock_versions` by state.

**Platform**
- Database pool use, `go_memstats_heap_inuse_bytes` and `process_resident_memory_bytes` per role, and gateway p95
  latency per route.

## Known gaps

- The audit anchor (`yardlock audit anchor`) runs as a CronJob and exports nothing. Alert on its Job failures.
- Vulnerability DB age is not exported. A stale DB shows up as `YardlockCheckFailing` once a check refuses to run.
- Per-package questions (who pulled lodash 4.17.20) are answered by `yardlock where-used` and the UI, not metrics.
