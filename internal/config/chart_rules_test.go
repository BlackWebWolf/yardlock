package config

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// exportedMetrics are the Prometheus names Yardlock serves (docs/observability.md). Histograms are listed by
// base name; _bucket, _count and _sum are implied.
var exportedMetrics = []string{
	// client_golang
	"yardlock_http_requests_total", "yardlock_http_request_duration_seconds", "yardlock_digest_mismatch_total",
	"yardlock_upstream_ratelimit_remaining", "yardlock_oci_tag_moved_total", "yardlock_blob_gc_deleted_blobs_total",
	"yardlock_blob_gc_reclaimed_bytes_total", "yardlock_blob_gc_delete_errors_total", "yardlock_blob_gc_last_success_timestamp_seconds",
	// OpenTelemetry instruments
	"yardlock_job_duration_seconds", "yardlock_job_wait_seconds", "yardlock_queue_jobs", "yardlock_queue_oldest_available_age_seconds",
	"yardlock_scan_duration_seconds", "yardlock_scan_check_duration_seconds", "yardlock_scan_artifact_size_bytes", "yardlock_scan_verdicts_total",
	"yardlock_upstream_fetch_duration_seconds", "yardlock_upstream_fetch_bytes_total",
	"yardlock_pipeline_outcomes_total", "yardlock_pipeline_rule_hits_total",
	"yardlock_requests_created_total", "yardlock_decisions_total", "yardlock_decision_latency_seconds",
	"yardlock_requests_pending", "yardlock_requests_oldest_age_seconds", "yardlock_versions", "yardlock_approvals_expiring",
	"yardlock_pulls_total", "yardlock_blocked_total", "yardlock_policy_reloads_total",
	"yardlock_db_pool_connections", "yardlock_db_pool_empty_acquires_total", "yardlock_db_pool_empty_acquire_wait_seconds_total",
}

// TestAlertRulesUseExportedMetrics keeps the shipped alerts and the docs in step with the metric names.
func TestAlertRulesUseExportedMetrics(t *testing.T) {
	b, err := os.ReadFile("../../deploy/helm/yardlock/files/prometheus-rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Groups []struct {
			Name  string `yaml:"name"`
			Rules []struct {
				Alert       string            `yaml:"alert"`
				Expr        string            `yaml:"expr"`
				Labels      map[string]string `yaml:"labels"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	docs, err := os.ReadFile("../../docs/observability.md")
	if err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`yardlock_[a-z_]+`)
	n := 0
	for _, g := range f.Groups {
		for _, r := range g.Rules {
			n++
			if r.Alert == "" || r.Expr == "" || r.Annotations["summary"] == "" {
				t.Errorf("%s: rule %q lacks alert, expr or summary", g.Name, r.Alert)
			}
			if s := r.Labels["severity"]; !slices.Contains([]string{"critical", "warning", "info"}, s) {
				t.Errorf("%s: severity %q", r.Alert, s)
			}
			for _, m := range name.FindAllString(r.Expr, -1) {
				base := m
				for _, suf := range []string{"_bucket", "_count", "_sum"} {
					base = strings.TrimSuffix(base, suf)
				}
				if !slices.Contains(exportedMetrics, base) && !slices.Contains(exportedMetrics, m) {
					t.Errorf("%s: unknown metric %s", r.Alert, m)
				}
			}
			if !strings.Contains(string(docs), r.Alert) {
				t.Errorf("%s is not explained in docs/observability.md", r.Alert)
			}
		}
	}
	if n == 0 {
		t.Fatal("no rules")
	}
	for _, m := range exportedMetrics {
		if !strings.Contains(string(docs), m) {
			t.Errorf("%s is not listed in docs/observability.md", m)
		}
	}
}
