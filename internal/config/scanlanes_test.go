package config

import (
	"slices"
	"testing"
)

func TestScanLanes(t *testing.T) {
	c, err := Load(env(map[string]string{}))
	if err != nil {
		t.Fatal(err)
	}
	if s, l := c.ScanLaneConcurrency(); s != 1 || l != 1 || c.ScanLargeMinSize != 64<<20 || !slices.Equal(c.ScanLargeFormats, []string{"oci", "helm"}) {
		t.Fatalf("defaults: %d+%d, %d, %v", s, l, c.ScanLargeMinSize, c.ScanLargeFormats)
	}
	c, err = Load(env(map[string]string{"YARDLOCK_SCAN_CONCURRENCY": "8", "YARDLOCK_SCAN_LARGE_CONCURRENCY": "3",
		"YARDLOCK_SCAN_LARGE_MIN_SIZE": "2GiB", "YARDLOCK_SCAN_LARGE_FORMATS": "terraform"}))
	if err != nil {
		t.Fatal(err)
	}
	if s, l := c.ScanLaneConcurrency(); s != 5 || l != 3 || c.ScanLargeMinSize != 2<<30 {
		t.Fatalf("set: %d+%d, %d", s, l, c.ScanLargeMinSize)
	}
	for k, v := range map[string]string{"YARDLOCK_SCAN_LARGE_MIN_SIZE": "10MB", "YARDLOCK_SCAN_LARGE_FORMATS": "pypi"} {
		if _, err := Load(env(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
	if c, err := Load(env(map[string]string{"YARDLOCK_SCAN_LARGE_MIN_SIZE": "1048576"})); err != nil || c.ScanLargeMinSize != 1<<20 {
		t.Fatalf("plain bytes: %d %v", c.ScanLargeMinSize, err)
	}
}
