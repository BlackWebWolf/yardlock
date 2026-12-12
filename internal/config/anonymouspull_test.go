package config

import (
	"strings"
	"testing"
)

func TestAnonymousPullScope(t *testing.T) {
	c, err := Load(env(map[string]string{"YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS": "10.0.0.0/16, 10.1.2.3",
		"YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS": "mirror", "YARDLOCK_TRUSTED_PROXIES": "192.168.0.0/24"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.OCIAnonymousPullCIDRs) != 2 || c.OCIAnonymousPullCIDRs[1].String() != "10.1.2.3/32" || c.OCIAnonymousPullFeeds[0] != "mirror" {
		t.Fatalf("parsed %v %v", c.OCIAnonymousPullCIDRs, c.OCIAnonymousPullFeeds)
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"with unscoped":  {map[string]string{"YARDLOCK_OCI_ANONYMOUS_PULL": "true", "YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS": "10.0.0.0/16"}, "cannot be combined"},
		"every address":  {map[string]string{"YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS": "0.0.0.0/0"}, "every address"},
		"every v6":       {map[string]string{"YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS": "::/0"}, "every address"},
		"proxy inside":   {map[string]string{"YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS": "10.0.0.0/8", "YARDLOCK_TRUSTED_PROXIES": "10.0.5.0/24"}, "overlaps trusted proxy"},
		"feeds alone":    {map[string]string{"YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS": "mirror"}, "needs"},
		"not a CIDR":     {map[string]string{"YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS": "nodes"}, "not a CIDR"},
		"token key kept": {map[string]string{"YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS": "10.0.0.0/16"}, ""},
	} {
		_, err := Load(env(tc.env))
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", name, err, tc.want)
		}
	}
	c, err = Load(env(serveEnv(map[string]string{"YARDLOCK_OCI_TOKEN_KEY": "", "YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS": "10.0.0.0/16"})))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Require(RoleServe); err == nil || !strings.Contains(err.Error(), "OCI_TOKEN_KEY") {
		t.Fatalf("network-scoped anonymous pull without a token key: %v", err)
	}
}
