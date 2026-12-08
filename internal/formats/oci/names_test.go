package oci

import "testing"

func TestSplitName(t *testing.T) {
	cases := []struct{ in, feed, repo, canon string }{
		{"prod/alpine", "prod", "alpine", "docker.io/library/alpine"},
		{"prod/library/alpine", "prod", "library/alpine", "docker.io/library/alpine"},
		{"prod/ghcr.io/org/app", "prod", "ghcr.io/org/app", "ghcr.io/org/app"},
		{"prod/docker.io/library/nginx", "prod", "docker.io/library/nginx", "docker.io/library/nginx"},
		{"staging/localhost:5000/team/app", "staging", "localhost:5000/team/app", "localhost:5000/team/app"},
		{"prod/a/b/c/d", "prod", "a/b/c/d", "docker.io/a/b/c/d"},
	}
	for _, c := range cases {
		feed, repo, ok := splitName(c.in)
		if !ok || feed != c.feed || repo != c.repo {
			t.Errorf("splitName(%q) = %q, %q, %v", c.in, feed, repo, ok)
			continue
		}
		if got, ok := canonicalName(repo); !ok || got != c.canon {
			t.Errorf("canonicalName(%q) = %q, %v; want %q", repo, got, ok, c.canon)
		}
	}
	for _, bad := range []string{"prod", "", "/alpine", "prod/"} {
		if _, _, ok := splitName(bad); ok {
			t.Errorf("splitName(%q) accepted", bad)
		}
	}
}

func TestCanonicalName(t *testing.T) {
	cases := map[string]string{
		"alpine":                  "docker.io/library/alpine",
		"library/alpine":          "docker.io/library/alpine",
		"alpine/terragrunt":       "docker.io/alpine/terragrunt",
		"docker.io/library/nginx": "docker.io/library/nginx",
		"index.docker.io/nginx":   "docker.io/library/nginx",
		"ghcr.io/org/app":         "ghcr.io/org/app",
		"localhost:5000/team/app": "localhost:5000/team/app",
		"ghcr.io/org/a.b_c--d":    "ghcr.io/org/a.b_c--d",
		"Library/Alpine":          "",
		"a//b":                    "",
		"ghcr.io":                 "",
		"a/../b":                  "",
		"":                        "",
	}
	for in, want := range cases {
		got, ok := canonicalName(in)
		if (want == "") == ok || got != want {
			t.Errorf("canonicalName(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if clientName("docker.io/library/alpine") != "library/alpine" || clientName("ghcr.io/org/app") != "ghcr.io/org/app" {
		t.Error("clientName")
	}
}
