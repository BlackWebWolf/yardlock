package oci

import "testing"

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
