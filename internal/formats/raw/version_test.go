package raw

import (
	"errors"
	"net/http"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

type noNetwork struct{ t *testing.T }

func (n noNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("network request to %s", r.URL)
	return nil, errors.New("no network")
}

// The version is substituted into URL templates: on a shared host (GitHub releases) a crafted
// version would fetch another publisher's artifact and checksum under a trusted package name.
func TestFetchUpstreamRejectsVersionsThatRewriteURLs(t *testing.T) {
	f, err := pinning.New(pinning.Config{HTTP: &http.Client{Transport: noNetwork{t}}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{
		HTTP: &http.Client{Transport: noNetwork{t}}, Fetcher: f,
		Artifacts: []Artifact{{
			Package:   "gruntwork-io/terragrunt",
			URL:       "https://github.com/gruntwork-io/terragrunt/releases/download/v{version}/terragrunt_{os}_{arch}",
			Checksum:  "https://github.com/gruntwork-io/terragrunt/releases/download/v{version}/SHA256SUMS",
			Platforms: []Platform{{OS: "linux", Arch: "amd64"}},
		}},
	}, core.AdapterDeps{})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{
		"0.1/../../../../evil/terragrunt/releases/download/v0.1",
		"..", "1.0/..", "1.0?x=", "1.0#", "1.0%2F..", "", ".1", "1..0", "1.0/", "1 0",
	} {
		_, err := a.FetchUpstream(t.Context(), core.VersionKey{Ref: core.PackageRef{Format: core.FormatRaw, Name: "gruntwork-io/terragrunt"}, Version: v})
		if !errors.Is(err, core.ErrInvalid) {
			t.Errorf("version %q: err = %v, want ErrInvalid", v, err)
		}
	}
	for _, v := range []string{"0.69.1", "1.0.0-rc.1+build.5", "2024-01-01", "1.2.3~beta", "v1.2"} {
		if !versionRe.MatchString(v) {
			t.Errorf("version %q refused", v)
		}
	}
}
