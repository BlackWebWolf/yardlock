package oci

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

type failRT struct{ t *testing.T }

func (f failRT) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Errorf("upstream request to %s for a refused registry", r.URL)
	return nil, errors.New("refused")
}

type failKeychain struct{ t *testing.T }

func (k failKeychain) Resolve(r authn.Resource) (authn.Authenticator, error) {
	k.t.Errorf("credentials resolved for refused registry %s", r.RegistryStr())
	return authn.Anonymous, nil
}

type noFetch struct{}

func (noFetch) Fetch(context.Context, pinning.Request, ...pinning.Option) (pinning.Result, error) {
	return pinning.Result{}, errors.New("unexpected fetch")
}

// Image names are client input: a name must not steer the gateway to internal hosts or to a host
// whose env-derived credential name collides with a configured registry.
func TestFetchUpstreamRefusesUnlistedRegistries(t *testing.T) {
	up, err := NewUpstream(UpstreamConfig{
		Transport: failRT{t}, Keychain: failKeychain{t},
		Endpoints: map[string]string{"registry.corp.example": "registry.corp.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	a := New(core.AdapterDeps{}, nil, WithUpstream(up, noFetch{}))
	for _, name := range []string{
		"169.254.169.254/latest/meta-data",
		"localhost:9090/metrics",
		"10.0.0.12:5432/x",
		"kubernetes.default.svc/api",
		"registry-corp.example/app", // YARDLOCK_OCI_REGISTRY_CORP_EXAMPLE_* collides with registry.corp.example
		"ghcr.io.attacker.example/app",
	} {
		_, err := a.FetchUpstream(t.Context(), core.VersionKey{Ref: core.PackageRef{Format: core.FormatOCI, Name: name}, Version: "latest"})
		if !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	for _, host := range []string{"docker.io", "ghcr.io", "registry.corp.example"} {
		if !up.allowedRegistry(host) {
			t.Errorf("%s refused", host)
		}
	}
	for _, host := range []string{"169.254.169.254", "localhost:9090", "registry-corp.example"} {
		if up.allowedRegistry(host) {
			t.Errorf("%s allowed", host)
		}
	}
}
