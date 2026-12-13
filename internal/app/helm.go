package app

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/helm"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

// helmVerifier checks chart provenance files against YARDLOCK_HELM_KEYRING_FILE; without one it verifies nothing.
func (d *Deps) helmVerifier() (*helm.Verifier, error) {
	var keyring []byte
	if f := d.Config.HelmKeyringFile; f != "" && d.Config.HasFormat("helm") {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("helm keyring: %w", err)
		}
		keyring = b
	}
	return helm.NewVerifier(keyring, d.Provenance)
}

func (d *Deps) helmAdapter(reg prometheus.Registerer, mode blocked.Mode, v *helm.Verifier, ociAdapter core.FormatAdapter) (*helm.Adapter, error) {
	f, err := pinning.New(d.pinningConfig(reg, "helm"))
	if err != nil {
		return nil, fmt.Errorf("helm pinning: %w", err)
	}
	cfg := helm.Config{
		Repositories: d.Config.HelmRepositories, Fetcher: f, Verifier: v, BaseURL: d.Config.PublicURL,
		Provenance: d.Provenance, Stored: d.Catalog, Mode: mode, Logger: d.Log,
	}
	if src, ok := ociAdapter.(helm.ChartSource); ok {
		cfg.OCI = src
	}
	a, err := helm.New(cfg, d.formatDeps(d.adapterDeps(), core.FormatHelm))
	if err != nil {
		return nil, fmt.Errorf("helm: %w", err)
	}
	return a, nil
}

// basicAsBearer lets helm's --username/--password reach the token check: helm repositories only send Basic
// auth, so its password (an API token or CI JWT) is presented as a bearer token. The username is ignored.
func basicAsBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := r.Header.Get("Authorization"); len(h) > 6 && strings.EqualFold(h[:6], "basic ") {
			if _, secret, ok := r.BasicAuth(); ok && secret != "" {
				r = r.Clone(r.Context())
				r.Header.Set("Authorization", "Bearer "+secret)
			}
		}
		next.ServeHTTP(w, r)
	})
}
