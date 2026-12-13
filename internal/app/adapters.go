package app

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/gomod"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
	"github.com/BlackWebWolf/yardlock/internal/formats/raw"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/formats/tfmodule"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/provenance"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

func isNotFound(err error) bool { return errors.Is(err, core.ErrNotFound) }

// Adapters are the enabled format adapters, keyed by format. The jobs role uses them for
// FetchUpstream, the gateway mounts them.
type Adapters map[core.Format]core.FormatAdapter

func (d *Deps) requestURL(feed string, k core.VersionKey) string {
	q := url.Values{"feed": {feed}, "format": {string(k.Ref.Format)}, "package": {k.Ref.Name}}
	if k.Version != "" {
		q.Set("version", k.Version)
	}
	return d.Config.PublicURL + "/requests/new?" + q.Encode()
}

func (d *Deps) adapterDeps() core.AdapterDeps {
	blobs := d.Blobs
	if d.Config.BlobDownloads == "stream" {
		blobs = blob.StreamOnly(blobs)
	}
	return core.AdapterDeps{Catalog: d.Catalog, Blobs: blobs, Queue: d.Queue, Audit: d.Audit, RequestURL: d.requestURL, Now: d.Now}
}

func (d *Deps) pinningConfig(reg prometheus.Registerer, format string) pinning.Config {
	pc := pinning.Config{
		Catalog: d.Catalog, Blobs: d.Blobs, Audit: d.Audit, Alerter: d.Notifier, Now: d.Now,
		Registerer: prometheus.WrapRegistererWith(prometheus.Labels{"fetcher": format}, reg),
		Meter:      d.meter(), Format: format,
	}
	if d.lockPool != nil {
		pc.Locker = pinning.PGLocker{Pool: d.lockPool}
	}
	return pc
}

// buildAdapters constructs every enabled adapter; reg receives their metrics. With modes (the gateway) a second,
// shadow-mode set is built too and each adapter routes by the feed's live mode.
func (d *Deps) buildAdapters(reg prometheus.Registerer, ociAuth *oci.AuthConfig, modes *feedModes) (Adapters, error) {
	if err := configureUpstreamHTTP(d.Config); err != nil {
		return nil, err
	}
	enforce, err := d.buildAdapterSet(reg, ociAuth, blocked.Enforce)
	if err != nil || modes == nil {
		return enforce, err
	}
	shadow, err := d.buildAdapterSet(prometheus.NewRegistry(), ociAuth, blocked.Shadow)
	if err != nil {
		return nil, err
	}
	out := Adapters{}
	for f, ad := range enforce {
		out[f] = &feedModeAdapter{FormatAdapter: ad, shadow: shadow[f], isShadow: modes.isShadow}
	}
	return out, nil
}

func (d *Deps) buildAdapterSet(reg prometheus.Registerer, ociAuth *oci.AuthConfig, mode blocked.Mode) (Adapters, error) {
	cfg := d.Config
	deps := d.adapterDeps()
	out := Adapters{}
	if cfg.HasFormat("terraform") {
		keys := &keyAlerter{KeyStore: provenance.NewKeyStore(d.Catalog), notifier: d.Notifier, log: d.Log}
		out[core.FormatTerraform] = terraform.New(terraform.Config{
			Hostname: cfg.TerraformHostname, BaseURL: cfg.PublicURL, Mode: mode, URLKey: archiveURLKey(cfg),
			Upstream: upstream.New(cfg.TerraformUpstream, keys), Provenance: d.Provenance,
		}, d.formatDeps(deps, core.FormatTerraform))
	}
	if cfg.HasFormat("npm") {
		var keys []npm.RegistryKey
		if cfg.NPMKeysFile != "" {
			b, err := os.ReadFile(cfg.NPMKeysFile)
			if err != nil {
				return nil, fmt.Errorf("npm keys: %w", err)
			}
			if keys, err = npm.ParseKeys(b); err != nil {
				return nil, fmt.Errorf("npm keys: %w", err)
			}
		}
		out[core.FormatNPM] = npm.New(d.formatDeps(deps, core.FormatNPM), npm.Config{
			Upstream: cfg.NPMUpstream, BaseURL: cfg.PublicURL, Mode: mode, Logger: d.Log, Keys: keys,
			AllowUnsigned: cfg.NPMAllowUnsigned, Pinning: d.pinningConfig(reg, "npm"), Provenance: d.Provenance,
			StoredProvenance: d.Catalog,
		})
	}
	helmVerify, err := d.helmVerifier()
	if err != nil {
		return nil, err
	}
	if cfg.HasFormat("oci") {
		up, err := oci.NewUpstream(oci.UpstreamConfig{Endpoints: cfg.OCIEndpoints, Platforms: cfg.OCIPlatforms, Registerer: reg})
		if err != nil {
			return nil, fmt.Errorf("oci upstream: %w", err)
		}
		pc := d.pinningConfig(reg, "oci")
		pc.HTTP = up.Client()
		f, err := pinning.New(pc)
		if err != nil {
			return nil, fmt.Errorf("oci pinning: %w", err)
		}
		opts := []oci.Option{oci.WithLogger(d.Log), oci.WithUpstream(up, f), oci.WithMode(mode), oci.WithBaseURL(cfg.PublicURL)}
		if ociAuth != nil {
			opts = append(opts, oci.WithAuth(*ociAuth))
		}
		if cfg.OCIDefaultFeed != "" {
			opts = append(opts, oci.WithDefaultFeed(cfg.OCIDefaultFeed))
		}
		if cfg.OCIPresignTTL > 0 {
			opts = append(opts, oci.WithPresign(cfg.OCIPresignTTL))
		}
		if cfg.HasFormat("helm") {
			opts = append(opts, oci.WithCharts(helmVerify.Check))
		}
		out[core.FormatOCI] = oci.New(d.formatDeps(deps, core.FormatOCI), d.Catalog, opts...)
	}
	if cfg.HasFormat("raw") {
		var arts []raw.Artifact
		if cfg.RawArtifactsFile != "" {
			if err := readJSON(cfg.RawArtifactsFile, &arts); err != nil {
				return nil, fmt.Errorf("raw artifacts: %w", err)
			}
		}
		for _, a := range arts {
			if a.Signature == "" {
				d.Log.Warn("raw artifact is checksum-only: the checksum comes from the same origin as the file, so it proves integrity, not who published it",
					"package", a.Package)
			}
		}
		f, err := pinning.New(d.pinningConfig(reg, "raw"))
		if err != nil {
			return nil, fmt.Errorf("raw pinning: %w", err)
		}
		a, err := raw.New(raw.Config{Artifacts: arts, Fetcher: f, BaseURL: cfg.PublicURL, Mode: mode, Provenance: d.Provenance}, d.formatDeps(deps, core.FormatRaw))
		if err != nil {
			return nil, fmt.Errorf("raw: %w", err)
		}
		out[core.FormatRaw] = a
	}
	if cfg.HasFormat("go") {
		a, err := d.goAdapter(reg, mode, d.formatDeps(deps, core.FormatGo))
		if err != nil {
			return nil, err
		}
		out[core.FormatGo] = a
	}
	if cfg.HasFormat(string(core.FormatTerraformModule)) {
		pc := d.pinningConfig(reg, string(core.FormatTerraformModule))
		pc.MaxSize = 512 << 20
		f, err := pinning.New(pc)
		if err != nil {
			return nil, fmt.Errorf("terraform-module pinning: %w", err)
		}
		key := archiveURLKey(cfg)
		out[core.FormatTerraformModule] = tfmodule.New(tfmodule.Config{
			Upstream: tfmodule.NewUpstream(cfg.TerraformModuleUpstream), Fetcher: f, Provenance: d.Provenance, Sources: d.Provenance,
			Alerter: d.Notifier, BaseURL: cfg.PublicURL, URLKey: key, DefaultFeed: cfg.TerraformModuleDefaultFeed, Mode: mode, Log: d.Log,
		}, d.formatDeps(deps, core.FormatTerraformModule))
	}
	if cfg.HasFormat("helm") {
		a, err := d.helmAdapter(reg, mode, helmVerify, out[core.FormatOCI])
		if err != nil {
			return nil, err
		}
		out[core.FormatHelm] = a
	}
	return out, nil
}

// processModuleURLKey is the archive URL key when none is configured: shared by the enforce and shadow
// adapters of this process only.
var processModuleURLKey = sync.OnceValue(ephemeralKey)

// archiveURLKey signs the archive URLs handed to terraform, which sends no credentials for them: module
// archives, and provider archives when they are not presigned.
func archiveURLKey(cfg config.Config) []byte {
	if cfg.TerraformModuleURLKey != nil {
		return cfg.TerraformModuleURLKey
	}
	return processModuleURLKey()
}

// configureUpstreamHTTP applies the upstream allow/deny lists to every client built afterwards.
func configureUpstreamHTTP(cfg config.Config) error {
	allow, err := upstreamhttp.ParseCIDRs(cfg.UpstreamAllowCIDRs)
	if err != nil {
		return fmt.Errorf("upstream allow CIDRs: %w", err)
	}
	deny, err := upstreamhttp.ParseCIDRs(cfg.UpstreamDenyCIDRs)
	if err != nil {
		return fmt.Errorf("upstream deny CIDRs: %w", err)
	}
	upstreamhttp.SetDefault(upstreamhttp.Options{AllowCIDRs: allow, DenyCIDRs: deny, AllowHTTPHosts: cfg.UpstreamAllowHTTPHosts})
	return nil
}

// keyAlerter notifies when a Terraform namespace is signed by a key other than the pinned ones.
type keyAlerter struct {
	*provenance.KeyStore
	notifier interface {
		SigningKeyChanged(context.Context, *upstream.ErrSigningKeyChanged) error
	}
	log interface {
		ErrorContext(ctx context.Context, msg string, args ...any)
	}
}

func (k *keyAlerter) Observe(ctx context.Context, namespace, fingerprint string) ([]string, bool, error) {
	known, first, err := k.KeyStore.Observe(ctx, namespace, fingerprint)
	if err == nil && !first && len(known) > 0 && !slices.ContainsFunc(known, func(s string) bool { return strings.EqualFold(s, fingerprint) }) {
		ev := &upstream.ErrSigningKeyChanged{Namespace: namespace, Old: known, New: []string{fingerprint}}
		if nerr := k.notifier.SigningKeyChanged(ctx, ev); nerr != nil {
			k.log.ErrorContext(ctx, "signing key change notification", "namespace", namespace, "err", nerr)
		}
	}
	return known, first, err
}

func (d *Deps) goAdapter(reg prometheus.Registerer, mode blocked.Mode, deps core.AdapterDeps) (*gomod.Adapter, error) {
	db, err := gomod.ParseSumDB(d.Config.GoSumDB, upstreamhttp.Default(), d.Log)
	if err != nil {
		return nil, fmt.Errorf("YARDLOCK_GO_SUMDB: %w", err)
	}
	f, err := pinning.New(d.pinningConfig(reg, "go"))
	if err != nil {
		return nil, fmt.Errorf("go pinning: %w", err)
	}
	a, err := gomod.New(gomod.Config{Upstream: d.Config.GoUpstream, SumDB: db, Fetcher: f, BaseURL: d.Config.PublicURL,
		Provenance: d.Provenance, Mode: mode, Logger: d.Log}, deps)
	if err != nil {
		return nil, fmt.Errorf("go: %w", err)
	}
	return a, nil
}
