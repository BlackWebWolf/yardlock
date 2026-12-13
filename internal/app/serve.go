package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/api"
	"github.com/BlackWebWolf/yardlock/internal/approval"
	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/auth/pgsession"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
	"github.com/BlackWebWolf/yardlock/internal/pipeline"
	"github.com/BlackWebWolf/yardlock/internal/policy"
	"github.com/BlackWebWolf/yardlock/internal/scan"
	"github.com/BlackWebWolf/yardlock/internal/server"
)

// GatewayOptions are the serve-role seams.
type GatewayOptions struct {
	Options
	// Tokens replaces the store loaded from YARDLOCK_API_TOKENS_FILE.
	Tokens auth.TokenStore
	// Hooks run after the notifier on API mutations.
	Hooks []api.Hooks
	// Routes mounts extra routes behind authentication.
	Routes func(r chi.Router)
}

// Gateway is the wired `yardlock serve` process.
type Gateway struct {
	*Deps
	Server   *server.Server
	Policy   *policy.Engine
	Adapters Adapters
	// Watcher fans out feed changes; adapters that cache feed views subscribe to it.
	Watcher *approval.Watcher

	modes  *feedModes
	wg     sync.WaitGroup
	cancel context.CancelFunc
}

func NewGateway(ctx context.Context, cfg config.Config, log *slog.Logger, o GatewayOptions) (*Gateway, error) {
	if err := cfg.Require(config.RoleServe); err != nil {
		return nil, err
	}
	d, err := open(ctx, cfg, config.RoleServe, log, o.Options)
	if err != nil {
		return nil, err
	}
	g := &Gateway{Deps: d}
	if err := g.build(ctx, o); err != nil {
		d.Close()
		return nil, err
	}
	return g, nil
}

func (g *Gateway) build(ctx context.Context, o GatewayOptions) error {
	cfg, log := g.Config, g.Log
	var err error
	if g.Policy, err = openPolicy(g.Deps); err != nil {
		return err
	}
	tokens := o.Tokens
	if tokens == nil {
		if tokens, err = loadTokens(ctx, cfg.APITokensFile); err != nil {
			return err
		}
	}
	sessions := &pgsession.Store{Pool: g.Pool, Audit: audit.AppendTx}
	routes, err := buildAuth(ctx, cfg, log, authDeps{
		tokens: tokens, personal: &pgsession.Tokens{Pool: g.Pool, Audit: audit.AppendTx}, sessions: sessions, directory: &pgsession.Directory{Pool: g.Pool, Audit: audit.AppendTx},
		approverFeeds: g.approverFeeds, approverGroups: g.approverGroups,
	})
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	ociAuth := &oci.AuthConfig{Verifier: routes.Auth, Key: cfg.OCITokenKey, BaseURL: cfg.PublicURL, AllowAnonymous: cfg.OCIAnonymousPull,
		AnonymousCIDRs: cfg.OCIAnonymousPullCIDRs, AnonymousFeeds: cfg.OCIAnonymousPullFeeds, TrustedProxies: cfg.TrustedProxies}
	if cfg.OCITokenKey == nil {
		// Anonymous-only: the token endpoint still needs a signing key, so use an ephemeral one.
		ociAuth.Key = ephemeralKey()
	}
	if err := g.applyFeedsFile(ctx, log); err != nil {
		return err
	}
	if err := g.checkFeedModes(ctx); err != nil {
		return err
	}
	g.modes = &feedModes{env: cfg.FeedModes, protected: cfg.ProtectedRefFeeds, allowProtected: cfg.AllowShadowProtected,
		list: g.Catalog.ListFeeds, log: log}
	if err := g.modes.refresh(ctx); err != nil {
		return err
	}
	reg := g.Telemetry.Registry
	if g.Adapters, err = g.buildAdapters(reg, ociAuth, g.modes); err != nil {
		return err
	}
	if cfg.HasFormat(string(core.FormatTerraformModule)) && cfg.TerraformModuleURLKey == nil {
		log.Warn("YARDLOCK_TERRAFORM_MODULE_URL_KEY is not set: module archive URLs work only on the replica that issued them")
	}
	if err := g.registerPackages(ctx); err != nil {
		return err
	}
	trusted, err := trustedKeys(cfg.ScanTrustedKeys)
	if err != nil {
		return err
	}
	a := api.New(api.Options{
		Catalog: g.Catalog, Flow: g.Catalog, Hooks: multiHooks(append([]api.Hooks{g.Notifier, pipeline.RequestHook{Queue: g.Queue}, g.decisions}, o.Hooks...)),
		Logger: log, Now: g.Now, VerifyScan: verifier(trusted), Audit: g.Audit, AuditGroups: cfg.AuditGroups, Notifier: g.Notifier,
		Promoter: g.promotions(g.Policy, trusted), ProtectedRefFeeds: cfg.ProtectedRefFeeds, RevokerGroups: cfg.RevokerGroups,
		Discover: g.discover, PublicURL: cfg.PublicURL,
	})
	var spa http.Handler
	if cfg.WebDir != "" {
		if spa, err = webHandler(cfg.WebDir); err != nil {
			return err
		}
	}
	mount := func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(api.JSONErrors, routes.Protect)
			a.Mount(r)
			if o.Routes != nil {
				o.Routes(r)
			}
		})
		r.Group(func(r chi.Router) {
			if spa != nil {
				r.Use(uiFirst(spa))
			}
			r.Use(routes.Auth.Middleware)
			for _, f := range []core.Format{core.FormatTerraform, core.FormatNPM, core.FormatRaw, core.FormatGo, core.FormatTerraformModule} {
				if ad, ok := g.Adapters[f]; ok {
					ad.Mount(r)
				}
			}
		})
		if ad, ok := g.Adapters[core.FormatHelm]; ok {
			r.Group(func(r chi.Router) {
				if spa != nil {
					r.Use(uiFirst(spa))
				}
				r.Use(basicAsBearer, routes.Auth.Middleware)
				ad.Mount(r)
			})
		}
		if ad, ok := g.Adapters[core.FormatOCI]; ok {
			ad.Mount(r)
		}
		g.mountPublic(r)
	}
	g.Server = server.New(server.Options{
		Auth: routes, Addr: cfg.ListenAddr, MetricsAddr: cfg.MetricsAddr,
		RequestTimeout: cfg.RequestTimeout, ShutdownTimeout: cfg.ShutdownTimeout, Logger: log,
		Routes: mount, NotFound: spa, Registry: reg, Metrics: g.Telemetry.Handler(),
	})
	for name, fn := range g.readiness() {
		g.Server.AddReadiness(name, fn)
	}
	g.Watcher = &approval.Watcher{Pool: g.Pool, Interval: cfg.FeedWatchInterval, Log: log}
	return nil
}

// Handler is the main HTTP handler, for in-process use.
func (g *Gateway) Handler() http.Handler { return g.Server.Handler() }

// Start runs the background loops (policy reload, feed-change watcher, feed modes) until Close.
func (g *Gateway) Start(ctx context.Context) {
	ctx, g.cancel = context.WithCancel(ctx)
	modes := func(ctx context.Context) error { return g.modes.run(ctx, g.Config.FeedWatchInterval) }
	for _, run := range []func(context.Context) error{g.Policy.Run, g.Watcher.Run, modes} {
		g.wg.Go(func() {
			if err := run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				g.Log.Error("background loop stopped", "err", err)
			}
		})
	}
}

// Run serves until ctx ends or a signal arrives, then shuts everything down.
func (g *Gateway) Run(ctx context.Context) error {
	g.Start(ctx)
	defer g.Close()
	return g.Server.Run(ctx)
}

// Close stops the background loops and releases the pool.
func (g *Gateway) Close() {
	if g.cancel != nil {
		g.cancel()
	}
	g.wg.Wait()
	g.Deps.Close()
}

func (g *Gateway) approverFeeds(ctx context.Context, p core.Principal) ([]string, error) {
	feeds, err := g.Catalog.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range feeds {
		if slices.ContainsFunc(f.ApproverGroups, func(gr string) bool { return slices.Contains(p.Groups, gr) }) {
			out = append(out, f.Name)
		}
	}
	return out, nil
}

func (g *Gateway) approverGroups(ctx context.Context) (map[string][]string, error) {
	feeds, err := g.Catalog.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, f := range feeds {
		for _, gr := range f.ApproverGroups {
			out[gr] = append(out[gr], f.Name)
		}
	}
	return out, nil
}

type registerer interface {
	Register(ctx context.Context) error
}

// registerPackages lets adapters with a configured package list (raw tools) record it, so the catalog lists
// them before any version is downloaded.
func (g *Gateway) registerPackages(ctx context.Context) error {
	for _, ad := range g.Adapters {
		if fm, ok := ad.(*feedModeAdapter); ok {
			ad = fm.FormatAdapter
		}
		if r, ok := ad.(registerer); ok {
			if err := r.Register(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// publicMounter is an adapter with routes that authenticate themselves (signed URLs for clients that send no
// credentials); they are mounted outside the authenticated group.
type publicMounter interface {
	MountPublic(r core.Router)
}

func (g *Gateway) mountPublic(r chi.Router) {
	for _, ad := range g.Adapters {
		if fm, ok := ad.(*feedModeAdapter); ok {
			ad = fm.FormatAdapter
		}
		if p, ok := ad.(publicMounter); ok {
			p.MountPublic(r)
		}
	}
}

type discoverer interface {
	Discover(ctx context.Context, k core.VersionKey) (core.Version, error)
}

// discover lets a request name a version the catalog has not seen (checked upstream, nothing downloaded), so a
// lockfile, the web form or an agent can request versions no client has fetched yet.
func (g *Gateway) discover(ctx context.Context, k core.VersionKey) (core.Version, error) {
	ad := g.Adapters[k.Ref.Format]
	if fm, ok := ad.(*feedModeAdapter); ok {
		ad = fm.FormatAdapter
	}
	d, ok := ad.(discoverer)
	if !ok {
		return core.Version{}, fmt.Errorf("%w: %s", core.ErrNotFound, k)
	}
	return d.Discover(ctx, k)
}

// promotions is the F09 gate shared by manual (API) and automatic (feed_promote job) promotion.
func (d *Deps) promotions(pol core.PolicyEngine, trusted map[string]ed25519.PublicKey) *approval.Promotions {
	return &approval.Promotions{Store: d.Catalog, Policy: pol, VerifyScan: verifier(trusted), Notifier: d.Notifier, Now: d.Now, Log: d.Log}
}

// enabledFormats are the configured formats; the policy needs a required_scanners entry for each.
func enabledFormats(c config.Config) []core.Format {
	out := make([]core.Format, 0, len(c.Formats))
	for _, f := range c.Formats {
		out = append(out, core.Format(f))
	}
	return out
}

func openPolicy(d *Deps) (*policy.Engine, error) {
	trusted, err := trustedKeys(d.Config.ScanTrustedKeys)
	if err != nil {
		return nil, err
	}
	reloaded := policyReloads(d.meter())
	e, err := policy.Open(d.Config.PolicyFile, policy.Options{
		Logger: d.Log, PollInterval: d.Config.PolicyPollInterval, VerifyScan: verifier(trusted), Checks: d.Config.Registry(),
		Formats: enabledFormats(d.Config),
		Baseline: func(ctx context.Context, feed core.Feed, ref core.PackageRef) ([]string, error) {
			pkg, err := d.Catalog.GetPackage(ctx, ref)
			if isNotFound(err) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			vs, err := d.Catalog.ApprovedVersions(ctx, feed.Name, pkg.ID, d.Now())
			if err != nil {
				return nil, err
			}
			names := make([]string, len(vs))
			for i, v := range vs {
				names[i] = v.Name
			}
			return names, nil
		},
		OnReload: func(err error) {
			reloaded(err)
			if err != nil {
				d.Log.Error("policy reload failed; keeping previous rules", "err", err)
			}
		},
	})
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return e, nil
}

func ephemeralKey() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

func trustedKeys(hexKeys []string) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	for _, h := range hexKeys {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("scan trusted key %q: not a hex Ed25519 public key", h)
		}
		pub := ed25519.PublicKey(b)
		out[scan.KeyID(pub)] = pub
	}
	return out, nil
}

func verifier(keys map[string]ed25519.PublicKey) func(core.ScanVerdict) bool {
	return func(v core.ScanVerdict) bool {
		pub, ok := keys[v.KeyID]
		return ok && scan.VerifyVerdict(pub, v) == nil
	}
}

type multiHooks []api.Hooks

func (m multiHooks) OnRequestCreated(ctx context.Context, r core.Request) error {
	var errs []error
	for _, h := range m {
		errs = append(errs, h.OnRequestCreated(ctx, r))
	}
	return errors.Join(errs...)
}

func (m multiHooks) OnRequestCompleted(ctx context.Context, r core.Request) error {
	var errs []error
	for _, h := range m {
		errs = append(errs, h.OnRequestCompleted(ctx, r))
	}
	return errors.Join(errs...)
}

func (m multiHooks) OnDecision(ctx context.Context, e core.DecisionEvent) error {
	var errs []error
	for _, h := range m {
		errs = append(errs, h.OnDecision(ctx, e))
	}
	return errors.Join(errs...)
}
