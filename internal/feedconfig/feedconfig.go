// Package feedconfig parses YARDLOCK_FEEDS_FILE: the declarative per-feed settings that `yardlock serve`
// and `yardlock feeds apply` write to the feeds table.
package feedconfig

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/webroutes"
)

// Spec is one feed. The file lists every feed: a feed in the database but not in the file is only
// removed by an explicit prune.
type Spec struct {
	Name           string
	ApproverGroups []string
	// DefaultTTL is the default approval expiry; zero = never.
	DefaultTTL      time.Duration
	MinReleaseAge   time.Duration
	PromotesFrom    string
	PromotionMode   string
	PromotionMinAge time.Duration
	// Mode and RequireProtectedRef are process settings (config), nil = not set in the file.
	Mode                *blocked.Mode
	RequireProtectedRef *bool
	// Monitor is what a re-scan finding something new on an approved version does; core.DefaultFeedMonitor when unset.
	Monitor core.FeedMonitor
}

// File is the parsed feeds file, sorted by feed name.
type File struct {
	Feeds []Spec
}

// Names lists the feed names in file order.
func (f File) Names() []string {
	out := make([]string, len(f.Feeds))
	for i, s := range f.Feeds {
		out[i] = s.Name
	}
	return out
}

type fileDoc struct {
	Feeds map[string]*specDoc `yaml:"feeds"`
}

type specDoc struct {
	ApproverGroups      *[]string   `yaml:"approver_groups"`
	DefaultTTL          *string     `yaml:"default_ttl"`
	MinReleaseAge       *string     `yaml:"min_release_age"`
	PromotesFrom        string      `yaml:"promotes_from"`
	PromotionMode       string      `yaml:"promotion_mode"`
	PromotionMinAge     string      `yaml:"promotion_min_age"`
	Mode                string      `yaml:"mode"`
	RequireProtectedRef *bool       `yaml:"require_protected_ref"`
	Monitor             *monitorDoc `yaml:"monitor"`
	// ReaderGroups is reserved for per-feed read access (F22, deferred); it must stay empty.
	ReaderGroups []string `yaml:"reader_groups"`
}

type monitorDoc struct {
	NotifyAt    *string `yaml:"notify_at"`
	RevokeAt    *string `yaml:"revoke_at"`
	RevokeAfter string  `yaml:"revoke_after"`
}

var (
	nameRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	groupRe = regexp.MustCompile(`^[^\s,]+$`)
	durRe   = regexp.MustCompile(`^(\d+)([dw])$`)
)

// Load reads and parses path.
func Load(path string) (File, error) { return LoadWith(os.ReadFile, path) }

// LoadWith is Load with an injected file reader.
func LoadWith(readFile func(string) ([]byte, error), path string) (File, error) {
	b, err := readFile(path)
	if err != nil {
		return File{}, fmt.Errorf("feeds file: %w", err)
	}
	f, err := Parse(b)
	if err != nil {
		return File{}, fmt.Errorf("feeds file %s: %w", path, err)
	}
	return f, nil
}

// Parse validates a feeds document and reports every problem found.
func Parse(data []byte) (File, error) {
	var doc fileDoc
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return File{}, errors.New("empty file")
		}
		return File{}, err
	}
	if len(doc.Feeds) == 0 {
		return File{}, errors.New("feeds: at least one feed is required")
	}
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	var out File
	for _, name := range slices.Sorted(maps.Keys(doc.Feeds)) {
		d := doc.Feeds[name]
		if !nameRe.MatchString(name) {
			add("feed %q: name must match %s", name, nameRe)
			continue
		}
		if webroutes.Reserved(name) {
			add("feed %q: name is reserved for a UI or gateway route (%s/...); pick another", name, name)
			continue
		}
		if d == nil {
			add("feed %s: approver_groups, default_ttl and min_release_age are required", name)
			continue
		}
		s := Spec{Name: name, PromotesFrom: d.PromotesFrom, PromotionMode: d.PromotionMode, RequireProtectedRef: d.RequireProtectedRef}
		if d.ApproverGroups == nil {
			add("feed %s: approver_groups is required ([] = nobody may approve)", name)
		} else {
			for _, g := range *d.ApproverGroups {
				if !groupRe.MatchString(g) {
					add("feed %s: approver group %q is empty or contains whitespace/commas", name, g)
				}
			}
			s.ApproverGroups = slices.Compact(slices.Sorted(slices.Values(*d.ApproverGroups)))
		}
		if len(d.ReaderGroups) > 0 {
			add("feed %s: reader_groups is reserved (per-feed read access is not implemented) and must be empty", name)
		}
		if d.DefaultTTL == nil {
			add("feed %s: default_ttl is required (\"never\" = no expiry)", name)
		} else if *d.DefaultTTL != "never" {
			ttl, err := parseDuration(*d.DefaultTTL)
			if err != nil || ttl <= 0 {
				add("feed %s: default_ttl %q must be a positive duration (e.g. 30d, 2w, 36h) or never", name, *d.DefaultTTL)
			}
			s.DefaultTTL = ttl
		}
		if d.MinReleaseAge == nil {
			add("feed %s: min_release_age is required (0 = no gate)", name)
		} else if !validDur(*d.MinReleaseAge) {
			add("feed %s: min_release_age %q is not a duration", name, *d.MinReleaseAge)
		} else {
			s.MinReleaseAge, _ = parseDuration(*d.MinReleaseAge)
		}
		if d.PromotionMinAge != "" {
			if !validDur(d.PromotionMinAge) {
				add("feed %s: promotion_min_age %q is not a duration", name, d.PromotionMinAge)
			}
			s.PromotionMinAge, _ = parseDuration(d.PromotionMinAge)
		}
		switch s.PromotionMode {
		case "":
			s.PromotionMode = "manual"
		case "manual", "auto":
		default:
			add("feed %s: promotion_mode %q must be manual or auto", name, s.PromotionMode)
		}
		if s.PromotionMode == "auto" && s.PromotesFrom == "" {
			add("feed %s: promotion_mode auto needs promotes_from", name)
		}
		if d.Mode != "" {
			m, err := blocked.ParseMode(d.Mode)
			if err != nil {
				add("feed %s: mode %q must be enforce or shadow", name, d.Mode)
			}
			s.Mode = &m
		}
		s.Monitor = parseMonitor(name, d.Monitor, add)
		out.Feeds = append(out.Feeds, s)
	}
	errs = append(errs, checkPromotion(doc, out)...)
	if len(errs) > 0 {
		return File{}, errors.Join(errs...)
	}
	return out, nil
}

func parseMonitor(feed string, d *monitorDoc, add func(string, ...any)) core.FeedMonitor {
	m := core.DefaultFeedMonitor()
	if d == nil {
		return m
	}
	level := func(key string, p *string, into *core.Severity) {
		if p == nil {
			return
		}
		l, err := core.ParseMonitorLevel(*p)
		if err != nil {
			add("feed %s: monitor.%s %q must be none, low, medium, high or critical", feed, key, *p)
			return
		}
		*into = l
	}
	level("notify_at", d.NotifyAt, &m.NotifyAt)
	level("revoke_at", d.RevokeAt, &m.RevokeAt)
	if d.RevokeAfter != "" {
		if !validDur(d.RevokeAfter) {
			add("feed %s: monitor.revoke_after %q is not a duration", feed, d.RevokeAfter)
		}
		m.RevokeAfter, _ = parseDuration(d.RevokeAfter)
		if m.RevokeAfter > 0 && m.RevokeAt == core.SeverityUnknown {
			add("feed %s: monitor.revoke_after needs monitor.revoke_at", feed)
		}
	}
	return m
}

// checkPromotion rejects promotes_from naming an unknown feed, itself, or forming a cycle.
func checkPromotion(doc fileDoc, f File) []error {
	var errs []error
	from := map[string]string{}
	for _, s := range f.Feeds {
		if s.PromotesFrom == "" {
			continue
		}
		if _, ok := doc.Feeds[s.PromotesFrom]; !ok {
			errs = append(errs, fmt.Errorf("feed %s: promotes_from %q is not a feed in this file", s.Name, s.PromotesFrom))
			continue
		}
		from[s.Name] = s.PromotesFrom
	}
	for _, s := range f.Feeds {
		seen := map[string]bool{s.Name: true}
		for cur := from[s.Name]; cur != ""; cur = from[cur] {
			if seen[cur] {
				errs = append(errs, fmt.Errorf("feed %s: promotes_from forms a cycle", s.Name))
				break
			}
			seen[cur] = true
		}
	}
	return errs
}

func validDur(s string) bool {
	d, err := parseDuration(s)
	return err == nil && d >= 0
}

// parseDuration accepts "0", "7d", "2w" and Go durations ("36h", "90m").
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "0" {
		return 0, nil
	}
	if m := durRe.FindStringSubmatch(s); m != nil {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, err
		}
		unit := 24 * time.Hour
		if m[2] == "w" {
			unit *= 7
		}
		return time.Duration(n) * unit, nil
	}
	return time.ParseDuration(s)
}

// FormatDuration renders d the way the file accepts it, preferring whole days.
func FormatDuration(d time.Duration) string {
	switch {
	case d == 0:
		return "0"
	case d%(24*time.Hour) == 0:
		return strconv.FormatInt(int64(d/(24*time.Hour)), 10) + "d"
	}
	return d.String()
}
