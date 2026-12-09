package auth

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

// Group sources, as the users API reports them.
const (
	SourceIdP      = "idp"
	SourceStatic   = "static"
	SourceAssigned = "assigned"
)

// GroupResolver reads a user's groups from an external directory (e.g. Google Workspace). Errors are
// treated as the IdP being unavailable: the session keeps its groups for at most MaxGroupStaleness.
type GroupResolver interface {
	Groups(ctx context.Context, email string) ([]string, error)
}

// StaticGroups maps verified emails and email domains to groups from a YAML file:
//
//	users:   {alice@example.com: [prod-approvers]}
//	domains: {example.com: [developers]}
//
// The file is re-read when its modification time or size changes, so an edit applies at the next re-check.
type StaticGroups struct {
	path string

	mu      sync.Mutex
	modTime time.Time
	size    int64
	doc     staticDoc
}

type staticDoc struct {
	Users   map[string][]string `yaml:"users"`
	Domains map[string][]string `yaml:"domains"`
}

func LoadStaticGroups(path string) (*StaticGroups, error) {
	s := &StaticGroups{path: path}
	if err := s.reload(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *StaticGroups) reload() error {
	fi, err := os.Stat(s.path)
	if err != nil {
		return fmt.Errorf("auth: static groups: %w", err)
	}
	if fi.ModTime().Equal(s.modTime) && fi.Size() == s.size {
		return nil
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("auth: static groups: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var d staticDoc
	if err := dec.Decode(&d); err != nil && len(bytes.TrimSpace(b)) > 0 {
		return fmt.Errorf("auth: static groups %s: %w", s.path, err)
	}
	norm := staticDoc{Users: map[string][]string{}, Domains: map[string][]string{}}
	for k, v := range d.Users {
		norm.Users[strings.ToLower(strings.TrimSpace(k))] = v
	}
	for k, v := range d.Domains {
		norm.Domains[strings.ToLower(strings.TrimSpace(k))] = v
	}
	s.doc, s.modTime, s.size = norm, fi.ModTime(), fi.Size()
	return nil
}

// Groups returns the groups of a verified email: its own entry plus its domain's.
func (s *StaticGroups) Groups(_ context.Context, email string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return nil, err
	}
	email = strings.ToLower(email)
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return nil, nil
	}
	return union(s.doc.Users[email], s.doc.Domains[domain]), nil
}

func union(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, g := range l {
			if g != "" && !slices.Contains(out, g) {
				out = append(out, g)
			}
		}
	}
	return out
}
