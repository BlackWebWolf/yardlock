package core

import (
	"fmt"
	"slices"
)

// ChainTo is the promotes_from chain ending at target, head first.
func ChainTo(feeds []Feed, target string) ([]string, error) {
	byID := make(map[ID]Feed, len(feeds))
	var cur *Feed
	for i, f := range feeds {
		byID[f.ID] = f
		if f.Name == target {
			cur = &feeds[i]
		}
	}
	if cur == nil {
		return nil, fmt.Errorf("%w: unknown feed %s", ErrInvalid, target)
	}
	path := []string{cur.Name}
	for cur.PromotesFrom != nil {
		src, ok := byID[*cur.PromotesFrom]
		if !ok || slices.Contains(path, src.Name) {
			return nil, fmt.Errorf("%w: feed %s has a broken promotes_from chain", ErrInvalid, target)
		}
		path = append(path, src.Name)
		cur = &src
	}
	slices.Reverse(path)
	return path, nil
}

// ResolveTarget picks a request's target feed. An explicit target must lie downstream of every named feed.
// Without one, the deepest named feed (every other one must be on its chain) is followed downstream to the
// end of its chain; with no feeds named, the single chain head is the start. A fork on the way is ambiguous.
func ResolveTarget(feeds []Feed, named []string, target string) (string, error) {
	chains := make(map[string][]string, len(named))
	for _, n := range named {
		c, err := ChainTo(feeds, n)
		if err != nil {
			return "", err
		}
		chains[n] = c
	}
	if target != "" {
		path, err := ChainTo(feeds, target)
		if err != nil {
			return "", err
		}
		for _, n := range named {
			if !slices.Contains(path, n) {
				return "", fmt.Errorf("%w: feed %s is not on the promotion chain to %s", ErrInvalid, n, target)
			}
		}
		return target, nil
	}
	start := ""
	for _, n := range named {
		switch {
		case start == "" || slices.Contains(chains[n], start):
			start = n
		case !slices.Contains(chains[start], n):
			return "", fmt.Errorf("%w: feeds %s and %s are on different promotion chains; name a target", ErrInvalid, start, n)
		}
	}
	if start == "" {
		var heads []string
		for _, f := range feeds {
			if f.PromotesFrom == nil {
				heads = append(heads, f.Name)
			}
		}
		if len(heads) != 1 {
			return "", fmt.Errorf("%w: several promotion chains exist; name a target", ErrInvalid)
		}
		start = heads[0]
	}
	byName := make(map[string]Feed, len(feeds))
	for _, f := range feeds {
		byName[f.Name] = f
	}
	for seen := map[string]bool{start: true}; ; {
		var next []string
		for _, f := range feeds {
			if f.PromotesFrom != nil && *f.PromotesFrom == byName[start].ID {
				next = append(next, f.Name)
			}
		}
		switch {
		case len(next) == 0:
			return start, nil
		case len(next) > 1:
			slices.Sort(next)
			return "", fmt.Errorf("%w: feed %s promotes into %v; name a target", ErrInvalid, start, next)
		case seen[next[0]]:
			return "", fmt.Errorf("%w: feed %s has a broken promotes_from chain", ErrInvalid, start)
		}
		start = next[0]
		seen[start] = true
	}
}
