package lockfile

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type toolsFile struct {
	Tools []struct {
		Name    string `yaml:"name"`
		Version string `yaml:"version"`
		URL     string `yaml:"url"`
		SHA256  string `yaml:"sha256"`
	} `yaml:"tools"`
}

func parseTools(data []byte) ([]Item, []Warning, error) {
	var f toolsFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, invalid("yardlock-tools.yaml: %v", err)
	}
	var (
		items []Item
		warns []Warning
	)
	for i, t := range f.Tools {
		if t.Name == "" || t.Version == "" || t.URL == "" {
			return nil, nil, invalid("tools[%d]: name, version and url are required", i)
		}
		it := Item{Format: core.FormatRaw, Package: t.Name, Version: t.Version, URL: t.URL}
		if t.SHA256 == "" {
			warns = append(warns, Warning{t.Name, "no sha256; the checksum must come from the publisher"})
		} else {
			h := strings.ToLower(strings.TrimPrefix(t.SHA256, "sha256:"))
			if b, err := hex.DecodeString(h); err != nil || len(b) != 32 {
				return nil, nil, invalid("tools[%d]: sha256 must be 64 hex characters", i)
			}
			it.Integrity = "sha256:" + h
		}
		items = append(items, it)
	}
	return items, warns, nil
}
