// Package sbom renders a feed's inventory as a CycloneDX 1.6 JSON document: one component per version that may
// be used in the feed, with its pinned digest and the evidence of its approval as properties.
package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Options describe the document around the components.
type Options struct {
	Feed string
	At   time.Time
	// RequestURL returns the web UI link of a request; nil omits yardlock:request.
	RequestURL func(core.ID) string
}

type Document struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     Metadata    `json:"metadata"`
	Components   []Component `json:"components"`
}

type Metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      Tools      `json:"tools"`
	Component  Component  `json:"component"`
	Properties []Property `json:"properties,omitempty"`
}

type Tools struct {
	Components []Component `json:"components"`
}

type Component struct {
	Type        string     `json:"type"`
	BOMRef      string     `json:"bom-ref,omitempty"`
	Group       string     `json:"group,omitempty"`
	Name        string     `json:"name"`
	Version     string     `json:"version,omitempty"`
	Description string     `json:"description,omitempty"`
	PURL        string     `json:"purl,omitempty"`
	Hashes      []Hash     `json:"hashes,omitempty"`
	Properties  []Property `json:"properties,omitempty"`
}

type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Build renders entries, which come from catalog.FeedInventory. The serial number is derived from the feed,
// the time and the components, so the same inventory at the same time gives the same document.
func Build(entries []catalog.InventoryEntry, o Options) Document {
	at := o.At.UTC().Format(time.RFC3339)
	doc := Document{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Metadata: Metadata{
			Timestamp: at,
			Tools:     Tools{Components: []Component{{Type: "application", Name: "yardlock"}}},
			Component: Component{Type: "application", BOMRef: "feed:" + o.Feed, Name: o.Feed,
				Description: "Versions that may be used from the Yardlock feed " + o.Feed},
			Properties: []Property{{Name: "yardlock:feed", Value: o.Feed}},
		},
		Components: make([]Component, 0, len(entries)),
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\n%s\n", o.Feed, at)
	for _, e := range entries {
		c := component(e, o)
		_, _ = fmt.Fprintf(h, "%s\n", c.BOMRef)
		doc.Components = append(doc.Components, c)
	}
	doc.SerialNumber = "urn:uuid:" + uuid(h.Sum(nil))
	return doc
}

// uuid formats the first 16 bytes of sum as a version 8 (custom) UUID.
func uuid(sum []byte) string {
	b := make([]byte, 16)
	copy(b, sum)
	b[6] = b[6]&0x0f | 0x80
	b[8] = b[8]&0x3f | 0x80
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

func component(e catalog.InventoryEntry, o Options) Component {
	v := e.Version
	group, name := split(v.Ref.Name)
	c := Component{Type: componentType(v.Ref.Format), BOMRef: fmt.Sprintf("yardlock:version:%d", v.ID),
		Group: group, Name: name, Version: v.Name, PURL: purl(e)}
	if v.Ref.Format == core.FormatOCI {
		c.Group, c.Name = "", v.Ref.Name
		if len(e.Tags) > 0 {
			c.Version = e.Tags[0]
		}
	}
	if hh, ok := hash(v.Digest); ok {
		c.Hashes = []Hash{hh}
	}
	props := []Property{{Name: "yardlock:format", Value: string(v.Ref.Format)}}
	add := func(n, val string) {
		if val != "" {
			props = append(props, Property{Name: n, Value: val})
		}
	}
	if v.Ref.Format == core.FormatOCI {
		add("yardlock:digest", v.Name)
		for _, t := range e.Tags {
			add("yardlock:tag", t)
		}
	}
	for _, f := range e.Files {
		add("yardlock:file", f.Path+" "+string(f.Digest))
	}
	add("yardlock:approved_at", stamp(&e.ApprovedAt))
	add("yardlock:approved_by", e.Decision.Decider.Display)
	add("yardlock:decision", string(e.Decision.Kind))
	add("yardlock:decision_reason", e.Decision.Reason)
	add("yardlock:promoted_from", e.PromotedFrom)
	for _, r := range e.Rules {
		add("yardlock:policy_reason", r)
	}
	if e.RequestID != 0 {
		add("yardlock:request_id", fmt.Sprint(e.RequestID))
		if o.RequestURL != nil {
			add("yardlock:request", o.RequestURL(e.RequestID))
		}
		add("yardlock:requested_by", e.Requester)
		add("yardlock:request_reason", e.RequesterReason)
	}
	add("yardlock:expires_at", stamp(v.ExpiresAt))
	add("yardlock:upstream_published_at", stamp(v.UpstreamPublishedAt))
	add("yardlock:last_pulled", stamp(e.LastPulled))
	c.Properties = props
	return c
}

func stamp(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func componentType(f core.Format) string {
	switch f {
	case core.FormatOCI:
		return "container"
	case core.FormatTerraform, core.FormatRaw:
		return "application"
	}
	return "library"
}

// split cuts a package name at its last slash into a CycloneDX group and name.
func split(name string) (string, string) {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[:i], name[i+1:]
	}
	return "", name
}

var hashAlgs = map[string]string{"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "sha1": "SHA-1"}

func hash(d core.Digest) (Hash, bool) {
	algo, hx, ok := strings.Cut(string(d), ":")
	name, known := hashAlgs[algo]
	if !ok || !known {
		return Hash{}, false
	}
	return Hash{Alg: name, Content: hx}, true
}

// purl is the package URL of a version (https://github.com/package-url/purl-spec). npm, Go and OCI use their
// own purl types; Terraform, Helm and raw artifacts, which have none, use pkg:generic with the format as a
// qualifier.
func purl(e catalog.InventoryEntry) string {
	v := e.Version
	switch v.Ref.Format {
	case core.FormatNPM:
		ns, name := split(v.Ref.Name)
		return "pkg:npm/" + segments(ns) + sep(ns) + esc(name) + "@" + esc(v.Name)
	case core.FormatGo:
		ns, name := split(v.Ref.Name)
		return "pkg:golang/" + segments(ns) + sep(ns) + esc(name) + "@" + esc(v.Name)
	case core.FormatOCI:
		repo := v.Ref.Name
		_, last := split(repo)
		out := "pkg:oci/" + esc(strings.ToLower(last)) + "@" + esc(v.Name) + "?repository_url=" + esc(repo)
		if len(e.Tags) > 0 {
			out += "&tag=" + esc(e.Tags[0])
		}
		return out
	}
	ns, name := split(v.Ref.Name)
	return "pkg:generic/" + segments(ns) + sep(ns) + esc(name) + "@" + esc(v.Name) + "?type=" + esc(string(v.Ref.Format))
}

func sep(ns string) string {
	if ns == "" {
		return ""
	}
	return "/"
}

func segments(ns string) string {
	if ns == "" {
		return ""
	}
	parts := strings.Split(ns, "/")
	for i, p := range parts {
		parts[i] = esc(p)
	}
	return strings.Join(parts, "/")
}

// esc percent-encodes everything except unreserved characters, as purl components require ("@" in an npm
// scope becomes %40, ":" in a digest becomes %3A).
func esc(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}
