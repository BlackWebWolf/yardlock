package npmheur

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"regexp"
	"strings"
)

var errLimit = errors.New("npmheur: archive limit exceeded")

// Limits bound hostile archives; zero fields take the defaults.
type Limits struct {
	MaxCompressed int64 // bytes read from the tarball
	MaxTotal      int64 // uncompressed tar stream bytes
	MaxFile       int64 // per-file bytes scanned; larger files are skipped
	MaxEntries    int
}

func (l Limits) withDefaults() Limits {
	if l.MaxCompressed <= 0 {
		l.MaxCompressed = 128 << 20
	}
	if l.MaxTotal <= 0 {
		l.MaxTotal = 512 << 20
	}
	if l.MaxFile <= 0 {
		l.MaxFile = 4 << 20
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = 20000
	}
	return l
}

type hit struct {
	File string
	Line int
}

type analysis struct {
	scripts map[string]string
	signals map[string][]hit
	unsafe  []string
}

const maxHits = 3

func (a *analysis) add(id, file string, line int) {
	if len(a.signals[id]) < maxHits {
		a.signals[id] = append(a.signals[id], hit{file, line})
	}
}

// capReader fails with errLimit instead of silently truncating.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var b [1]byte
		n, err := c.r.Read(b[:])
		if n > 0 {
			return 0, errLimit
		}
		return 0, err
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

func unsafePath(name string) bool {
	if name == "" || strings.ContainsAny(name, "\x00\\") || strings.HasPrefix(name, "/") {
		return true
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return true
		}
	}
	return len(name) > 1 && name[1] == ':'
}

var scriptKeys = []string{"preinstall", "install", "postinstall", "prepare"}

func analyze(r io.Reader, lim Limits) (*analysis, error) {
	lim = lim.withDefaults()
	zr, err := gzip.NewReader(&capReader{r, lim.MaxCompressed})
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	defer func() { _ = zr.Close() }()
	tr := tar.NewReader(&capReader{zr, lim.MaxTotal})
	an := &analysis{scripts: map[string]string{}, signals: map[string][]hit{}}
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return an, nil
		}
		if err != nil {
			return nil, tarErr(err)
		}
		if n >= lim.MaxEntries {
			return nil, fmt.Errorf("%w: more than %d entries", errLimit, lim.MaxEntries)
		}
		if unsafePath(h.Name) {
			an.unsafe = append(an.unsafe, h.Name)
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size > lim.MaxFile {
			continue
		}
		_, rel, ok := strings.Cut(path.Clean(h.Name), "/")
		if !ok {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, tarErr(err)
		}
		if rel == "package.json" {
			parseManifest(an, data)
		} else {
			scanSource(an, rel, data)
		}
	}
}

func tarErr(err error) error {
	if errors.Is(err, errLimit) {
		return err
	}
	return fmt.Errorf("tar: %w", err)
}

func parseManifest(an *analysis, data []byte) {
	var m struct {
		Scripts map[string]any `json:"scripts"`
	}
	if json.Unmarshal(data, &m) != nil {
		return
	}
	for _, k := range scriptKeys {
		if s, ok := m.Scripts[k].(string); ok {
			an.scripts[k] = s
		}
	}
}

const mod = `['"](?:node:)?`

type lineRule struct {
	id string
	re *regexp.Regexp
}

var lineRules = []lineRule{
	{"child-process", regexp.MustCompile(`(?:require\(\s*|from\s+|import\s+)` + mod + `child_process['"]`)},
	{"eval", regexp.MustCompile(`\beval\s*\(|\bnew\s+Function\s*\(`)},
	{"network", regexp.MustCompile(`(?:require\(\s*|from\s+|import\s+)` + mod + `(?:https?|net|dns|tls|dgram)['"]|\bfetch\s*\(\s*['"\x60]https?:`)},
	{"env-bulk", regexp.MustCompile(`process\.env(?:$|[^.\[\w$])`)},
	{"sensitive-file", regexp.MustCompile(`\.npmrc|\.ssh\b|id_rsa|\.aws[/\\]credentials|['"\x60/]\.env(?:\.\w+)?['"\x60]`)},
}

var (
	b64Re  = regexp.MustCompile(`\batob\s*\(|\bbase64\b`)
	execRe = regexp.MustCompile(`\beval\s*\(|\bFunction\s*\(|\bexec(?:Sync|File)?\s*\(|\bspawn(?:Sync)?\s*\(|\bvm\.run\w*\(`)
)

const (
	b64Window   = 10
	blobMinLine = 1000
	blobEntropy = 5.2
)

var sourceExt = map[string]bool{".js": true, ".cjs": true, ".mjs": true, ".jsx": true, ".ts": true, ".tsx": true, ".sh": true}

func inDist(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		switch seg {
		case "dist", "build", "umd", "esm", "cjs":
			return true
		}
	}
	return false
}

func scanSource(an *analysis, rel string, data []byte) {
	if !sourceExt[path.Ext(rel)] {
		return
	}
	blobs := !inDist(rel)
	lastB64 := -b64Window - 1
	for i, line := range bytes.Split(data, []byte{'\n'}) {
		i++
		if blobs && len(line) >= blobMinLine && entropy(line) >= blobEntropy {
			an.add("obfuscated", rel, i)
		}
		for _, r := range lineRules {
			if r.re.Match(line) {
				an.add(r.id, rel, i)
			}
		}
		if b64Re.Match(line) {
			lastB64 = i
		}
		if i-lastB64 <= b64Window && execRe.Match(line) {
			an.add("base64-exec", rel, i)
		}
	}
}

func entropy(b []byte) float64 {
	var c [256]int
	for _, x := range b {
		c[x]++
	}
	var e float64
	n := float64(len(b))
	for _, k := range c {
		if k > 0 {
			p := float64(k) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}
