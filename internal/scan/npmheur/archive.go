package npmheur

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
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
	// Prior: the baseline version has the same rule on the same line text of the same file
	// (on a minified line, anywhere in the same file).
	Prior bool
}

// seenKey identifies where a rule matched; sum is 0 for minified lines, whose text changes every build.
type seenKey struct {
	file string
	sum  uint64
}

type analysis struct {
	scripts map[string]string
	signals map[string][]hit // per rule at most maxHits new and maxHits prior hits
	unsafe  []string
	// base is the analysed previous version; record keeps seen so this analysis can be a base.
	base   *analysis
	record bool
	seen   map[string]map[seenKey]bool
	nSeen  int
}

const (
	maxHits = 3
	maxSeen = 100000
)

func newAnalysis(base *analysis, record bool) *analysis {
	return &analysis{scripts: map[string]string{}, signals: map[string][]hit{}, base: base, record: record,
		seen: map[string]map[seenKey]bool{}}
}

func (a *analysis) add(id, file string, line int, text []byte) {
	k := seenKey{file: file}
	if len(text) < blobMinLine {
		h := fnv.New64a()
		_, _ = h.Write(bytes.TrimSpace(text))
		k.sum = h.Sum64() | 1
	}
	if a.record && a.nSeen < maxSeen && !a.seen[id][k] {
		if a.seen[id] == nil {
			a.seen[id] = map[seenKey]bool{}
		}
		a.seen[id][k] = true
		a.nSeen++
	}
	prior := a.base != nil && a.base.seen[id][k]
	n := 0
	for _, h := range a.signals[id] {
		if h.Prior == prior {
			n++
		}
	}
	if n < maxHits {
		a.signals[id] = append(a.signals[id], hit{file, line, prior})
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

// analyze reads one tarball; hits are classified against base (nil = nothing to compare) and, when record is set,
// remembered so the result can serve as the base of a later version.
func analyze(r io.Reader, lim Limits, base *analysis, record bool) (*analysis, error) {
	lim = lim.withDefaults()
	zr, err := gzip.NewReader(&capReader{r, lim.MaxCompressed})
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	defer func() { _ = zr.Close() }()
	tr := tar.NewReader(&capReader{zr, lim.MaxTotal})
	an := newAnalysis(base, record)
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
			an.scanSource(rel, data)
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
	evalRe = regexp.MustCompile(`\beval\s*\(|\bFunction\s*\(|\bvm\.run\w*\(`)
	// procRe counts only in files that mention a process module: elsewhere exec( is mostly RegExp.prototype.exec.
	procRe    = regexp.MustCompile(`\bexec(?:Sync|File)?\s*\(|\bspawn(?:Sync)?\s*\(`)
	procModRe = regexp.MustCompile(`child_process|cross-spawn`)
)

const (
	b64Window   = 10
	b64Near     = 256 // bytes between decode and exec on a minified line
	maxNearHits = 1000
	blobMinLine = 1000
	blobEntropy = 5.2
)

var sourceExt = map[string]bool{".js": true, ".cjs": true, ".mjs": true, ".jsx": true, ".ts": true, ".tsx": true,
	".mts": true, ".cts": true, ".sh": true}

// declaration reports TypeScript declaration files: types only, nothing runs.
func declaration(rel string) bool {
	return strings.HasSuffix(rel, ".d.ts") || strings.HasSuffix(rel, ".d.mts") || strings.HasSuffix(rel, ".d.cts")
}

func inDist(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		switch seg {
		case "dist", "build", "umd", "esm", "cjs":
			return true
		}
	}
	return false
}

func (an *analysis) scanSource(rel string, data []byte) {
	ext := path.Ext(rel)
	if !sourceExt[ext] || declaration(rel) {
		return
	}
	shell := ext == ".sh"
	proc := procModRe.Match(data)
	blobs := !inDist(rel)
	lastB64 := -b64Window - 1
	for i, line := range bytes.Split(data, []byte{'\n'}) {
		i++
		if !shell && bytes.HasPrefix(bytes.TrimSpace(line), []byte("//")) {
			continue
		}
		long := len(line) >= blobMinLine
		if blobs && long && entropy(line) >= blobEntropy {
			an.add("obfuscated", rel, i, line)
		}
		for _, r := range lineRules {
			if r.re.Match(line) {
				an.add(r.id, rel, i, line)
			}
		}
		if long {
			if decodeNearExec(line, proc) {
				an.add("base64-exec", rel, i, line)
			}
			continue
		}
		if b64Re.Match(line) {
			lastB64 = i
		}
		if i-lastB64 <= b64Window && (evalRe.Match(line) || proc && procRe.Match(line)) {
			an.add("base64-exec", rel, i, line)
		}
	}
}

// decodeNearExec is the minified-line form of the line window: a bundle is one line, so require byte proximity.
func decodeNearExec(line []byte, proc bool) bool {
	b64 := b64Re.FindAllIndex(line, maxNearHits)
	if len(b64) == 0 {
		return false
	}
	ex := evalRe.FindAllIndex(line, maxNearHits)
	if proc {
		ex = append(ex, procRe.FindAllIndex(line, maxNearHits)...)
	}
	for _, e := range ex {
		for _, b := range b64 {
			if d := e[0] - b[0]; d <= b64Near && d >= -b64Near {
				return true
			}
		}
	}
	return false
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
