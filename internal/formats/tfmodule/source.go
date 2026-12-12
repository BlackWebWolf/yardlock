package tfmodule

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// ErrUnsupportedSource is a download location Yardlock does not mirror: only https archives and GitHub
// repositories (fetched as codeload tarballs) are supported.
var ErrUnsupportedSource = errors.New("unsupported module source")

// Source is the provenance record of a module version: where its archive came from. The first record of a
// version is kept for good; later fetches are compared against it.
type Source struct {
	// Location is the go-getter address the upstream registry returned for the version.
	Location string `json:"location"`
	// DownloadURL is the registry endpoint that returned Location.
	DownloadURL string `json:"download_url"`
	// ArchiveURL is where the archive bytes were fetched from.
	ArchiveURL string `json:"archive_url"`
	Archive    string `json:"archive"`
	// Root is the module directory inside the archive, as handed to clients ("" = archive root).
	Root       string `json:"root,omitempty"`
	Repository string `json:"repository,omitempty"`
	Ref        string `json:"ref,omitempty"`
	// Commit is the git commit the archive was built from (GitHub sources).
	Commit        string      `json:"commit,omitempty"`
	ArchiveDigest core.Digest `json:"archive_digest"`
}

// ParseSource decodes a stored Source record.
func ParseSource(b []byte) (Source, error) {
	var s Source
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("%w: module source record: %v", core.ErrInvalid, err)
	}
	if s.ArchiveDigest == "" || s.Archive == "" {
		return s, fmt.Errorf("%w: module source record lacks archive or digest", core.ErrInvalid)
	}
	return s, nil
}

const (
	archiveTarGz = "tar.gz"
	archiveZip   = "zip"
)

func mediaType(archive string) string {
	if archive == archiveZip {
		return "application/zip"
	}
	return "application/gzip"
}

// plan is how to fetch the archive behind a go-getter location.
type plan struct {
	location   string
	archiveURL string
	archive    string
	subdir     string
	repo       string // github.com/<owner>/<repo>
	ref        string
	checksum   core.Digest
}

var (
	forcedRe  = regexp.MustCompile(`^([A-Za-z0-9]+)::(.+)$`)
	ghPartRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	refRe     = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	commitRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func unsupported(loc, format string, args ...any) error {
	return fmt.Errorf("%w: %w %q: %s", core.ErrInvalid, ErrUnsupportedSource, loc, fmt.Sprintf(format, args...))
}

// parseLocation maps a go-getter address onto an archive download. Supported: https URLs of .tar.gz, .tgz
// or .zip archives (also via ?archive=), and git sources on github.com with a ref; everything else is refused.
func parseLocation(loc string) (plan, error) {
	p := plan{location: loc}
	src := strings.TrimSpace(loc)
	getter := ""
	if m := forcedRe.FindStringSubmatch(src); m != nil {
		getter, src = strings.ToLower(m[1]), m[2]
	}
	src, p.subdir = splitSubdir(src)
	p.subdir = strings.Trim(p.subdir, "/")
	if p.subdir != "" && !validRel(p.subdir) {
		return p, unsupported(loc, "subdirectory %q", p.subdir)
	}
	switch {
	case getter == "git" || (getter == "" && isGitHubShorthand(src)):
		return p, p.github(src)
	case getter == "" || getter == "http" || getter == "https":
		return p, p.https(src)
	}
	return p, unsupported(loc, "getter %q (only https archives and GitHub repositories are mirrored)", getter)
}

func isGitHubShorthand(src string) bool {
	return strings.HasPrefix(src, "github.com/") || strings.HasPrefix(src, "git@github.com:")
}

func (p *plan) github(src string) error {
	if strings.HasPrefix(src, "github.com/") {
		src = "https://" + src
	}
	if rest, ok := strings.CutPrefix(src, "git@github.com:"); ok {
		src = "ssh://git@github.com/" + rest
	}
	u, err := url.Parse(src)
	if err != nil {
		return unsupported(p.location, "%v", err)
	}
	if (u.Scheme != "https" && u.Scheme != "ssh") || !strings.EqualFold(u.Hostname(), "github.com") {
		return unsupported(p.location, "git host %q (only github.com repositories are mirrored)", u.Host)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 {
		return unsupported(p.location, "repository path %q", u.Path)
	}
	owner, repo := parts[0], strings.TrimSuffix(parts[1], ".git")
	if !ghPartRe.MatchString(owner) || !ghPartRe.MatchString(repo) {
		return unsupported(p.location, "repository path %q", u.Path)
	}
	p.ref = u.Query().Get("ref")
	if p.ref == "" {
		return unsupported(p.location, "git source without ?ref= (a default branch is not a version)")
	}
	if !refRe.MatchString(p.ref) || strings.Contains(p.ref, "..") {
		return unsupported(p.location, "ref %q", p.ref)
	}
	p.repo = "github.com/" + owner + "/" + repo
	p.archive = archiveTarGz
	p.archiveURL = "https://codeload.github.com/" + owner + "/" + repo + "/tar.gz/" + p.ref
	return nil
}

func (p *plan) https(src string) error {
	u, err := url.Parse(src)
	if err != nil || u.Host == "" {
		return unsupported(p.location, "not an absolute URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return unsupported(p.location, "scheme %q", u.Scheme)
	}
	q := u.Query()
	if cs := q.Get("checksum"); cs != "" {
		algo, hex, _ := strings.Cut(cs, ":")
		if algo != "sha256" || !sha256Hex.MatchString(strings.ToLower(hex)) {
			return unsupported(p.location, "checksum %q (only sha256:<hex> is verified)", cs)
		}
		p.checksum = core.Digest("sha256:" + strings.ToLower(hex))
		q.Del("checksum")
	}
	kind := q.Get("archive")
	q.Del("archive")
	if kind == "" {
		switch lp := strings.ToLower(u.Path); {
		case strings.HasSuffix(lp, ".tar.gz"):
			kind = "tar.gz"
		case strings.HasSuffix(lp, ".tgz"):
			kind = "tgz"
		case strings.HasSuffix(lp, ".zip"):
			kind = "zip"
		default:
			return unsupported(p.location, "not an archive URL (.tar.gz, .tgz or .zip, or ?archive=)")
		}
	}
	switch kind {
	case "tar.gz", "tgz":
		p.archive = archiveTarGz
	case "zip":
		p.archive = archiveZip
	default:
		return unsupported(p.location, "archive type %q (tar.gz, tgz and zip are mirrored)", kind)
	}
	u.RawQuery = q.Encode()
	p.archiveURL = u.String()
	return nil
}

// splitSubdir is go-getter's SourceDirSubdir: "//" after the scheme separates the subdirectory, and a query
// string on the subdirectory belongs to the source.
func splitSubdir(src string) (string, string) {
	stop := len(src)
	if i := strings.Index(src, "?"); i > -1 {
		stop = i
	}
	offset := 0
	if i := strings.Index(src[:stop], "://"); i > -1 {
		offset = i + 3
	}
	i := strings.Index(src[offset:stop], "//")
	if i == -1 {
		return src, ""
	}
	i += offset
	sub, src := src[i+2:], src[:i]
	if j := strings.Index(sub, "?"); j > -1 {
		src += sub[j:]
		sub = sub[:j]
	}
	return src, sub
}

func validRel(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "*?[") {
			return false
		}
	}
	return true
}

// inspection is what an archive revealed at ingest.
type inspection struct {
	commit string
	root   string
}

const maxUnpacked = 2 << 30

// inspect validates an archive against p: entries are relative paths, the module directory exists and, for
// GitHub sources, the tarball names the commit it was built from. GitHub tarballs wrap the repository in
// one top-level directory, which becomes part of the served root.
func inspect(r io.Reader, p plan) (inspection, error) {
	var names []string
	var commit string
	var err error
	if p.archive == archiveZip {
		names, err = zipNames(r)
	} else {
		names, commit, err = tarNames(r, false)
	}
	if err != nil {
		return inspection{}, err
	}
	out := inspection{commit: commit}
	if p.repo != "" {
		if commit == "" {
			return out, fmt.Errorf("%w: %s tarball names no commit", core.ErrInvalid, p.repo)
		}
		if commitRe.MatchString(p.ref) && commit != p.ref {
			return out, fmt.Errorf("%w: %s at ref %s is commit %s", core.ErrInvalid, p.repo, p.ref, commit)
		}
		top := ""
		for _, n := range names {
			first, _, _ := strings.Cut(n, "/")
			if top != "" && first != top {
				return out, fmt.Errorf("%w: %s tarball has more than one top-level entry", core.ErrInvalid, p.repo)
			}
			top = first
		}
		out.root = top
	}
	if p.subdir != "" {
		out.root = path.Join(out.root, p.subdir)
	}
	if out.root != "" && !hasDir(names, out.root) {
		return out, fmt.Errorf("%w: module directory %q is not in the archive", core.ErrInvalid, out.root)
	}
	return out, nil
}

func hasDir(names []string, dir string) bool {
	for _, n := range names {
		if strings.HasPrefix(n, dir+"/") {
			return true
		}
	}
	return false
}

func cleanName(n string) (string, error) {
	n = strings.TrimPrefix(n, "./")
	if n == "" || n == "." {
		return "", nil
	}
	if !validRel(strings.TrimSuffix(n, "/")) {
		return "", fmt.Errorf("%w: archive entry %q", core.ErrInvalid, n)
	}
	return n, nil
}

// tarNames lists the entries of a gzipped tarball and the commit from its pax global header (git archive
// writes it as "comment"). With headOnly it stops at the first regular header.
func tarNames(r io.Reader, headOnly bool) ([]string, string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, "", fmt.Errorf("%w: not a gzip archive: %v", core.ErrInvalid, err)
	}
	defer func() { _ = gz.Close() }()
	lim := &io.LimitedReader{R: gz, N: maxUnpacked}
	tr := tar.NewReader(lim)
	var names []string
	commit := ""
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if lim.N <= 0 {
				return nil, "", fmt.Errorf("%w: archive unpacks to more than %d bytes", core.ErrInvalid, maxUnpacked)
			}
			return nil, "", fmt.Errorf("%w: tar: %v", core.ErrInvalid, err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			if c := h.PAXRecords["comment"]; commitRe.MatchString(c) {
				commit = c
			}
			continue
		}
		if headOnly {
			return nil, commit, nil
		}
		n, err := cleanName(h.Name)
		if err != nil {
			return nil, "", err
		}
		if n != "" {
			names = append(names, n)
		}
	}
	if len(names) == 0 && !headOnly {
		return nil, "", fmt.Errorf("%w: empty archive", core.ErrInvalid)
	}
	return names, commit, nil
}

func zipNames(r io.Reader) ([]string, error) {
	spool, err := os.CreateTemp("", "yardlock-tfmodule-*.zip")
	if err != nil {
		return nil, err
	}
	defer func() { _ = spool.Close(); _ = os.Remove(spool.Name()) }()
	n, err := io.Copy(spool, r)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(spool, n)
	if err != nil {
		return nil, fmt.Errorf("%w: not a zip archive: %v", core.ErrInvalid, err)
	}
	var names []string
	for _, f := range zr.File {
		n, err := cleanName(f.Name)
		if err != nil {
			return nil, err
		}
		if n != "" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: empty archive", core.ErrInvalid)
	}
	return names, nil
}

// ArchiveCommit returns the commit a git-archive tarball names in its pax global header ("" if none).
func ArchiveCommit(r io.Reader) (string, error) {
	_, c, err := tarNames(r, true)
	return c, err
}
