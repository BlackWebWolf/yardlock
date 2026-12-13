package integrity

import (
	"context"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/tfmodule"
)

// ModuleSource returns the stored module source record of a version.
type ModuleSource interface {
	TerraformModule(ctx context.Context, v core.Version) ([]byte, error)
}

// terraformModule checks the pinned archive against the source record stored at ingest: its digest and, for git
// sources, the commit the tarball names.
func (s *Scanner) terraformModule(ctx context.Context, a core.Artifact, rep *report) error {
	loc := a.Version.Ref.String()
	src, ok := s.cfg.Source.(ModuleSource)
	if !ok {
		rep.gap(loc, "no module source material configured")
		return nil
	}
	b, err := src.TerraformModule(ctx, a.Version)
	if err != nil {
		return rep.fromSource(loc, err)
	}
	rec, err := tfmodule.ParseSource(b)
	if err != nil {
		rep.fail(RuleMaterial, loc, "%v", err)
		return nil
	}
	var archive *core.VersionFile
	for i, f := range a.Files {
		if f.Digest == rec.ArchiveDigest {
			archive = &a.Files[i]
		}
	}
	if archive == nil {
		rep.fail(RuleDigest, loc, "source record names archive %s, which is not pinned", rec.ArchiveDigest)
		return nil
	}
	if rec.Commit == "" {
		return nil
	}
	rc, err := a.Open(ctx, *archive)
	if err != nil {
		rep.gap(archive.Path, "open: %v", err)
		return nil
	}
	defer func() { _ = rc.Close() }()
	commit, err := tfmodule.ArchiveCommit(rc)
	if err != nil || commit != rec.Commit {
		rep.fail(RuleChecksum, archive.Path, "archive names commit %q, source record %s (%v)", commit, rec.Commit, err)
	}
	return nil
}
