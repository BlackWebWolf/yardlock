package lockfile

import (
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func goItem(path, version string) (Item, error) {
	if err := module.Check(path, version); err != nil {
		return Item{}, invalid("%v", err)
	}
	if module.CanonicalVersion(version) != version {
		return Item{}, invalid("%s@%s: version is not canonical", path, version)
	}
	return Item{Format: core.FormatGo, Package: path, Version: version}, nil
}

// parseGoSum lists every module version of go.sum. Versions with only a "/go.mod" line are included: the go command
// reads their go.mod to build the module graph, so the feed must serve them too.
func parseGoSum(data []byte) ([]Item, []Warning, error) {
	var items []Item
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || !strings.HasPrefix(f[2], "h1:") {
			return nil, nil, invalid("go.sum line %d: want \"<module> <version>[/go.mod] h1:<hash>\"", i+1)
		}
		it, err := goItem(f[0], strings.TrimSuffix(f[1], "/go.mod"))
		if err != nil {
			return nil, nil, invalid("go.sum line %d: %v", i+1, err)
		}
		it.Hashes = []string{f[2]}
		items = append(items, it)
	}
	return items, nil, nil
}

// parseGoMod lists the require and replace targets of go.mod. It is the minimal requirement set, not the module graph.
func parseGoMod(data []byte) ([]Item, []Warning, error) {
	f, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, nil, invalid("%v", err)
	}
	items := []Item{}
	warns := []Warning{{Message: "go.mod lists only direct and minimal requirements; request from go.sum for the full module graph"}}
	for _, r := range f.Require {
		it, err := goItem(r.Mod.Path, r.Mod.Version)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, it)
	}
	for _, r := range f.Replace {
		if r.New.Version == "" {
			warns = append(warns, Warning{r.Old.Path, "replaced by local directory " + r.New.Path + "; skipped"})
			continue
		}
		it, err := goItem(r.New.Path, r.New.Version)
		if err != nil {
			return nil, nil, err
		}
		warns = append(warns, Warning{r.Old.Path, "replaced by " + r.New.Path + "@" + r.New.Version})
		items = append(items, it)
	}
	return items, warns, nil
}
