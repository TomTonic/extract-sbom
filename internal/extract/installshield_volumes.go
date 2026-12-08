package extract

import (
	"context"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/TomTonic/extract-sbom/internal/identify"
)

// installShieldFileName matches the names unshield uses for the files of one
// cabinet set: a prefix without digits and dots, the volume number, and the
// type. Cabinets are called data1.cab, data2.cab and so on; data1.hdr holds the
// directory of the set.
var installShieldFileName = regexp.MustCompile(`(?i)^([^.0-9]*)([0-9]+)\.(cab|hdr)$`)

// findInstallShieldVolumes finds InstallShield cabinet sets among the files of
// one directory. The result maps the first cabinet of each set (data1.cab) to
// the sorted names of its other files.
//
// Whichever file of a set unshield is given, it extracts the content of the
// whole set. Only the first cabinet must therefore be extracted; doing the same
// for the other files would list every component once per file.
//
// A file only counts as part of a set if it and the first cabinet are both
// InstallShield files. Files without a first cabinet are not in the result, so
// that they are processed on their own and an incomplete set shows up as a
// failure. The same applies if names differ only in case, because it is then
// undefined which file unshield opens.
func findInstallShieldVolumes(ctx context.Context, dir string, entries []fs.DirEntry) map[string][]string {
	isInstallShield := func(name string) bool {
		info, err := identify.Identify(ctx, filepath.Join(dir, name))
		return err == nil && info.Format == identify.InstallShieldCAB
	}

	sets := map[string][]string{} // file names by lower-case prefix
	firsts := map[string]string{} // first cabinet by lower-case prefix
	seen := map[string]bool{}
	ambiguous := map[string]bool{}
	for _, entry := range entries {
		match := installShieldFileName.FindStringSubmatch(entry.Name())
		if match == nil || entry.IsDir() || !isInstallShield(entry.Name()) {
			continue
		}
		prefix, lowerName := strings.ToLower(match[1]), strings.ToLower(entry.Name())
		if seen[lowerName] {
			ambiguous[prefix] = true
		}
		seen[lowerName] = true
		if lowerName == prefix+"1.cab" {
			firsts[prefix] = entry.Name()
		} else {
			sets[prefix] = append(sets[prefix], entry.Name())
		}
	}

	volumes := map[string][]string{}
	for prefix, first := range firsts {
		if others := sets[prefix]; len(others) > 0 && !ambiguous[prefix] {
			slices.Sort(others)
			volumes[first] = others
		}
	}
	return volumes
}
