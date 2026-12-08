package extract

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/TomTonic/extract-sbom/internal/config"
)

const (
	installShieldMagic = "ISc(\x00\x00\x00\x00\x00\x00\x00\x00"
	microsoftCABMagic  = "MSCF\x00\x00\x00\x00\x00\x00\x00\x00"
)

// writeFiles creates a directory with the given files.
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestFindInstallShieldVolumes validates which files of a delivery are treated
// as one InstallShield cabinet set.
//
// Part of the system: traversal in the extract module.
// Expected outcome: files are grouped exactly as unshield opens them, and
// unrelated or incomplete sets are never hidden behind another file.
func TestFindInstallShieldVolumes(t *testing.T) {
	t.Parallel()
	const is, ms = installShieldMagic, microsoftCABMagic

	for name, tt := range map[string]struct {
		files map[string]string
		want  map[string][]string
	}{
		"all volumes and the header belong to the first cabinet": {
			files: map[string]string{"data1.cab": is, "data1.hdr": is, "data2.cab": is, "data10.cab": is},
			want:  map[string][]string{"data1.cab": {"data1.hdr", "data10.cab", "data2.cab"}},
		},
		"names are matched regardless of case": {
			files: map[string]string{"DATA1.CAB": is, "data2.cab": is},
			want:  map[string][]string{"DATA1.CAB": {"data2.cab"}},
		},
		"sets with different prefixes stay separate": {
			files: map[string]string{"_sys1.cab": is, "_sys1.hdr": is, "_user1.cab": is, "_user1.hdr": is},
			want:  map[string][]string{"_sys1.cab": {"_sys1.hdr"}, "_user1.cab": {"_user1.hdr"}},
		},
		"a single cabinet is no set": {
			files: map[string]string{"data1.cab": is, "readme.txt": "text"},
			want:  map[string][]string{},
		},
		"volumes without a first cabinet are not grouped": {
			files: map[string]string{"data2.cab": is, "data3.cab": is},
			want:  map[string][]string{},
		},
		"microsoft cabinets are not grouped": {
			files: map[string]string{"setup1.cab": ms, "setup2.cab": ms},
			want:  map[string][]string{},
		},
		"an InstallShield file is not hidden behind a microsoft cabinet": {
			files: map[string]string{"setup1.cab": ms, "setup2.cab": is},
			want:  map[string][]string{},
		},
		"a microsoft cabinet is not hidden behind an InstallShield file": {
			files: map[string]string{"setup1.cab": is, "setup2.cab": ms},
			want:  map[string][]string{},
		},
		"names that unshield would not open are not grouped": {
			files: map[string]string{"app1.cab": is, "app2setup1.cab": is, "app2.old.cab": is},
			want:  map[string][]string{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := writeFiles(t, tt.files)
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := findInstallShieldVolumes(t.Context(), dir, entries); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestFindInstallShieldVolumesWithAmbiguousNames validates a delivery from a
// case-sensitive file system with two cabinets whose names differ only in case.
// Expected outcome: nothing is grouped, so neither file can hide the other.
func TestFindInstallShieldVolumesWithAmbiguousNames(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("requires a case-sensitive file system")
	}
	dir := writeFiles(t, map[string]string{"data1.cab": installShieldMagic, "DATA1.CAB": installShieldMagic, "data2.cab": installShieldMagic})
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := findInstallShieldVolumes(t.Context(), dir, entries); len(got) != 0 {
		t.Errorf("got %v, want no grouping", got)
	}
}

// traverse processes a directory as the content of "delivery.zip" with a
// simulated unshield that extracts one file.
func traverse(t *testing.T, dir string, cfg config.Config) (parent *ExtractionNode, sb *recordingSandbox) {
	t.Helper()
	lookPathMu.Lock()
	defer lookPathMu.Unlock()
	saved := lookPath
	lookPath = func(string) (string, error) { return "/usr/bin/fake-unshield", nil }
	defer func() { lookPath = saved }()

	cfg.WorkDir = t.TempDir()
	sb = &recordingSandbox{run: func(_ string, _ []string, _ string, outputDir string) error {
		return os.WriteFile(filepath.Join(outputDir, "app.txt"), []byte("content"), 0o600)
	}}
	parent = &ExtractionNode{Path: "delivery.zip"}
	if err := recurseIntoDir(t.Context(), parent, dir, "delivery.zip", 1, cfg, sb); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return parent, sb
}

// TestInstallShieldSetIsExtractedOnce validates the SBOM of a delivery with a
// multi-volume InstallShield setup.
//
// Part of the system: traversal in the extract module.
// Expected outcome: the set is extracted once, so its components are not listed
// several times, and the report names every file that the result covers.
func TestInstallShieldSetIsExtractedOnce(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"data1.cab": installShieldMagic, "data1.hdr": installShieldMagic, "data2.cab": installShieldMagic,
	})

	parent, sb := traverse(t, dir, config.DefaultConfig())

	if len(sb.calls) != 1 || filepath.Base(sb.calls[0].inputPath) != "data1.cab" {
		t.Errorf("unshield calls = %+v, want one for data1.cab", sb.calls)
	}
	if len(parent.Children) != 1 {
		t.Fatalf("got %d nodes, want 1", len(parent.Children))
	}
	node := parent.Children[0]
	if node.Path != "delivery.zip/data1.cab" || node.Status != StatusExtracted {
		t.Errorf("node %s has status %v, want data1.cab extracted", node.Path, node.Status)
	}
	if want := "also covers data1.hdr, data2.cab"; !strings.Contains(node.StatusDetail, want) {
		t.Errorf("detail %q does not contain %q", node.StatusDetail, want)
	}
}

// TestIncompleteInstallShieldSetStaysVisible validates a delivery in which the
// first volume is missing.
// Expected outcome: each remaining volume is processed and reported on its own.
func TestIncompleteInstallShieldSetStaysVisible(t *testing.T) {
	dir := writeFiles(t, map[string]string{"data2.cab": installShieldMagic, "data3.cab": installShieldMagic})

	parent, _ := traverse(t, dir, config.DefaultConfig())

	if len(parent.Children) != 2 {
		t.Errorf("got %d nodes, want one per volume", len(parent.Children))
	}
}

// TestFilteredInstallShieldSetListsAllCabinets validates a user who excludes
// .cab files from extraction.
// Expected outcome: nothing is extracted, not even through the header file, and
// the report lists every excluded cabinet.
func TestFilteredInstallShieldSetListsAllCabinets(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"data1.cab": installShieldMagic, "data1.hdr": installShieldMagic, "data2.cab": installShieldMagic,
	})
	cfg := config.DefaultConfig()
	cfg.SkipExtensions = []string{".cab"}

	parent, sb := traverse(t, dir, cfg)

	if len(sb.calls) != 0 {
		t.Errorf("unshield ran %d times, want 0", len(sb.calls))
	}
	if want := []string{"delivery.zip/data1.cab", "delivery.zip/data2.cab"}; !reflect.DeepEqual(parent.ExtensionFilteredPaths, want) {
		t.Errorf("filtered = %v, want %v", parent.ExtensionFilteredPaths, want)
	}
}
