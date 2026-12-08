package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestToolInCurrentDirDoesNotHideInstalledTool validates the tool search of the
// CLI from the user's perspective: someone runs extract-sbom inside a delivery
// folder that contains its own grype, unshield or 7z executable.
// Expected outcome: the installed tool on PATH is used, and the executable from
// the delivery folder is neither run nor does it get in the way.
func TestToolInCurrentDirDoesNotHideInstalledTool(t *testing.T) {
	// Registers the restore of the original value after the test.
	t.Setenv("NoDefaultCurrentDirectoryInExePath", "")
	if err := os.Unsetenv("NoDefaultCurrentDirectoryInExePath"); err != nil {
		t.Fatal(err)
	}

	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	installed, delivery := t.TempDir(), t.TempDir()
	tools := []string{"grype", "unshield", "7z"}
	for _, tool := range tools {
		for _, dir := range []string{installed, delivery} {
			// #nosec G306 -- the lookup only accepts executable files on Unix.
			if err := os.WriteFile(filepath.Join(dir, tool+suffix), []byte("stub"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("PATH", installed)
	t.Chdir(delivery)

	if err := skipCurrentDirInToolSearch(); err != nil {
		t.Fatal(err)
	}

	for _, tool := range tools {
		t.Run(tool+" is taken from PATH", func(t *testing.T) {
			got, err := exec.LookPath(tool)
			if err != nil {
				t.Fatalf("installed %s not found: %v", tool, err)
			}
			if want := filepath.Join(installed, tool+suffix); !strings.EqualFold(got, want) {
				t.Errorf("resolved %q, want %q", got, want)
			}
		})
	}
}
