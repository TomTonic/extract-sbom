package toolsearch

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestToolInCurrentDirDoesNotHideInstalledTool validates the tool search from the user's perspective: someone runs extract-sbom inside a delivery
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

	if err := skipCurrentDir(); err != nil {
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

// setUpInstallation creates a program folder with an extract-sbom executable
// and, for each name in tools, a copy in the tools folder and one on PATH.
func setUpInstallation(t *testing.T, tools ...string) (executable, pathDir string) {
	t.Helper()
	saved := toolsDir
	t.Cleanup(func() { toolsDir = saved })
	toolsDir = ""

	// The temporary folder of macOS is reached through a symbolic link.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	executable, pathDir = filepath.Join(root, "app", "extract-sbom"), filepath.Join(root, "path")
	files := make([]string, 0, 1+2*len(tools))
	files = append(files, executable)
	for _, tool := range tools {
		if runtime.GOOS == "windows" {
			tool += ".exe"
		}
		files = append(files, filepath.Join(root, "app", DirName, tool), filepath.Join(pathDir, tool))
	}
	for _, file := range files {
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("stub"), 0o700); err != nil { //nolint:gosec // G306: the lookup only accepts executable files on Unix
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", pathDir)
	return executable, pathDir
}

// TestToolsFolderNextToExecutable validates the use without administrator
// rights: the user puts the tools into a folder next to extract-sbom.
// Expected outcome: tools from that folder are used before installed ones,
// and tools that are missing there are still found on PATH.
func TestToolsFolderNextToExecutable(t *testing.T) {
	executable, pathDir := setUpInstallation(t, "grype", "unshield")
	folder := filepath.Join(filepath.Dir(executable), DirName)
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	if err := os.Remove(filepath.Join(folder, "unshield"+suffix)); err != nil {
		t.Fatal(err)
	}

	if err := useToolsDir(executable); err != nil {
		t.Fatal(err)
	}

	if Dir() != folder {
		t.Errorf("Dir() = %q, want %q", Dir(), folder)
	}
	for tool, wantDir := range map[string]string{"grype": folder, "unshield": pathDir} {
		got, err := exec.LookPath(tool)
		if err != nil {
			t.Errorf("%s not found: %v", tool, err)
		} else if filepath.Dir(got) != wantDir {
			t.Errorf("%s resolved to %q, want it from %q", tool, got, wantDir)
		}
	}
}

// TestToolsFolderBehindSymlink validates a user who links extract-sbom into a
// folder on PATH.
// Expected outcome: the tools folder next to the actual program file is used.
func TestToolsFolderBehindSymlink(t *testing.T) {
	executable, pathDir := setUpInstallation(t, "grype")
	link := filepath.Join(pathDir, "extract-sbom")
	if err := os.Symlink(executable, link); err != nil {
		t.Skipf("cannot create symbolic links: %v", err)
	}
	if err := useToolsDir(link); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(filepath.Dir(executable), DirName); Dir() != want {
		t.Errorf("Dir() = %q, want %q", Dir(), want)
	}
}

// TestWithoutToolsFolder validates the regular installation, in which another
// program of the same name as a tool lies directly next to extract-sbom.
// Expected outcome: the search is unchanged and that program is not used.
func TestWithoutToolsFolder(t *testing.T) {
	executable, pathDir := setUpInstallation(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(executable), "grype.exe"), []byte("stub"), 0o700); err != nil { //nolint:gosec // G306: must be executable
		t.Fatal(err)
	}
	if err := useToolsDir(executable); err != nil {
		t.Fatal(err)
	}
	if Dir() != "" || os.Getenv("PATH") != pathDir {
		t.Errorf("Dir() = %q, PATH = %q, want no change", Dir(), os.Getenv("PATH"))
	}
	if got, err := exec.LookPath("grype.exe"); err == nil {
		t.Errorf("program next to extract-sbom would be used: %q", got)
	}
}

// TestUnusableToolsFolder validates that a tools folder that cannot be used is
// not ignored silently.
// Expected outcome: an error names the folder, and PATH stays unchanged.
func TestUnusableToolsFolder(t *testing.T) {
	t.Run("a file instead of a folder is rejected", func(t *testing.T) {
		executable, pathDir := setUpInstallation(t)
		if err := os.WriteFile(filepath.Join(filepath.Dir(executable), DirName), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		assertRejected(t, executable, pathDir)
	})
	t.Run("a path that would split PATH is rejected", func(t *testing.T) {
		executable, pathDir := setUpInstallation(t)
		dir := filepath.Join(filepath.Dir(executable), "a"+string(os.PathListSeparator)+"b")
		if err := os.MkdirAll(filepath.Join(dir, DirName), 0o750); err != nil {
			t.Fatal(err)
		}
		moved := filepath.Join(dir, "extract-sbom")
		if err := os.Rename(executable, moved); err != nil {
			t.Fatal(err)
		}
		assertRejected(t, moved, pathDir)
	})
}

// assertRejected expects an error naming the tools folder and an untouched PATH.
func assertRejected(t *testing.T, executable, wantPath string) {
	t.Helper()
	if err := useToolsDir(executable); err == nil || !strings.Contains(err.Error(), DirName) {
		t.Errorf("error = %v, want one that names the tools folder", err)
	}
	if Dir() != "" || os.Getenv("PATH") != wantPath {
		t.Errorf("Dir() = %q, PATH = %q, want no change", Dir(), os.Getenv("PATH"))
	}
}
