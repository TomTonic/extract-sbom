package externaltools_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TomTonic/extract-sbom/internal/toolsearch"
)

// TestToolsFolderWorksWithoutInstallation validates the use without
// administrator rights, end to end: the user unpacks extract-sbom, puts 7-Zip
// into the tools folder next to it and runs it. No tool is installed or on PATH.
//
// Part of the system: the built program together with the real 7-Zip.
// Expected outcome: the program names the tools folder, uses the 7-Zip in it
// and processes a nested delivery. Without the folder, 7-Zip is missing.
func TestToolsFolderWorksWithoutInstallation(t *testing.T) {
	appDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	toolsDir := filepath.Join(appDir, toolsearch.DirName)
	provide7Zip(t, toolsDir)

	app := filepath.Join(appDir, "extract-sbom")
	if runtime.GOOS == "windows" {
		app += ".exe"
	}
	build := exec.Command("go", "build", "-o", app, "../../cmd/extract-sbom") //nolint:gosec // G204: fixed command, path from the test's temp dir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build extract-sbom: %v\n%s", err, out)
	}

	run := func() string {
		cmd := exec.Command(app, "--unsafe", "--output-dir", t.TempDir(), "../testdata/release/release-happy-path.zip") //nolint:gosec // G204: program built above
		cmd.Env = append(os.Environ(), "PATH="+t.TempDir(), "ProgramFiles=", "ProgramW6432=", "ProgramFiles(x86)=")
		out, err := cmd.CombinedOutput()
		t.Logf("exit: %v", err)
		return string(out)
	}

	output := run()
	for _, want := range []string{
		"Tools folder: " + toolsDir,
		"7-Zip binary: 7z",
		"extracting: release-happy-path.zip/fixture-level1.7z/deep/fixture-nested.cab",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output does not contain %q:\n%s", want, output)
		}
	}

	if err := os.Rename(toolsDir, toolsDir+"-disabled"); err != nil {
		t.Fatal(err)
	}
	if output := run(); !strings.Contains(output, "7-Zip (7z, 7zz or 7za) not found") {
		t.Errorf("7-Zip was found outside the tools folder, so this test proves nothing:\n%s", output)
	}
}

// provide7Zip puts the installed 7-Zip into dir, or skips the test if there is
// none. On Windows it copies the two files a user would copy. Elsewhere a
// wrapper script is used, because 7-Zip packages spread over several folders.
func provide7Zip(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		installed, err := exec.LookPath("7z")
		if err != nil {
			t.Skipf("7-Zip is not installed: %v", err)
		}
		writeExecutable(t, dir, "7z", `PATH=/usr/bin:/bin exec "`+installed+`" "$@"`)
		return
	}
	for _, name := range []string{"7z.exe", "7z.dll"} {
		content, err := os.ReadFile(filepath.Join(os.Getenv("ProgramFiles"), "7-Zip", name))
		if err != nil {
			t.Skipf("7-Zip is not installed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o700); err != nil { //nolint:gosec // G306: must be executable
			t.Fatal(err)
		}
	}
}
