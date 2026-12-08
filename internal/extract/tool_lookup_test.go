package extract

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TomTonic/extract-sbom/internal/config"
	"github.com/TomTonic/extract-sbom/internal/sandbox"
)

// writeFakeTool creates an executable file that satisfies the host's rules for
// executables: a mode bit on Unix, an .exe suffix on Windows.
func writeFakeTool(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fake"), 0o700); err != nil { //nolint:gosec // G306: the fixture must be executable
		t.Fatal(err)
	}
}

// TestInstalledToolOnPathIsDetected validates that a user who has a helper tool
// on PATH gets it detected by its plain name, on every platform.
//
// Part of the system: external tool lookup in the extract module.
// Expected outcome: the tool is found without naming its extension, although
// the file is called <tool>.exe on Windows; an absent tool is not found.
func TestInstalledToolOnPathIsDetected(t *testing.T) {
	lookPathMu.Lock()
	defer lookPathMu.Unlock()

	dir := t.TempDir()
	file := "fake-extractor"
	if runtime.GOOS == "windows" {
		file += ".exe"
	}
	writeFakeTool(t, filepath.Join(dir, file))
	t.Setenv("PATH", dir)

	if !IsToolAvailable("fake-extractor") {
		t.Error("tool on PATH was not detected")
	}
	if IsToolAvailable("absent-extractor") {
		t.Error("absent tool was reported as available")
	}
}

// TestLocate7z validates which 7-Zip installation is used for a user's run.
//
// Part of the system: external tool lookup in the extract module.
// Expected outcome: PATH has priority; on Windows a standard installation is
// found although its installer does not touch PATH; reports always show the
// plain tool name and never a host-specific path.
func TestLocate7z(t *testing.T) {
	const installed = "7-Zip/7z.exe"

	tests := []struct {
		name        string
		goos        string
		onPath      bool
		envKey      string // variable pointing to the program directory
		relativeEnv bool
		wantFound   bool
		wantInstall bool // command must be the installed 7z.exe
	}{
		{name: "windows finds 7-Zip in ProgramW6432 when it is not on PATH", goos: "windows", envKey: "ProgramW6432", wantFound: true, wantInstall: true},
		{name: "windows finds 7-Zip in ProgramFiles when it is not on PATH", goos: "windows", envKey: "ProgramFiles", wantFound: true, wantInstall: true},
		{name: "windows finds 32-bit 7-Zip in ProgramFiles(x86)", goos: "windows", envKey: "ProgramFiles(x86)", wantFound: true, wantInstall: true},
		{name: "windows prefers 7-Zip on PATH over the installation directory", goos: "windows", onPath: true, envKey: "ProgramFiles", wantFound: true},
		{name: "windows ignores a relative program directory", goos: "windows", envKey: "ProgramFiles", relativeEnv: true},
		{name: "windows reports 7-Zip missing when it is not installed", goos: "windows"},
		{name: "linux does not search windows installation directories", goos: "linux", envKey: "ProgramFiles"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookPathMu.Lock()
			defer lookPathMu.Unlock()

			root := t.TempDir()
			t.Chdir(root)
			pathDir := filepath.Join(root, "path")
			programs := filepath.Join(root, "programs")
			installedPath := filepath.Join(programs, filepath.FromSlash(installed))
			writeFakeTool(t, installedPath)
			if tt.onPath {
				file := "7z"
				if runtime.GOOS == "windows" {
					file += ".exe"
				}
				writeFakeTool(t, filepath.Join(pathDir, file))
			}
			t.Setenv("PATH", pathDir)

			getenv := func(key string) string {
				switch {
				case key != tt.envKey:
					return ""
				case tt.relativeEnv:
					return "programs"
				default:
					return programs
				}
			}

			got, found := locate7z(tt.goos, getenv, "")

			if found != tt.wantFound {
				t.Fatalf("found = %t, want %t", found, tt.wantFound)
			}
			if got.name != "7z" {
				t.Errorf("name = %q, want %q", got.name, "7z")
			}
			wantCommand := "7z"
			if tt.wantInstall {
				wantCommand = installedPath
			}
			if got.command != wantCommand {
				t.Errorf("command = %q, want %q", got.command, wantCommand)
			}
		})
	}
}

// TestLocate7zPrefersToolsFolder validates a user who provides the standalone
// build "7zz" in the tools folder while the system offers "7z".
//
// Part of the system: external tool lookup in the extract module.
// Expected outcome: the copy from the tools folder is used, although "7z" has
// the higher priority among the names.
func TestLocate7zPrefersToolsFolder(t *testing.T) {
	lookPathMu.Lock()
	defer lookPathMu.Unlock()

	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	toolsDir, pathDir := t.TempDir(), t.TempDir()
	writeFakeTool(t, filepath.Join(toolsDir, "7zz"+suffix))
	writeFakeTool(t, filepath.Join(pathDir, "7z"+suffix))
	t.Setenv("PATH", toolsDir+string(os.PathListSeparator)+pathDir)

	got, found := locate7z(runtime.GOOS, os.Getenv, toolsDir)
	if want := (sevenZipLocation{name: "7zz", command: "7zz"}); !found || got != want {
		t.Errorf("got %+v (found=%t), want %+v", got, found, want)
	}
}

// TestDeniedSandboxKeeps7ZipAwayFromInput validates that a user who did not pass
// --unsafe on a host without a sandbox never has 7-Zip opening the delivery.
//
// Part of the system: boundary between the extract and sandbox modules.
// Expected outcome: the node fails with a hint to --unsafe, and the 7-Zip binary
// was never started with the input file as an argument.
func TestDeniedSandboxKeeps7ZipAwayFromInput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake 7-Zip is a shell script")
	}
	lookPathMu.Lock()
	defer lookPathMu.Unlock()

	dir := t.TempDir()
	callLog := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$@\" >> '" + callLog + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "7z"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the fixture must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	input := filepath.Join(dir, "delivery.cab")

	node := &ExtractionNode{}
	if err := extract7z(context.Background(), node, input, sandbox.NewDeniedSandbox(), dir, config.DefaultLimits(), ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if node.Status != StatusFailed || !strings.Contains(node.StatusDetail, "--unsafe") {
		t.Errorf("status = %v (%q), want failed with a hint to --unsafe", node.Status, node.StatusDetail)
	}
	calls, err := os.ReadFile(callLog) //nolint:gosec // G304: path is inside the test's temp dir
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if strings.Contains(string(calls), input) {
		t.Errorf("7-Zip was run on the input despite the denied sandbox:\n%s", calls)
	}
}
