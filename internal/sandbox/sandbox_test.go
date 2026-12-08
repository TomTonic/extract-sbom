// Sandbox module tests: Verify that sandbox implementations correctly
// report availability and names, and that Resolve selects the appropriate
// implementation based on configuration.
package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TomTonic/extract-sbom/internal/config"
)

// testBinary returns the path of the running test binary, the one executable
// that is guaranteed to exist on every operating system.
func testBinary(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// TestPassthroughSandboxAlwaysAvailable verifies that the passthrough
// sandbox reports itself as available on all platforms.
func TestPassthroughSandboxAlwaysAvailable(t *testing.T) {
	t.Parallel()

	sb := NewPassthroughSandbox()
	if !sb.Available() {
		t.Error("PassthroughSandbox.Available() = false, want true")
	}
}

// TestPassthroughSandboxNameIsPassthrough verifies that the passthrough
// sandbox identifies itself as "passthrough" for audit logging.
func TestPassthroughSandboxNameIsPassthrough(t *testing.T) {
	t.Parallel()

	sb := NewPassthroughSandbox()
	if sb.Name() != "passthrough" {
		t.Errorf("PassthroughSandbox.Name() = %q, want %q", sb.Name(), "passthrough")
	}
}

// TestPassthroughSandboxRunFailsForMissingCommand verifies that running
// a nonexistent command returns an error rather than succeeding silently.
func TestPassthroughSandboxRunFailsForMissingCommand(t *testing.T) {
	t.Parallel()

	sb := NewPassthroughSandbox()
	err := sb.Run(context.Background(), "nonexistent-binary-does-not-exist", nil, "/tmp/input", "/tmp/output")
	if err == nil {
		t.Error("expected error for missing command, got nil")
	}
}

// TestPassthroughSandboxRunSucceedsWithRealCommand verifies that the
// passthrough sandbox can successfully execute a simple command.
// This exercises the success path in PassthroughSandbox.Run.
func TestPassthroughSandboxRunSucceedsWithRealCommand(t *testing.T) {
	t.Parallel()

	sb := NewPassthroughSandbox()
	err := sb.Run(context.Background(), testBinary(t), []string{"-test.list", "^$"}, "/tmp/input", "/tmp/output")
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

// TestPassthroughSandboxRunReportsNonZeroExit verifies that a command
// that exits with a non-zero code produces an error.
func TestPassthroughSandboxRunReportsNonZeroExit(t *testing.T) {
	t.Parallel()

	sb := NewPassthroughSandbox()
	err := sb.Run(context.Background(), testBinary(t), []string{"-no-such-flag"}, "/tmp/input", "/tmp/output")
	if err == nil || !strings.Contains(err.Error(), "exit status") {
		t.Errorf("error = %v, want a non-zero exit status", err)
	}
}

// TestBwrapSandboxNotAvailableOnNonLinux verifies that the Bubblewrap
// sandbox correctly reports unavailability on non-Linux platforms.
func TestBwrapSandboxNotAvailableOnNonLinux(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "linux" {
		t.Skip("test only applicable on non-Linux platforms")
	}

	sb := NewBwrapSandbox()
	if sb.Available() {
		t.Error("BwrapSandbox.Available() = true on non-Linux, want false")
	}
}

// TestBwrapSandboxNameIsBwrap verifies the audit-logging name.
func TestBwrapSandboxNameIsBwrap(t *testing.T) {
	t.Parallel()

	sb := NewBwrapSandbox()
	if sb.Name() != "bwrap" {
		t.Errorf("BwrapSandbox.Name() = %q, want %q", sb.Name(), "bwrap")
	}
}

// TestBwrapSandboxRunFailsWhenUnavailable verifies that attempting to
// run a command through an unavailable bwrap sandbox returns an error.
func TestBwrapSandboxRunFailsWhenUnavailable(t *testing.T) {
	t.Parallel()

	sb := NewBwrapSandbox()
	if sb.Available() {
		t.Skip("bwrap is available, cannot test unavailable path")
	}

	err := sb.Run(context.Background(), "echo", []string{"test"}, "/tmp/input", "/tmp/output")
	if err == nil {
		t.Error("expected error when bwrap is unavailable, got nil")
	}
}

// fakeBwrapUnavailable returns a BwrapSandbox that reports as unavailable,
// regardless of the actual system state. Used to test Resolve fallback logic
// on all platforms including Linux.
func fakeBwrapUnavailable() *BwrapSandbox {
	return &BwrapSandbox{bwrapPath: ""} // empty path → Available() returns false
}

// TestResolveReturnsPassthroughWhenUnsafe verifies that Resolve returns
// a PassthroughSandbox when bwrap is unavailable and --unsafe is set.
// Uses a test double so this runs on all platforms including Linux.
func TestResolveReturnsPassthroughWhenUnsafe(t *testing.T) {
	original := newBwrapSandboxFunc
	newBwrapSandboxFunc = fakeBwrapUnavailable
	t.Cleanup(func() { newBwrapSandboxFunc = original })

	cfg := config.DefaultConfig()
	cfg.Unsafe = true

	sb, err := Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}

	if sb.Name() != "passthrough" {
		t.Errorf("Resolve returned %q, want passthrough", sb.Name())
	}
}

// TestResolveReturnsDeniedWhenNotUnsafeAndNoBwrap verifies that Resolve
// returns a DeniedSandbox when bwrap is unavailable and --unsafe is not set.
// Uses a test double so this runs on all platforms including Linux.
func TestResolveReturnsDeniedWhenNotUnsafeAndNoBwrap(t *testing.T) {
	original := newBwrapSandboxFunc
	newBwrapSandboxFunc = fakeBwrapUnavailable
	t.Cleanup(func() { newBwrapSandboxFunc = original })

	cfg := config.DefaultConfig()
	cfg.Unsafe = false

	sb, err := Resolve(cfg)
	if err == nil {
		t.Fatal("expected Resolve to return error when bwrap is unavailable and --unsafe=false")
	}
	if sb.Name() != "denied" {
		t.Errorf("Resolve returned %q, want denied", sb.Name())
	}
	if sb.Available() {
		t.Error("DeniedSandbox.Available() = true, want false")
	}

	// Verify that Run returns an error.
	err = sb.Run(context.Background(), "7zz", nil, "/tmp/input", "/tmp/output")
	if err == nil {
		t.Error("DeniedSandbox.Run should always return an error")
	}
}

// TestResolveReturnsBwrapWhenAvailable verifies that Resolve returns a
// BwrapSandbox when bwrap is available.
func TestResolveReturnsBwrapWhenAvailable(t *testing.T) {
	original := newBwrapSandboxFunc
	newBwrapSandboxFunc = func() *BwrapSandbox {
		// Simulate bwrap available on Linux.
		return &BwrapSandbox{bwrapPath: "/usr/bin/bwrap"}
	}
	t.Cleanup(func() { newBwrapSandboxFunc = original })

	// Only works on Linux because Available() checks runtime.GOOS.
	if runtime.GOOS != "linux" {
		t.Skip("BwrapSandbox.Available() requires Linux")
	}

	cfg := config.DefaultConfig()
	cfg.Unsafe = false

	sb, err := Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}
	if sb.Name() != "bwrap" {
		t.Errorf("Resolve returned %q, want bwrap", sb.Name())
	}
}

// TestDeniedSandboxRunErrorIncludesGuidance verifies that the DeniedSandbox
// error message includes the --unsafe flag guidance for the operator.
func TestDeniedSandboxRunErrorIncludesGuidance(t *testing.T) {
	t.Parallel()

	sb := NewDeniedSandbox()
	err := sb.Run(context.Background(), "7zz", nil, "/tmp/input", "/tmp/output")
	if err == nil {
		t.Fatal("expected error from DeniedSandbox.Run")
	}
	if !strings.Contains(err.Error(), "--unsafe") {
		t.Errorf("error message should mention --unsafe, got: %v", err)
	}
}

// TestReplacePathOccurrence verifies path replacement both when the path is
// the whole argument (or a leading prefix of it) and when it is embedded
// inside a larger argument with no separator — the exact shape of 7-Zip's
// "-o<dir>" flag, which is what extract7z passes through Run(). A regression
// here silently breaks sandboxed extraction: the tool would write into the
// sandbox's own throwaway /tmp instead of the bind-mounted output directory,
// exit 0, and leave the real output empty.
func TestReplacePathOccurrence(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		input       string
		path        string
		replacement string
		want        string
	}{
		{
			name: "exact match", input: "/path/to/file",
			path: "/path/to/file", replacement: "/new/path", want: "/new/path",
		},
		{
			name: "prefix with trailing path", input: "/path/to/file/sub/dir",
			path: "/path/to/file", replacement: "/new/path", want: "/new/path/sub/dir",
		},
		{
			name: "no match", input: "/other/path",
			path: "/path/to/file", replacement: "/new/path", want: "/other/path",
		},
		{
			name: "empty strings", input: "",
			path: "", replacement: "", want: "",
		},
		{
			name:  "path embedded after a flag with no separator (7-Zip -o<dir>)",
			input: "-o/tmp/extract-sbom-7z-abc123", path: "/tmp/extract-sbom-7z-abc123",
			replacement: "/output", want: "-o/output",
		},
		{
			name:  "path embedded after a flag, with trailing subpath",
			input: "-o/tmp/extract-sbom-7z-abc123/nested", path: "/tmp/extract-sbom-7z-abc123",
			replacement: "/output", want: "-o/output/nested",
		},
		{
			name:  "does not match a longer sibling directory sharing the prefix",
			input: "-o/tmp/extract-sbom-7z-abc1234", path: "/tmp/extract-sbom-7z-abc123",
			replacement: "/output", want: "-o/tmp/extract-sbom-7z-abc1234",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := replacePathOccurrence(tt.input, tt.path, tt.replacement)
			if got != tt.want {
				t.Errorf("replacePathOccurrence(%q, %q, %q) = %q, want %q",
					tt.input, tt.path, tt.replacement, got, tt.want)
			}
		})
	}
}

// TestSandboxInterfaceCompliance verifies that both concrete types
// satisfy the Sandbox interface at compile time.
func TestSandboxInterfaceCompliance(t *testing.T) {
	t.Parallel()

	var _ Sandbox = (*BwrapSandbox)(nil)
	var _ Sandbox = (*PassthroughSandbox)(nil)
	var _ Sandbox = (*DeniedSandbox)(nil)
}

// TestBwrapSandboxRunCopiesFileThroughMounts exercises the real Bubblewrap
// execution path end-to-end: it invokes an actual bwrap-namespaced process
// that reads the bind-mounted input and writes to the bind-mounted output,
// proving that mount setup and host-to-sandbox path rewriting both work.
// This only runs where bwrap is installed (Linux CI); everywhere else it is
// skipped, since Run's real body is otherwise never exercised by any test.
func TestBwrapSandboxRunCopiesFileThroughMounts(t *testing.T) {
	t.Parallel()

	sb := NewBwrapSandbox()
	if !sb.Available() {
		t.Skip("bwrap not available on this system")
	}

	inputDir := t.TempDir()
	inputFile := filepath.Join(inputDir, "input.txt")
	const content = "hello from the host"
	if err := os.WriteFile(inputFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write input file: %v", err)
	}

	outputDir := t.TempDir()
	outputFile := filepath.Join(outputDir, "copy.txt")

	err := sb.Run(context.Background(), "cp", []string{inputFile, outputFile}, inputFile, outputDir)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	got, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("output file was not created by the sandboxed command: %v", err)
	}
	if string(got) != content {
		t.Errorf("output content = %q, want %q", got, content)
	}
}

// TestBwrapSandboxRunCannotAccessFilesOutsideMounts verifies the core
// isolation guarantee: a file that lives outside the input/output bind
// mounts must not be visible inside the sandbox. This is the actual
// security property the whole package exists to provide, and it can only
// be verified by actually running bwrap.
func TestBwrapSandboxRunCannotAccessFilesOutsideMounts(t *testing.T) {
	t.Parallel()

	sb := NewBwrapSandbox()
	if !sb.Available() {
		t.Skip("bwrap not available on this system")
	}

	secretDir := t.TempDir()
	secretPath := filepath.Join(secretDir, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	inputDir := t.TempDir()
	inputFile := filepath.Join(inputDir, "input.txt")
	if err := os.WriteFile(inputFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write input file: %v", err)
	}
	outputDir := t.TempDir()

	err := sb.Run(context.Background(), "cat", []string{secretPath}, inputFile, outputDir)
	if err == nil {
		t.Fatal("expected cat of a file outside the sandbox mounts to fail, but it succeeded — sandbox isolation is broken")
	}
}

// TestBwrapSandboxInspectIsReadOnly validates that listing a hostile delivery
// is isolated like extracting it.
//
// Part of the system: Bubblewrap backend of the sandbox module.
// Expected outcome: the tool can read the input and its output is returned, but
// it can neither read other host files nor modify the input directory.
func TestBwrapSandboxInspectIsReadOnly(t *testing.T) {
	t.Parallel()

	sb := NewBwrapSandbox()
	if !sb.Available() {
		t.Skip("bwrap not available on this system")
	}

	inputDir := t.TempDir()
	inputFile := filepath.Join(inputDir, "input.txt")
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	for _, file := range []string{inputFile, secretFile} {
		if err := os.WriteFile(file, []byte("content"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	if err := sb.Inspect(context.Background(), "cat", []string{inputFile}, inputFile, &out); err != nil {
		t.Fatalf("Inspect of the input failed: %v", err)
	}
	if out.String() != "content" {
		t.Errorf("output = %q, want %q", out.String(), "content")
	}

	out.Reset()
	if err := sb.Inspect(context.Background(), "cat", []string{secretFile}, inputFile, &out); err == nil || out.Len() > 0 {
		t.Errorf("host file outside the input directory was readable: err=%v output=%q", err, out.String())
	}
	if err := sb.Inspect(context.Background(), "cp", []string{inputFile, "/input/planted"}, inputFile, &out); err == nil {
		t.Error("input directory was writable")
	}
	if _, err := os.Stat(filepath.Join(inputDir, "planted")); !os.IsNotExist(err) {
		t.Errorf("file was planted in the host input directory: %v", err)
	}
}

// TestBuildBwrapArgsMountsOutputOnlyWhenRequested validates which host
// directories a sandboxed tool can write to.
//
// Part of the system: Bubblewrap command construction in the sandbox module.
// Expected outcome: extraction gets exactly the output directory as a writable
// mount; inspection gets none, and its arguments are still translated.
func TestBuildBwrapArgsMountsOutputOnlyWhenRequested(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("bwrap command lines use Unix paths")
	}

	extract := strings.Join(buildBwrapArgs("/usr/bin/7z", "7z", []string{"x", "/in/a.zip", "-o/out"}, "/in/a.zip", "/out"), " ")
	if !strings.Contains(extract, " --bind /out /output ") || !strings.HasSuffix(extract, " -- /tool/7z x /input/a.zip -o/output") {
		t.Errorf("unexpected extraction command line: %s", extract)
	}

	inspect := strings.Join(buildBwrapArgs("/usr/bin/7z", "7z", []string{"l", "/in/a.zip"}, "/in/a.zip", ""), " ")
	if strings.Contains(inspect, " --bind ") || !strings.HasSuffix(inspect, " -- /tool/7z l /input/a.zip") {
		t.Errorf("unexpected inspection command line: %s", inspect)
	}
}

// TestInspectWithoutBwrap validates listing behavior on hosts without bwrap.
//
// Part of the system: passthrough and denied backends of the sandbox module.
// Expected outcome: with --unsafe the tool's output is returned; without it
// the tool is not started and the error points to --unsafe.
func TestInspectWithoutBwrap(t *testing.T) {
	t.Parallel()

	self := testBinary(t)
	args := []string{"-test.list", "^TestInspectWithoutBwrap$"}

	var out bytes.Buffer
	if err := NewPassthroughSandbox().Inspect(context.Background(), self, args, "input", &out); err != nil {
		t.Fatalf("passthrough Inspect failed: %v", err)
	}
	if !strings.Contains(out.String(), "TestInspectWithoutBwrap") {
		t.Errorf("passthrough output = %q, want the tool's standard output", out.String())
	}

	out.Reset()
	err := NewDeniedSandbox().Inspect(context.Background(), self, args, "input", &out)
	if err == nil || !strings.Contains(err.Error(), "--unsafe") {
		t.Errorf("denied error = %v, want a hint to --unsafe", err)
	}
	if out.Len() > 0 {
		t.Errorf("denied sandbox ran the tool: %q", out.String())
	}
}

// TestIsUnderMountedPrefixRecognizesStandardPaths verifies that the
// safety check for bwrap bind-mount deduplication correctly identifies
// directories under /usr and /lib as already mounted.
func TestIsUnderMountedPrefixRecognizesStandardPaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		dir  string
		want bool
	}{
		{"exact /usr", "/usr", true},
		{"under /usr/bin", "/usr/bin", true},
		{"under /usr/local/bin", "/usr/local/bin", true},
		{"exact /lib", "/lib", true},
		{"under /lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu", true},
		{"not mounted /opt", "/opt", false},
		{"not mounted /opt/bin", "/opt/bin", false},
		{"not mounted /home", "/home/user", false},
		{"prefix false positive /usrlocal", "/usrlocal", false},
		{"prefix false positive /library", "/library", false},
		{"empty string", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := isUnderMountedPrefix(tt.dir)
			if got != tt.want {
				t.Errorf("isUnderMountedPrefix(%q) = %v, want %v", tt.dir, got, tt.want)
			}
		})
	}
}
