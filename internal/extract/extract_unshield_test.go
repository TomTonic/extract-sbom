package extract

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/TomTonic/extract-sbom/internal/config"
	"github.com/TomTonic/extract-sbom/internal/identify"
	"github.com/TomTonic/extract-sbom/internal/safeguard"
)

const (
	cabinetPath    = "/tmp/../tmp/setup.cab"
	harmlessListed = "Cabinet: " + cabinetPath + "\n" +
		"     1204  App Files\\docs\\Read me...txt\n" +
		"       17  App Files\\v1..2\\app.dll\n" +
		" --------  -------\n          2 files\n"
)

// runExtractUnshield extracts a cabinet with a simulated unshield and returns
// the resulting node and work directory.
func runExtractUnshield(t *testing.T, ctx context.Context, sb *recordingSandbox) (node *ExtractionNode, workDir string, err error) { //nolint:revive // t first is the convention for test helpers
	t.Helper()
	lookPathMu.Lock()
	defer lookPathMu.Unlock()
	saved := lookPath
	lookPath = func(string) (string, error) { return "/usr/bin/fake-unshield", nil }
	defer func() { lookPath = saved }()

	workDir = t.TempDir()
	node = &ExtractionNode{Format: identify.FormatInfo{Format: identify.InstallShieldCAB}}
	err = extractUnshield(ctx, node, cabinetPath, sb, workDir, config.DefaultLimits())
	return node, workDir, err
}

// writePayload simulates a successful extraction of one file.
func writePayload(outputDir string) error {
	return os.WriteFile(filepath.Join(outputDir, "payload.bin"), []byte("payload"), 0o600)
}

// TestExtractUnshieldCurrentCompression validates the InstallShield extraction
// for a user whose delivery contains a cabinet with the current compression.
// Expected outcome: the cabinet is extracted with a single unshield run.
func TestExtractUnshieldCurrentCompression(t *testing.T) {
	sb := &recordingSandbox{listing: harmlessListed, run: func(_ string, _ []string, _ string, outputDir string) error {
		return writePayload(outputDir)
	}}

	node, _, err := runExtractUnshield(t, t.Context(), sb)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if node.Status != StatusExtracted || node.EntriesCount != 1 || node.Tool != "unshield" {
		t.Fatalf("status=%v entries=%d tool=%q, want one extracted entry by unshield (%s)", node.Status, node.EntriesCount, node.Tool, node.StatusDetail)
	}
	if len(sb.calls) != 1 {
		t.Fatalf("unshield ran %d times, want 1", len(sb.calls))
	}
	if want := []string{"-d", sb.calls[0].outputDir, "x", cabinetPath}; !reflect.DeepEqual(sb.calls[0].args, want) {
		t.Errorf("args = %v, want %v", sb.calls[0].args, want)
	}
}

// TestExtractUnshieldOldCompression validates the InstallShield extraction for
// a user whose delivery contains a cabinet from an old InstallShield version,
// which unshield only reads with -O.
// Expected outcome: the cabinet is extracted, the report detail names the old
// compression, and files left behind by the failed first run are not reported.
func TestExtractUnshieldOldCompression(t *testing.T) {
	sb := &recordingSandbox{listing: harmlessListed, run: func(_ string, args []string, _ string, outputDir string) error {
		if err := writePayload(outputDir); err != nil {
			return err
		}
		if !slices.Contains(args, "-O") {
			return errors.Join(errors.New("exit status 1"), os.WriteFile(filepath.Join(outputDir, "broken.bin"), nil, 0o600))
		}
		return nil
	}}

	node, workDir, err := runExtractUnshield(t, t.Context(), sb)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if node.Status != StatusExtracted || node.EntriesCount != 1 {
		t.Fatalf("status=%v entries=%d, want one extracted entry (%s)", node.Status, node.EntriesCount, node.StatusDetail)
	}
	if want := "extracted 1 entries (old InstallShield compression)"; node.StatusDetail != want {
		t.Errorf("detail = %q, want %q", node.StatusDetail, want)
	}
	if dirs, _ := os.ReadDir(workDir); len(dirs) != 1 {
		t.Errorf("work directory has %d entries, want only the successful output", len(dirs))
	}
}

// TestExtractUnshieldBothAttemptsFail validates the report of a cabinet that
// cannot be extracted at all, including a crash of unshield in the second run.
// Expected outcome: the node is marked as failed, both causes are named, and no
// partial output is left behind.
func TestExtractUnshieldBothAttemptsFail(t *testing.T) {
	sb := &recordingSandbox{listing: harmlessListed, run: func(_ string, args []string, _ string, _ string) error {
		if slices.Contains(args, "-O") {
			return errors.New("signal: segmentation fault\nstderr: long file list")
		}
		return errors.New("exit status 1")
	}}

	node, workDir, err := runExtractUnshield(t, t.Context(), sb)
	if err != nil {
		t.Fatalf("a broken cabinet must not abort the run: %v", err)
	}
	if node.Status != StatusFailed {
		t.Errorf("status = %v, want %v", node.Status, StatusFailed)
	}
	for _, want := range []string{"exit status 1", "(-O) failed: signal: segmentation fault"} {
		if !strings.Contains(node.StatusDetail, want) {
			t.Errorf("detail %q does not mention %q", node.StatusDetail, want)
		}
	}
	if strings.Contains(node.StatusDetail, "long file list") {
		t.Errorf("detail repeats the tool output of the second run: %q", node.StatusDetail)
	}
	if dirs, _ := os.ReadDir(workDir); len(dirs) != 0 {
		t.Errorf("work directory has %d entries, want none", len(dirs))
	}
}

// TestExtractUnshieldStopsWhenCanceled validates that a timeout or Ctrl+C
// during extraction takes effect immediately.
// Expected outcome: the second attempt is not started.
func TestExtractUnshieldStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	sb := &recordingSandbox{listing: harmlessListed, run: func(string, []string, string, string) error {
		cancel()
		return errors.New("signal: killed")
	}}

	if _, _, err := runExtractUnshield(t, ctx, sb); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if len(sb.calls) != 1 {
		t.Errorf("unshield ran %d times, want 1", len(sb.calls))
	}
}

// TestExtractUnshieldRejectsPathTraversal validates the protection of the
// user's files against a malicious InstallShield cabinet.
// Expected outcome: extraction is never started and a path traversal is
// reported as a hard security violation.
func TestExtractUnshieldRejectsPathTraversal(t *testing.T) {
	for name, entry := range map[string]string{
		"parent segments in the file name are blocked":         `        4  Bovine Files\../../../tmp/moo`,
		"parent segments in the directory name are blocked":    `        4  Files\..\..\Startup\evil.exe`,
		"a leading parent segment is blocked":                  `        4  ..\evil.exe`,
		"a size wider than the column does not hide the path":  ` 123456789012  ..\evil.exe`,
		"a line break in the name does not hide the path":      "        4  Files\\a\n..\\evil.exe",
		"a second cabinet line does not hide the path":         `Cabinet: x\..\..\evil.exe`,
		"trailing spaces that Windows may drop do not hide it": `        4  Files\.. \evil.exe`,
	} {
		t.Run(name, func(t *testing.T) {
			sb := &recordingSandbox{listing: harmlessListed + entry + "\n"}
			_, _, err := runExtractUnshield(t, t.Context(), sb)
			violation := &safeguard.HardSecurityError{}
			if !errors.As(err, &violation) || violation.Violation != "path-traversal" {
				t.Errorf("error = %v, want a path-traversal violation", err)
			}
			if len(sb.calls) != 0 {
				t.Error("the cabinet was extracted despite the violation")
			}
		})
	}
}

// TestExtractUnshieldRequiresCompleteListing validates that a cabinet whose
// entries cannot be checked is not extracted.
// Expected outcome: the node is marked as failed and extraction is not started.
func TestExtractUnshieldRequiresCompleteListing(t *testing.T) {
	for name, sb := range map[string]*recordingSandbox{
		"a failing listing prevents extraction":     {listing: harmlessListed, inspectErr: errors.New("exit status 1")},
		"an unreadable listing prevents extraction": {listing: strings.Repeat("x", 2*1024*1024)},
	} {
		t.Run(name, func(t *testing.T) {
			node, _, err := runExtractUnshield(t, t.Context(), sb)
			if err != nil {
				t.Fatalf("a broken cabinet must not abort the run: %v", err)
			}
			if node.Status != StatusFailed || !strings.Contains(node.StatusDetail, "unshield listing failed") {
				t.Errorf("status=%v detail=%q, want a failed listing", node.Status, node.StatusDetail)
			}
			if len(sb.calls) != 0 {
				t.Error("the cabinet was extracted without a checked listing")
			}
		})
	}
}
