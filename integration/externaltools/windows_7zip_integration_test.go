package externaltools_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TomTonic/extract-sbom/internal/extract"
	"github.com/TomTonic/extract-sbom/internal/sandbox"
)

// TestWindowsInstalled7ZipWorksWithoutPath validates the normal situation of a
// Windows user: 7-Zip was installed with its official installer, which does not
// add it to PATH, and a nested delivery is processed with --unsafe.
//
// Part of the system: interface between the extract module and the real 7-Zip.
// Expected outcome: the delivery and the 7z, CAB and TGZ archives nested in it
// are extracted, and the report data contains neither host paths nor
// backslashes, so it equals the result on other platforms.
func TestWindowsInstalled7ZipWorksWithoutPath(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("covers the Windows installation layout")
	}
	installed := filepath.Join(os.Getenv("ProgramFiles"), "7-Zip", "7z.exe")
	if _, err := os.Stat(installed); err != nil {
		t.Skipf("7-Zip is not installed: %v", err)
	}
	t.Setenv("PATH", t.TempDir())

	input, err := filepath.Abs(filepath.Join("..", "testdata", "release", "release-happy-path.zip"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := baseConfig(input, t.TempDir())
	cfg.WorkDir = t.TempDir()

	tree, err := extract.Extract(context.Background(), input, cfg, sandbox.NewPassthroughSandbox())
	if err != nil {
		t.Fatalf("unexpected extraction error: %v", err)
	}

	extracted := map[string]bool{}
	var visit func(node *extract.ExtractionNode)
	visit = func(node *extract.ExtractionNode) {
		if strings.Contains(node.Path, `\`) {
			t.Errorf("delivery path %q contains a backslash", node.Path)
		}
		if node.Status == extract.StatusExtracted {
			extracted[node.Path] = true
			if node.Tool != "7z" {
				t.Errorf("%s: tool = %q, want %q", node.Path, node.Tool, "7z")
			}
		}
		for _, child := range node.Children {
			visit(child)
		}
	}
	visit(tree)

	for _, want := range []string{
		"release-happy-path.zip",
		"release-happy-path.zip/fixture-level1.7z",
		"release-happy-path.zip/fixture-level1.7z/deep/fixture-nested.cab",
		"release-happy-path.zip/fixture-level1.7z/deep/fixture-nested.tgz",
	} {
		if !extracted[want] {
			t.Errorf("%s was not extracted; extracted: %v", want, extracted)
		}
	}
}
