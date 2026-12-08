package extract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/TomTonic/extract-sbom/internal/config"
	"github.com/TomTonic/extract-sbom/internal/safeguard"
	"github.com/TomTonic/extract-sbom/internal/sandbox"
)

// unshieldSizeColumn matches the file size that precedes each listed name.
var unshieldSizeColumn = regexp.MustCompile(`^\s*\d+\s\s`)

// extractUnshield extracts InstallShield CABs using unshield via the sandbox.
// After extraction, safeguard validates the materialized output tree for
// symlinks, special files, and resource limit violations.
//
// InstallShield has used two compression layouts, and unshield does not detect
// which one a cabinet uses. The current layout is tried first; if that fails,
// the extraction is repeated once with -O for the old layout, in a fresh output
// directory. unshield 1.6.2 can crash when -O is applied to the wrong layout,
// which is handled like any other failed attempt.
//
// Before anything is written, the entry names are checked for path traversal;
// see checkUnshieldListing.
//
// Passwords are not supported because unshield has no option to supply one.
func extractUnshield(ctx context.Context, node *ExtractionNode, filePath string, sb sandbox.Sandbox, workDir string, limits config.Limits) error {
	node.Tool = "unshield"
	if !IsToolAvailable("unshield") {
		node.Status = StatusToolMissing
		node.StatusDetail = "unshield is not installed; cannot extract InstallShield CAB"
		return nil
	}
	captureUnshieldVersion()
	node.SandboxUsed = sb.Name()

	if err := checkUnshieldListing(ctx, sb, filePath); err != nil {
		violation := &safeguard.HardSecurityError{}
		if errors.As(err, &violation) {
			return err
		}
		node.Status = StatusFailed
		node.StatusDetail = fmt.Sprintf("unshield listing failed: %v", err)
		return ctx.Err()
	}

	outDir, firstErr, err := runUnshield(ctx, sb, filePath, workDir)
	if err != nil {
		return err
	}
	if firstErr == nil {
		return finalizeExternalExtraction(node, outDir, limits)
	}

	node.Status = StatusFailed
	node.StatusDetail = fmt.Sprintf("unshield extraction failed: %v", firstErr)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	outDir, retryErr, err := runUnshield(ctx, sb, filePath, workDir, "-O")
	if err != nil {
		return err
	}
	if retryErr != nil {
		// The first line names the cause (exit status or signal). The tool
		// output that follows would only repeat the list of files.
		cause, _, _ := strings.Cut(retryErr.Error(), "\n")
		node.StatusDetail += "\nretry with old InstallShield compression (-O) failed: " + cause
		return ctx.Err()
	}

	if err := finalizeExternalExtraction(node, outDir, limits); err != nil {
		return err
	}
	node.StatusDetail += " (old InstallShield compression)"
	return nil
}

// runUnshield performs one extraction attempt into a new directory below
// workDir. options are placed before the extract command.
//
// A failure of the tool itself is returned as toolErr, so the caller can decide
// whether to retry; the output directory is removed in that case. err reports
// that the attempt could not be started at all.
func runUnshield(ctx context.Context, sb sandbox.Sandbox, filePath string, workDir string, options ...string) (outDir string, toolErr error, err error) {
	outDir, err = os.MkdirTemp(workDir, "extract-sbom-unshield-*")
	if err != nil {
		return "", nil, fmt.Errorf("extract: create temp dir: %w", err)
	}
	args := append(append([]string{}, options...), "-d", outDir, "x", filePath)
	if toolErr = sb.Run(ctx, "unshield", args, filePath, outDir); toolErr != nil {
		os.RemoveAll(outDir)
		return "", toolErr, nil
	}
	return outDir, nil, nil
}

// checkUnshieldListing lists the cabinet without extracting it and returns a
// HardSecurityError if an entry would leave the output directory.
//
// unshield 1.6.2 only checks for path traversal when built against glibc. On
// Windows, macOS and Alpine it writes to "../../file" without complaint, and
// the safeguard walk after extraction cannot notice files outside the output
// directory. Without bwrap nothing else would stop them, so the names have to
// be checked up front.
//
// Any other error means that the listing is incomplete. The caller must not
// extract in that case.
func checkUnshieldListing(ctx context.Context, sb sandbox.Sandbox, filePath string) error {
	pr, pw := io.Pipe()
	toolErr := make(chan error, 1)
	go func() {
		err := sb.Inspect(ctx, "unshield", []string{"l", filePath}, filePath, pw)
		_ = pw.Close()
		toolErr <- err
	}()

	listingErr := validateUnshieldListing(pr)
	// Closing the read end stops the tool if the check ended early.
	_ = pr.Close()
	err := <-toolErr
	if listingErr != nil {
		return listingErr
	}
	return err
}

// validateUnshieldListing checks the output of `unshield l`. Apart from the
// first line, which names the cabinet itself, every line is checked with and
// without its size column, so a line break inside an entry name cannot hide a
// path.
func validateUnshieldListing(listing io.Reader) error {
	scanner := bufio.NewScanner(listing)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for first := true; scanner.Scan(); first = false {
		line := scanner.Text()
		if first && strings.HasPrefix(line, "Cabinet: ") {
			continue
		}
		name := unshieldSizeColumn.ReplaceAllString(line, "")
		if hasParentSegment(line) || hasParentSegment(name) {
			return &safeguard.HardSecurityError{
				Violation: "path-traversal",
				Path:      name,
				Detail:    "InstallShield entry attempts path traversal",
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read unshield listing: %w", err)
	}
	return nil
}

// hasParentSegment reports whether a path contains a ".." segment. Both slash
// types separate segments on every platform, because unshield converts
// backslashes. Segments such as ".. " or "..." count as well, since Windows may
// drop trailing spaces and dots.
func hasParentSegment(path string) bool {
	for segment := range strings.FieldsFuncSeq(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if strings.Contains(segment, "..") && strings.Trim(segment, ". \t\r") == "" {
			return true
		}
	}
	return false
}
