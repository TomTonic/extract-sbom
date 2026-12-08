package extract

import (
	"bufio"
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/TomTonic/extract-sbom/internal/sandbox"
)

// collect7zListMetadata performs a best-effort `7z l -slt` and extracts
// compact archive metadata for report rendering.
//
// The listing parses untrusted input, so it runs through the sandbox like the
// extraction itself. The tool's exit status is ignored on purpose: 7-Zip lists
// what it can read of a damaged archive before it fails. Returns nil if there
// is no usable metadata, including when the sandbox denies execution.
func collect7zListMetadata(ctx context.Context, sb sandbox.Sandbox, binary string, filePath string) *ArchiveMetadata {
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = sb.Inspect(ctx, binary, []string{"l", "-slt", filePath}, filePath, pw)
		_ = pw.Close()
	}()

	meta := parse7zListing(pr)
	// Closing the read end stops the tool if parsing ended early. Waiting for
	// it guarantees that no process still uses the input when we return.
	_ = pr.Close()
	<-done
	return meta
}

// parse7zListing reads the technical listing of `7z l -slt` as a stream, so
// memory use does not grow with the number of archive entries. Returns nil if
// the listing is unreadable or contains no relevant metadata.
func parse7zListing(listing io.Reader) *ArchiveMetadata {
	meta := &ArchiveMetadata{}
	methods := map[string]struct{}{}
	inHeader := true

	scanner := bufio.NewScanner(listing)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "----------") {
			inHeader = false
			continue
		}

		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		if inHeader {
			switch key {
			case "Type":
				meta.Type = val
			case "Physical Size":
				meta.PhysicalSize = val
			case "Headers Size":
				meta.HeadersSize = val
			case "Solid":
				meta.Solid = val
			case "Blocks":
				meta.Blocks = val
			}
		}

		switch key {
		case "Method":
			if val != "" {
				methods[val] = struct{}{}
			}
		case "Encrypted":
			if val == "+" || strings.EqualFold(val, "true") {
				meta.HasEncryptedItem = true
			}
		}
	}

	if scanErr := scanner.Err(); scanErr != nil {
		return nil
	}

	if len(methods) > 0 {
		meta.Methods = make([]string, 0, len(methods))
		for m := range methods {
			meta.Methods = append(meta.Methods, m)
		}
		sort.Strings(meta.Methods)
	}

	if meta.Type == "" && len(meta.Methods) == 0 && meta.PhysicalSize == "" && meta.HeadersSize == "" &&
		meta.Solid == "" && meta.Blocks == "" && !meta.HasEncryptedItem {
		return nil
	}
	return meta
}

// summarizeExtractedDir walks an extracted directory and returns the count and
// total size of regular files so external-tool extraction metrics match the
// in-process ZIP and TAR extractors.
func summarizeExtractedDir(outDir string) (int, int64, error) {
	entriesCount := 0
	totalSize := int64(0)

	err := filepath.Walk(outDir, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		entriesCount++
		totalSize += info.Size()
		return nil
	})
	if err != nil {
		return 0, 0, err
	}

	return entriesCount, totalSize, nil
}
