// Package toolsearch defines where external tools (7-Zip, unshield, unsquashfs,
// bwrap, Grype) are searched.
//
// It adjusts the environment of the process once at startup. All other modules
// keep using the standard lookup of os/exec and need no knowledge of the rules.
package toolsearch

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// DirName is the name of the optional tools folder next to the extract-sbom
// executable.
//
// It lets users without administrator rights provide the tools as plain files.
// The folder has a distinctive name of its own, and tools directly next to the
// executable are not used: that may be a download folder in which a delivery
// with its own 7z.exe gets unpacked.
const DirName = "extract-sbom-tools"

// toolsDir is the tools folder in use; see Dir.
var toolsDir string

// Setup applies the search rules to this process. The CLI calls it once, before
// any tool is looked up and before other goroutines exist:
//
//   - The tools folder is searched before PATH, if it exists.
//   - The current directory is never searched on Windows.
//
// An error means that a tools folder exists but cannot be used. It should end
// the program, because the user expects the tools in that folder to be used.
func Setup() error {
	if err := skipCurrentDir(); err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate own executable: %w", err)
	}
	return useToolsDir(executable)
}

// Dir returns the absolute path of the tools folder, or an empty string if
// there is none. It is needed where the order of PATH alone is not sufficient,
// and to tell the user which folder is in use.
func Dir() string { return toolsDir }

// skipCurrentDir excludes the current directory from the search on Windows.
//
// Windows searches the current directory before PATH. Go refuses to run a tool
// found that way, but it then also ignores the copy on PATH. A delivery folder
// that happens to contain a 7z.exe or grype.exe would therefore disable the
// installed tool. Windows defines this environment variable to turn the
// behavior off; os/exec honors it, and child processes inherit it. Other
// operating systems ignore the variable.
func skipCurrentDir() error {
	if err := os.Setenv("NoDefaultCurrentDirectoryInExePath", "1"); err != nil {
		return fmt.Errorf("exclude current directory from tool search: %w", err)
	}
	return nil
}

// useToolsDir puts the tools folder next to executable in front of PATH. If
// executable is a symbolic link, the folder next to the actual file counts.
func useToolsDir(executable string) error {
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return fmt.Errorf("resolve own executable: %w", err)
	}
	dir, err := filepath.Abs(filepath.Join(filepath.Dir(resolved), DirName))
	if err != nil {
		return fmt.Errorf("resolve tools folder: %w", err)
	}

	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read tools folder: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("tools folder %s is not a directory", dir)
	}
	separator := string(os.PathListSeparator)
	if strings.Contains(dir, separator) {
		return fmt.Errorf("tools folder %s cannot be used: its path contains %q, which separates the entries of PATH", dir, separator)
	}

	path := dir
	if current := os.Getenv("PATH"); current != "" {
		path += separator + current
	}
	if err := os.Setenv("PATH", path); err != nil {
		return fmt.Errorf("add tools folder to tool search: %w", err)
	}
	toolsDir = dir
	return nil
}
