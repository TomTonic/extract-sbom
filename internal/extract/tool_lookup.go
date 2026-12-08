package extract

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/TomTonic/extract-sbom/internal/toolsearch"
)

// sevenZipCandidates lists the binary names tried in priority order. The order
// follows how common each name actually is, measured by installing the
// dependency our own packages declare and listing what landed in PATH:
//
//	                            7z   7za  7zz
//	Debian 13, Ubuntu 24.04     yes  yes  -
//	Fedora 41                   yes  yes  -
//	Arch                        yes  yes  -
//	Alpine 3.22/3.23/edge       yes  -    yes
//	macOS (sevenzip + p7zip)    yes  yes  yes
//
// 7z is present everywhere, so it is tried first. 7zz is next because Alpine
// is the one platform that ships it instead of 7za. 7za comes last: it is the
// "standalone" build with a reduced codec set, so it is the least capable of
// the three and is only worth reaching when neither of the others exists.
//
// The names carry no ".exe" suffix: on Windows exec.LookPath appends the
// extensions listed in PATHEXT itself.
var sevenZipCandidates = []string{"7z", "7zz", "7za"}

// lookPath resolves an executable name or path. It is a variable so tests can
// simulate tool presence. The default must stay exec.LookPath: it is the same
// lookup the sandbox uses to run the tool, and it knows the Windows rules
// (PATHEXT instead of Unix execute permission bits).
var lookPath = exec.LookPath

// sevenZipLocation describes a resolved 7-Zip executable.
type sevenZipLocation struct {
	// name is the canonical tool name ("7z", "7zz" or "7za") used in reports
	// and diagnostics. It never contains a host-specific path.
	name string
	// command is what has to be executed: the bare name if the tool is on
	// PATH, otherwise the absolute path of the executable.
	command string
}

// locate7z finds the 7-Zip executable to use.
//
// toolsDir is the tools folder next to extract-sbom, or empty. Any 7-Zip in it
// wins, even if PATH offers a name with higher priority. The folder is the first
// entry of PATH (see package toolsearch), so the bare name is enough to run it.
//
// PATH comes next, so users can override the choice. On Windows the standard
// installation directories are searched as well, because the official 7-Zip
// installer does not add itself to PATH.
//
// If nothing is found it returns false and a location named "7z", the canonical
// name for tool-missing diagnostics.
//
// goos and getenv are parameters so the Windows behavior is testable on every
// platform; production code passes runtime.GOOS and os.Getenv.
func locate7z(goos string, getenv func(string) string, toolsDir string) (sevenZipLocation, bool) {
	if toolsDir != "" {
		for _, name := range sevenZipCandidates {
			if _, err := lookPath(filepath.Join(toolsDir, name)); err == nil {
				return sevenZipLocation{name: name, command: name}, true
			}
		}
	}

	for _, name := range sevenZipCandidates {
		if _, err := lookPath(name); err == nil {
			return sevenZipLocation{name: name, command: name}, true
		}
	}

	if goos == "windows" {
		// ProgramW6432 is the 64-bit directory even for a 32-bit process.
		for _, key := range []string{"ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"} {
			dir := getenv(key)
			if !filepath.IsAbs(dir) {
				continue // unset, or relative to an untrusted working directory
			}
			candidate := filepath.Join(dir, "7-Zip", "7z.exe")
			if _, err := lookPath(candidate); err == nil {
				return sevenZipLocation{name: "7z", command: candidate}, true
			}
		}
	}

	return sevenZipLocation{name: "7z", command: "7z"}, false
}

// resolve7z locates 7-Zip on the current host; see locate7z.
func resolve7z() (sevenZipLocation, bool) {
	return locate7z(runtime.GOOS, os.Getenv, toolsearch.Dir())
}

// Resolve7zBinary returns the canonical name of the 7-Zip binary that will be
// used for extraction and true, or ("7z", false) if 7-Zip is not available.
// The name is meant for messages and reports; it is not necessarily on PATH.
func Resolve7zBinary() (string, bool) {
	loc, found := resolve7z()
	return loc.name, found
}

// IsToolAvailable reports whether an external tool can be resolved from PATH.
// For 7-Zip use Resolve7zBinary, which also covers alternative binary names and
// installation directories.
func IsToolAvailable(tool string) bool {
	_, err := lookPath(tool)
	return err == nil
}
