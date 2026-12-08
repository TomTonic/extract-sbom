package main

import (
	"fmt"
	"os"
)

// skipCurrentDirInToolSearch makes the lookup of external tools (7-Zip,
// unshield, unsquashfs, Grype) ignore the current directory on Windows.
//
// Windows searches the current directory before PATH. Go refuses to run a tool
// found that way, but it then also ignores the copy on PATH. A delivery folder
// that happens to contain a 7z.exe or grype.exe would therefore disable the
// installed tool. Windows defines this environment variable to turn the
// behavior off; os/exec honors it, and child processes inherit it.
//
// main calls it once, before any tool is looked up. Other operating systems
// ignore the variable.
func skipCurrentDirInToolSearch() error {
	if err := os.Setenv("NoDefaultCurrentDirectoryInExePath", "1"); err != nil {
		return fmt.Errorf("exclude current directory from tool search: %w", err)
	}
	return nil
}
