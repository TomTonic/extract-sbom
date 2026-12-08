package externaltools_test

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TomTonic/extract-sbom/internal/toolsearch"
)

// noAdminKitEnv names the folder with the downloads for
// TestWindowsWithoutAdminRights: extract-sbom.exe, the tool packages and the
// InstallShield samples. The CI job windows-no-admin provides it.
const noAdminKitEnv = "EXTRACT_SBOM_NO_ADMIN_KIT"

// noAdminReport is the part of the JSON report the test looks at.
type noAdminReport struct {
	Runtime struct {
		ToolVersions map[string]string `json:"toolVersions"`
	} `json:"runtime"`
	Entities struct {
		Nodes []struct {
			Path   string `json:"path"`
			Status string `json:"status"`
		} `json:"nodes"`
		Vulnerabilities []struct {
			ID string `json:"vulnerabilityId"`
		} `json:"vulnerabilities"`
	} `json:"entities"`
}

// status returns the extraction status of a delivery path, or "" if the report
// does not contain it.
func (r noAdminReport) status(path string) string {
	for _, node := range r.Entities.Nodes {
		if node.Path == path {
			return node.Status
		}
	}
	return ""
}

// TestWindowsWithoutAdminRights validates INSTALL.md section 7.7 on a real
// Windows: a user without administrator rights unpacks 7-Zip from its MSI
// package, puts it into the tools folder together with Grype and unshield, and
// inspects deliveries.
//
// Part of the system: the built program together with the real external tools.
// Expected outcome: an MSI file and InstallShield cabinets are extracted, Grype
// reports Log4Shell, and a cabinet with path traversal is blocked before it
// writes a file.
func TestWindowsWithoutAdminRights(t *testing.T) {
	kit := os.Getenv(noAdminKitEnv)
	if runtime.GOOS != "windows" || kit == "" {
		t.Skipf("needs Windows and the downloads in %s", noAdminKitEnv)
	}
	requireNoAdminRights(t)

	appDir := t.TempDir()
	app := filepath.Join(appDir, "extract-sbom.exe")
	writeKitFile(t, app, readKitFile(t, kit, "extract-sbom.exe"))
	toolsDir := filepath.Join(appDir, toolsearch.DirName)
	installToolsFolder(t, kit, toolsDir)

	t.Run("delivery is extracted and scanned for vulnerabilities", func(t *testing.T) {
		jar := createZIPInput(t, t.TempDir(), "log4j-core-2.14.1.jar", map[string]string{
			"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Version: 2.14.1\r\n\r\n",
			"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n",
		})
		input := createZIPInput(t, t.TempDir(), "delivery.zip", map[string]string{
			"log4j-core-2.14.1.jar": readKitFile(t, filepath.Dir(jar), filepath.Base(jar)),
			"setup.msi":             readKitFile(t, kit, "7zip.msi"),
			"installshield.zip":     readKitFile(t, kit, "installshield.zip"),
		})

		report, output, exitCode := runWithoutInstalledTools(t, app, input, "--grype")
		if exitCode != 0 {
			t.Errorf("exit code = %d, want 0", exitCode)
		}
		if !strings.Contains(output, "Tools folder: ") {
			t.Error("output does not name the tools folder")
		}
		for _, path := range []string{
			"delivery.zip/setup.msi",
			"delivery.zip/installshield.zip/dpcb1197-Wireplay/DOS/_sys1.cab",
			"delivery.zip/installshield.zip/dpcb1197-Wireplay/DOS/data1.cab",
		} {
			if got := report.status(path); got != "extracted" {
				t.Errorf("%s: status = %q, want %q", path, got, "extracted")
			}
		}
		const log4Shell = "GHSA-jfh8-c2jp-5v3q"
		found := false
		for _, vulnerability := range report.Entities.Vulnerabilities {
			found = found || vulnerability.ID == log4Shell
		}
		if !found {
			t.Errorf("report does not contain %s: %v", log4Shell, report.Entities.Vulnerabilities)
		}
		t.Logf("tool versions: %v", report.Runtime.ToolVersions)
		if t.Failed() {
			t.Logf("output:\n%s", output)
		}
	})

	t.Run("cabinet with path traversal is blocked", func(t *testing.T) {
		input := createZIPInput(t, t.TempDir(), "attack.zip", map[string]string{
			"data1.cab": readKitFile(t, kit, "traversal.cab"),
			"data1.hdr": readKitFile(t, kit, "traversal.hdr"),
		})
		// The cabinet climbs to the root of the drive and writes to this file.
		target := filepath.VolumeName(os.TempDir()) + `\tmp\moo`
		if _, err := os.Stat(target); err == nil {
			t.Fatalf("%s already exists", target)
		}

		report, output, exitCode := runWithoutInstalledTools(t, app, input)
		if exitCode != 2 {
			t.Errorf("exit code = %d, want 2", exitCode)
		}
		if got := report.status("attack.zip/data1.cab"); got != "security-blocked" {
			t.Errorf("status = %q, want %q", got, "security-blocked")
		}
		if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("cabinet wrote outside the output directory: %s (%v)", target, err)
		}
		if t.Failed() {
			t.Logf("output:\n%s", output)
		}
	})
}

// requireNoAdminRights fails the test if the current user belongs to the
// administrators group, because the test would prove nothing then. The group is
// also listed for an administrator whose process is not elevated.
func requireNoAdminRights(t *testing.T) {
	t.Helper()
	const administrators = "S-1-5-32-544"
	groups, err := exec.Command("whoami", "/groups").CombinedOutput()
	if err != nil {
		t.Fatalf("whoami: %v\n%s", err, groups)
	}
	if strings.Contains(string(groups), administrators) {
		t.Fatal("the test must run as a user without administrator rights")
	}
}

// installToolsFolder follows the instructions in INSTALL.md. The msiexec options
// must match the ones documented there.
func installToolsFolder(t *testing.T, kit, toolsDir string) {
	t.Helper()
	if err := os.Mkdir(toolsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	unpacked := filepath.Join(t.TempDir(), "7zip")
	msiexec := exec.Command("msiexec", "/a", filepath.Join(kit, "7zip.msi"), "/qb", "TARGETDIR="+unpacked) //nolint:gosec // G204: paths from the CI job
	if out, err := msiexec.CombinedOutput(); err != nil {
		t.Fatalf("unpack the 7-Zip MSI package: %v\n%s", err, out)
	}
	for _, name := range []string{"7z.exe", "7z.dll"} {
		writeKitFile(t, filepath.Join(toolsDir, name), readKitFile(t, filepath.Join(unpacked, "Files", "7-Zip"), name))
	}
	for archive, files := range map[string][]string{
		"grype.zip":   {"grype.exe"},
		"unshield.7z": {"unshield.exe", "zlib1.dll"},
	} {
		args := append([]string{"e", "-y", "-o" + toolsDir, filepath.Join(kit, archive)}, files...)
		if out, err := exec.Command(filepath.Join(toolsDir, "7z.exe"), args...).CombinedOutput(); err != nil { //nolint:gosec // G204: paths from the CI job
			t.Fatalf("unpack %s: %v\n%s", archive, err, out)
		}
	}
}

// runWithoutInstalledTools runs the program so that it can find external tools
// only in the tools folder, and returns its JSON report, console output and exit
// code.
func runWithoutInstalledTools(t *testing.T, app, input string, flags ...string) (report noAdminReport, output string, exitCode int) {
	t.Helper()
	outputDir := t.TempDir()
	args := append([]string{"--unsafe", "--report", "json", "--output-dir", outputDir}, flags...)
	cmd := exec.Command(app, append(args, input)...) //nolint:gosec // G204: program from the CI job
	cmd.Env = append(os.Environ(), "PATH="+t.TempDir(), "ProgramFiles=", "ProgramW6432=", "ProgramFiles(x86)=")
	out, err := cmd.CombinedOutput()
	exit := &exec.ExitError{}
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("run extract-sbom: %v", err)
	}

	name := strings.TrimSuffix(filepath.Base(input), filepath.Ext(input)) + ".report.json"
	raw, err := os.ReadFile(filepath.Join(outputDir, name))
	if err != nil {
		t.Fatalf("read report: %v\n%s", err, out)
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("parse report: %v", err)
	}
	return report, string(out), cmd.ProcessState.ExitCode()
}

// readKitFile returns the content of a file that the test depends on.
func readKitFile(t *testing.T, dir, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// writeKitFile writes a program or library into the user's own folder.
func writeKitFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil { //nolint:gosec // G306: must be executable
		t.Fatal(err)
	}
}
