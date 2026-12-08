// Package sandbox provides isolation wrappers for executing external binaries
// (7-Zip, unshield) during archive extraction. It supports Bubblewrap-based
// namespace isolation on Linux and a passthrough fallback for environments
// where sandboxing is unavailable (requiring --unsafe).
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/TomTonic/extract-sbom/internal/config"
)

// Sandbox defines the interface for executing external commands in an
// isolated environment. Implementations bind-mount the input path read-only
// and the output directory read-write, preventing the external tool from
// accessing the broader filesystem.
type Sandbox interface {
	// Run executes the command inside the sandbox.
	// inputPath is bind-mounted read-only; outputDir is bind-mounted read-write.
	// The command and args refer to paths as they appear inside the sandbox.
	//
	// Parameters:
	//   - ctx: context for cancellation and timeout
	//   - cmd: the external binary to execute (e.g., "7zz", "unshield")
	//   - args: arguments to pass to the binary
	//   - inputPath: host filesystem path to the input file (mounted read-only)
	//   - outputDir: host filesystem path to the output directory (mounted read-write)
	//
	// Returns an error if execution fails or the sandbox cannot be established.
	Run(ctx context.Context, cmd string, args []string, inputPath string, outputDir string) error

	// Inspect executes a command that only reads the input, such as an archive
	// listing, and streams its standard output to stdout. It exists so that
	// such commands get the same isolation as Run: no tool may open untrusted
	// input outside the sandbox. The command gets no writable host directory.
	//
	// Parameters are the same as for Run, except:
	//   - stdout: receives the standard output; it is untrusted data of
	//     unbounded size, so callers should process it as a stream
	//
	// Returns an error if execution fails or the sandbox cannot be established.
	// Output written before a failure has already been passed to stdout.
	Inspect(ctx context.Context, cmd string, args []string, inputPath string, stdout io.Writer) error

	// Available reports whether this sandbox mechanism is functional on the
	// current system.
	Available() bool

	// Name returns a human-readable identifier for audit logging.
	Name() string
}

// BwrapSandbox implements Sandbox using Bubblewrap (bwrap) for Linux
// namespace isolation. It creates new mount, PID, IPC, UTS, network, and
// user namespaces for each invocation.
type BwrapSandbox struct {
	bwrapPath string
}

// NewBwrapSandbox creates a new Bubblewrap-based sandbox.
// It locates the bwrap binary on the system PATH.
//
// Usage: call Available() to check if bwrap is installed before using Run().
func NewBwrapSandbox() *BwrapSandbox {
	path, _ := exec.LookPath("bwrap")
	return &BwrapSandbox{bwrapPath: path}
}

// Available reports whether bwrap is installed and the current OS is Linux.
// Bubblewrap requires Linux namespaces and is not available on macOS.
func (b *BwrapSandbox) Available() bool {
	return b.bwrapPath != "" && runtime.GOOS == "linux"
}

// Name returns "bwrap" for audit logging.
func (b *BwrapSandbox) Name() string {
	return "bwrap"
}

// Run executes the command under Bubblewrap namespace isolation.
// The input file's directory is bind-mounted read-only at /input, and the
// output directory is bind-mounted read-write at /output. Network access,
// IPC, and PID namespaces are all isolated.
//
// The tool binary is always mounted at /tool/<name> inside the sandbox,
// regardless of where it lives on the host. This avoids the --tmpfs /tmp
// shadow problem that would hide binaries stored under /tmp (e.g. in test
// temp directories).
func (b *BwrapSandbox) Run(ctx context.Context, cmd string, args []string, inputPath string, outputDir string) error {
	return b.execute(ctx, cmd, args, inputPath, outputDir, nil)
}

// Inspect executes a read-only command under the same isolation as Run, but
// without mounting an output directory.
func (b *BwrapSandbox) Inspect(ctx context.Context, cmd string, args []string, inputPath string, stdout io.Writer) error {
	return b.execute(ctx, cmd, args, inputPath, "", stdout)
}

// execute implements Run and Inspect. An empty outputDir means that no writable
// host directory is mounted; a nil stdout discards the standard output.
func (b *BwrapSandbox) execute(ctx context.Context, cmd string, args []string, inputPath string, outputDir string, stdout io.Writer) error {
	if !b.Available() {
		return errors.New("sandbox: bwrap is not available")
	}

	// Resolve the actual command to execute inside the sandbox.
	cmdPath, err := exec.LookPath(cmd)
	if err != nil {
		return fmt.Errorf("sandbox: cannot find %s: %w", cmd, err)
	}

	c := exec.CommandContext(ctx, b.bwrapPath, buildBwrapArgs(cmdPath, filepath.Base(cmd), args, inputPath, outputDir)...) //nolint:gosec // G204: fixed sandbox binary; tool arguments are passed without a shell
	var stderr bytes.Buffer
	c.Stdout = stdout
	c.Stderr = &stderr

	if err := c.Run(); err != nil {
		return fmt.Errorf("sandbox: bwrap execution failed: %w\nstderr: %s", err, stderr.String())
	}

	return nil
}

// buildBwrapArgs returns the complete bwrap command line for running the tool
// at cmdPath, with host paths in args translated to sandbox paths. If outputDir
// is empty, the sandbox has no writable host directory.
func buildBwrapArgs(cmdPath string, toolName string, args []string, inputPath string, outputDir string) []string {
	inputDir := filepath.Dir(inputPath)
	inputName := filepath.Base(inputPath)

	// Mount the binary at /tool/<name> so it is accessible regardless of
	// where it lives on the host (including /tmp which is shadowed by
	// --tmpfs /tmp) and regardless of the PATH inside the sandbox.
	toolInsideSandbox := "/tool/" + toolName

	bwrapArgs := []string{"--ro-bind", inputDir, "/input"}
	if outputDir != "" {
		bwrapArgs = append(bwrapArgs, "--bind", outputDir, "/output")
	}
	bwrapArgs = append(bwrapArgs,
		"--ro-bind", "/usr", "/usr",
		"--ro-bind", "/lib", "/lib",
		"--symlink", "/usr/lib64", "/lib64",
		// /bin → /usr/bin lets shell scripts (#!/bin/sh) work inside the sandbox
		// on merged-usr Linux distributions (Ubuntu 22.04+, Fedora 37+, etc.).
		"--symlink", "/usr/bin", "/bin",
		"--dir", "/tool",
		"--ro-bind", cmdPath, toolInsideSandbox,
		"--tmpfs", "/tmp",
		"--proc", "/proc",
		"--dev", "/dev",
		"--unshare-all",
		"--new-session",
		"--die-with-parent",
		"--",
		toolInsideSandbox,
	)

	// Replace input/output paths in args with sandbox-internal paths. This
	// must find the path even when it is not the whole argument — callers
	// like 7-Zip's "-o<dir>" flag concatenate the path directly onto a flag
	// with no separator.
	for _, arg := range args {
		sandboxArg := arg
		sandboxArg = replacePathOccurrence(sandboxArg, inputPath, "/input/"+inputName)
		if outputDir != "" {
			sandboxArg = replacePathOccurrence(sandboxArg, outputDir, "/output")
		}
		bwrapArgs = append(bwrapArgs, sandboxArg)
	}

	return bwrapArgs
}

// isUnderMountedPrefix reports whether dir falls under one of the
// always-mounted read-only prefixes (/usr, /lib). Used to avoid redundant
// or security-problematic bind-mounts of tool parent directories.
func isUnderMountedPrefix(dir string) bool {
	for _, prefix := range []string{"/usr", "/lib"} {
		if dir == prefix || strings.HasPrefix(dir, prefix+"/") {
			return true
		}
	}
	return false
}

// replacePathOccurrence replaces the first occurrence of a path anywhere in
// s — not just when it is the whole string or a leading prefix — with
// replacement. This is required because some tools (7-Zip's "-o<dir>")
// concatenate a flag directly onto the path with no separator, so the path
// does not start at s[0]. The match must still land on a full path segment:
// what follows it in s must be either the end of the string or a '/', so
// "/tmp/out" does not falsely match inside "/tmp/out2".
func replacePathOccurrence(s, path, replacement string) string {
	idx := strings.Index(s, path)
	if idx == -1 {
		return s
	}
	end := idx + len(path)
	if end != len(s) && s[end] != '/' {
		return s
	}
	return s[:idx] + replacement + s[end:]
}

// PassthroughSandbox implements Sandbox without any isolation.
// It executes commands directly on the host. This is the fallback used
// when --unsafe is specified and bwrap is not available.
type PassthroughSandbox struct{}

// NewPassthroughSandbox creates a new passthrough (no-isolation) sandbox.
// This should only be used when the operator has explicitly opted into
// unsafe mode via --unsafe.
func NewPassthroughSandbox() *PassthroughSandbox {
	return &PassthroughSandbox{}
}

// Available always returns true — passthrough execution is always possible.
func (p *PassthroughSandbox) Available() bool {
	return true
}

// Name returns "passthrough" for audit logging, making it clear in the
// report that no isolation was used.
func (p *PassthroughSandbox) Name() string {
	return "passthrough"
}

// Run executes the command directly without sandbox isolation.
// The inputPath and outputDir are used as-is on the host filesystem.
func (p *PassthroughSandbox) Run(ctx context.Context, cmd string, args []string, _ string, _ string) error {
	return p.execute(ctx, cmd, args, nil)
}

// Inspect executes the read-only command directly without sandbox isolation
// and streams its standard output to stdout.
func (p *PassthroughSandbox) Inspect(ctx context.Context, cmd string, args []string, _ string, stdout io.Writer) error {
	return p.execute(ctx, cmd, args, stdout)
}

// execute implements Run and Inspect. A nil stdout discards the output.
func (p *PassthroughSandbox) execute(ctx context.Context, cmd string, args []string, stdout io.Writer) error {
	cmdPath, err := exec.LookPath(cmd)
	if err != nil {
		return fmt.Errorf("sandbox: cannot find %s: %w", cmd, err)
	}

	var stderr bytes.Buffer
	c := exec.CommandContext(ctx, cmdPath, args...)
	c.Stdout = stdout
	c.Stderr = &stderr

	if err := c.Run(); err != nil {
		return fmt.Errorf("sandbox: %s execution failed: %w\nstderr: %s", filepath.Base(cmd), err, stderr.String())
	}

	return nil
}

// DeniedSandbox implements Sandbox by refusing all execution attempts.
// It is used when bwrap is unavailable and --unsafe was not specified,
// ensuring that external tools never run unsandboxed without explicit opt-in.
type DeniedSandbox struct{}

// NewDeniedSandbox creates a sandbox that blocks all execution.
// This is the gated backend described in the design: external tool invocations
// fail with a clear error message rather than silently running unsandboxed.
func NewDeniedSandbox() *DeniedSandbox {
	return &DeniedSandbox{}
}

// Available always returns false — this sandbox blocks execution.
func (d *DeniedSandbox) Available() bool {
	return false
}

// Name returns "denied" for audit logging.
func (d *DeniedSandbox) Name() string {
	return "denied"
}

// Run always returns an error explaining that sandboxed execution is not possible.
func (d *DeniedSandbox) Run(_ context.Context, cmd string, _ []string, _ string, _ string) error {
	return fmt.Errorf("sandbox: cannot execute %s: bwrap is not available and --unsafe was not specified; "+
		"pass --unsafe to allow unsandboxed extraction", cmd)
}

// Inspect always fails like Run: reading untrusted input with an external tool
// needs isolation or an explicit opt-in just as much as extracting it.
func (d *DeniedSandbox) Inspect(ctx context.Context, cmd string, args []string, inputPath string, _ io.Writer) error {
	return d.Run(ctx, cmd, args, inputPath, "")
}

// Resolve determines the appropriate sandbox implementation based on the
// configuration. If bwrap is available, it returns a BwrapSandbox. If bwrap
// is unavailable and cfg.Unsafe is true, it returns a PassthroughSandbox.
// If bwrap is unavailable and cfg.Unsafe is false, it returns a DeniedSandbox
// that blocks all external tool execution with a clear error.
//
// Parameters:
//   - cfg: the run configuration, particularly the Unsafe flag
//
// Returns the selected Sandbox implementation and an optional resolution error.
//
// If bwrap is unavailable and cfg.Unsafe is false, Resolve returns a
// DeniedSandbox together with a non-nil error so callers can surface the
// condition explicitly while preserving deterministic denied behavior.
// newBwrapSandboxFunc is the factory used by Resolve to create a
// BwrapSandbox. Tests can override this to simulate bwrap absence on
// platforms where bwrap is actually installed.
var newBwrapSandboxFunc = NewBwrapSandbox

// Resolve returns the appropriate Sandbox implementation for the given configuration.
// It attempts to use bwrap (bubblewrap) for sandboxed extraction if available,
// otherwise returns a passthrough sandbox if --unsafe mode is enabled.
func Resolve(cfg config.Config) (Sandbox, error) {
	bwrap := newBwrapSandboxFunc()
	if bwrap.Available() {
		return bwrap, nil
	}

	if cfg.Unsafe {
		return NewPassthroughSandbox(), nil
	}

	return NewDeniedSandbox(), errors.New("sandbox: bwrap is not available and --unsafe was not specified")
}
