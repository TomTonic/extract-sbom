// Package orchestrator coordinates the end-to-end processing pipeline of
// extract-sbom. It validates configuration, computes input hashes, resolves
// the sandbox, performs extraction, scanning, SBOM assembly, and report
// generation in sequence. It owns the lifecycle of temporary directories
// and produces deterministic exit codes.
package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/TomTonic/extract-sbom/internal/assembly"
	"github.com/TomTonic/extract-sbom/internal/buildinfo"
	"github.com/TomTonic/extract-sbom/internal/config"
	"github.com/TomTonic/extract-sbom/internal/extract"
	"github.com/TomTonic/extract-sbom/internal/policy"
	"github.com/TomTonic/extract-sbom/internal/report"
	"github.com/TomTonic/extract-sbom/internal/sandbox"
	"github.com/TomTonic/extract-sbom/internal/scan"
	"github.com/TomTonic/extract-sbom/internal/vulnscan"
)

// Testable hooks — override in tests to inject errors.
var (
	computeInputSummaryFunc = report.ComputeInputSummary
	scanAllFunc             = scan.ScanAll
	assembleFunc            = assembly.Assemble
	vulnscanRunFunc         = vulnscan.Run
)

// ExitCode represents the process exit status.
type ExitCode int

const (
	// ExitSuccess indicates all subtrees were fully processed.
	ExitSuccess ExitCode = 0
	// ExitPartial indicates some subtrees were skipped or incomplete.
	ExitPartial ExitCode = 1
	// ExitHardSecurity indicates a hard security incident or fatal runtime failure.
	ExitHardSecurity ExitCode = 2
)

// Result holds the outcome of a complete extract-sbom run.
type Result struct {
	ExitCode   ExitCode
	SBOMPath   string
	ReportPath string
	Issues     []report.ProcessingIssue
	Error      error
}

// Run executes the complete extract-sbom processing pipeline.
// It validates configuration, computes input hashes, resolves the sandbox,
// extracts archives recursively, invokes Syft for SBOM generation, assembles
// the consolidated SBOM, and generates the audit report.
//
// The pipeline is designed to always produce output when possible: even if
// hard security events occur after initialization, the SBOM and report are
// still written with affected subtrees marked incomplete.
//
// Parameters:
//   - ctx: context for cancellation and timeout
//   - cfg: the validated run configuration
//
// Returns a Result containing the exit code, output paths, and any fatal error.
func Run(ctx context.Context, cfg config.Config) Result {
	startTime := time.Now()
	generatorInfo := buildinfo.Read()
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] start: %s", filepath.Base(cfg.InputPath))
	issues := make([]report.ProcessingIssue, 0)
	addIssue := func(stage string, err error) {
		if err == nil {
			return
		}
		issues = append(issues, report.ProcessingIssue{Stage: stage, Message: err.Error()})
	}

	var fatalErr error

	// Step 1: Validate configuration.
	cfg.EmitProgress(config.ProgressVerbose, "[extract-sbom] step 1/8: validating configuration")
	if err := cfg.Validate(); err != nil {
		return Result{ExitCode: ExitHardSecurity, Error: fmt.Errorf("configuration: %w", err)}
	}

	// Step 2: Compute input file hashes.
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] step 2/8: hashing input file")
	hashStart := time.Now()
	inputSummary, err := computeInputSummaryFunc(cfg.InputPath)
	if err != nil {
		return Result{ExitCode: ExitHardSecurity, Error: fmt.Errorf("input hash: %w", err)}
	}
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] hashing done in %s", time.Since(hashStart).Round(time.Millisecond))

	// Step 3: Resolve sandbox.
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] step 3/8: resolving sandbox")
	bwrapFound := sandbox.NewBwrapSandbox().Available()
	sb, resolveErr := sandbox.Resolve(cfg)
	addIssue("sandbox-resolve", resolveErr)
	sandboxName := sb.Name()
	sandboxAvailable := sb.Available()
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] sandbox: %s (available=%t)", sandboxName, sandboxAvailable)

	// Check external tool availability early so users don't wait minutes
	// before discovering that MSI/CAB/7z extraction will fail.
	if !sandboxAvailable {
		cfg.EmitProgress(config.ProgressNormal,
			"[extract-sbom] WARNING: sandbox unavailable and --unsafe not set. "+
				"Extraction of MSI, CAB, 7z, ISO, and InstallShield formats will be skipped. "+
				"Pass --unsafe to allow unsandboxed extraction.")
	} else {
		if binary, found := extract.Resolve7zBinary(); !found {
			cfg.EmitProgress(config.ProgressNormal,
				"[extract-sbom] WARNING: 7-Zip (7z, 7zz or 7za) not found. Extraction of ZIP, TAR, MSI, CAB, 7z, RAR, and ISO archives will fail.")
			addIssue("tool-availability", errors.New("7-Zip (7z, 7zz or 7za) not found"))
		} else {
			cfg.EmitProgress(config.ProgressNormal,
				"[extract-sbom] 7-Zip binary: %s", binary)
		}
		if !extract.IsToolAvailable("unshield") {
			cfg.EmitProgress(config.ProgressNormal,
				"[extract-sbom] WARNING: unshield not found on PATH. InstallShield CAB extraction will fail.")
			addIssue("tool-availability", errors.New("unshield not found on PATH"))
		}
		if !extract.IsToolAvailable("unsquashfs") {
			cfg.EmitProgress(config.ProgressNormal,
				"[extract-sbom] INFO: unsquashfs not found on PATH. SquashFS extraction will fall back to 7-Zip.")
		}
	}

	// Step 4: Extract.
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] step 4/8: extracting containers")
	extractStart := time.Now()
	policyEngine := policy.NewEngine(cfg.PolicyMode)

	tree, extractErr := extract.Extract(ctx, cfg.InputPath, cfg, sb)
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] extraction done in %s", time.Since(extractStart).Round(time.Millisecond))
	if extractErr != nil {
		addIssue("extract", extractErr)
		// Record the policy decision.
		decision := policyEngine.Evaluate(policy.Violation{
			Type:     "extraction",
			NodePath: filepath.Base(cfg.InputPath),
			Error:    extractErr,
		})

		if decision.Action == policy.ActionAbort && tree == nil {
			return Result{ExitCode: ExitHardSecurity, Error: fmt.Errorf("extraction: %w", extractErr)}
		}
	}

	// Step 5: Scan with Syft.
	var scans []scan.ScanResult
	var totalScannedComponents int
	if tree != nil {
		cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] step 5/8: scanning with syft")
		scanStart := time.Now()
		scans, err = scanAllFunc(ctx, tree, cfg)
		totalScannedComponents = scan.CountScannedComponents(scans)
		cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] scanning done in %s: %d tasks → %s found",
			time.Since(scanStart).Round(time.Millisecond), len(scans), scan.FormatComponentCount(totalScannedComponents))
		if err != nil {
			addIssue("scan", err)
			// Non-fatal: proceed with whatever we have.
			policyEngine.Evaluate(policy.Violation{
				Type:     "scan",
				NodePath: "root",
				Error:    err,
			})
		}
	}

	// Step 6: Assemble SBOM.
	var assembledBOM *cdx.BOM
	var sbomPath string
	var suppressions []assembly.SuppressionRecord
	if tree != nil {
		cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] step 6/8: assembling sbom")
		assembleStart := time.Now()
		bom, asmSuppressions, asmErr := assembleFunc(tree, scans, cfg)
		suppressions = asmSuppressions
		cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] assembly done in %s", time.Since(assembleStart).Round(time.Millisecond))
		if asmErr == nil {
			finalBOMCount := 0
			if bom != nil && bom.Components != nil {
				finalBOMCount = len(*bom.Components)
			}
			fsCount, lvCount, weakCount, purlCount := 0, 0, 0, 0
			for i := range asmSuppressions {
				switch asmSuppressions[i].Reason {
				case assembly.SuppressionFSArtifact:
					fsCount++
				case assembly.SuppressionLowValueFile:
					lvCount++
				case assembly.SuppressionWeakDuplicate:
					weakCount++
				case assembly.SuppressionPURLDuplicate:
					purlCount++
				}
			}
			cfg.EmitProgress(config.ProgressNormal,
				"[extract-sbom] components: %d raw → removed %d (fs-artifacts=%d, low-value=%d, weak-duplicates=%d, purl-duplicates=%d) → %s in BOM",
				totalScannedComponents, len(asmSuppressions), fsCount, lvCount, weakCount, purlCount,
				scan.BoldText(strconv.Itoa(finalBOMCount)))
		}
		if asmErr != nil {
			addIssue("assembly", asmErr)
			policyEngine.Evaluate(policy.Violation{
				Type:     "assembly",
				NodePath: "root",
				Error:    asmErr,
			})
		} else {
			// Write SBOM.
			inputBase := strings.TrimSuffix(filepath.Base(cfg.InputPath), filepath.Ext(cfg.InputPath))
			sbomCandidate := filepath.Join(cfg.OutputDir, inputBase+sbomExtension(cfg.SBOMFormat))
			sbomPath = sbomCandidate
			var writeErr error
			if cfg.SBOMFormat == "spdx-json" {
				writeErr = assembly.WriteSBOMSPDX(bom, sbomPath)
			} else {
				writeErr = assembly.WriteSBOM(bom, sbomPath, cfg.SBOMFormat)
			}
			if writeErr != nil {
				addIssue("write-sbom", writeErr)
				policyEngine.Evaluate(policy.Violation{
					Type:     "write-sbom",
					NodePath: "root",
					Error:    writeErr,
				})
				sbomPath = ""
				fatalErr = fmt.Errorf("write SBOM: %w", writeErr)
			} else {
				assembledBOM = bom
			}
		}
	}

	// Step 7: Optional vulnerability enrichment using Grype.
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] step 7/8: vulnerability enrichment")
	vulnResult := vulnscanRunFunc(ctx, sbomPath, cfg.GrypeEnabled, assembledBOM)
	if vulnResult != nil {
		for _, issue := range vulnResult.Errors {
			addIssue("vulnscan", fmt.Errorf("%s: %s", issue.Code, issue.Message))
		}
	}

	// Step 8: Generate report(s).
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] step 8/8: writing report(s)")
	endTime := time.Now()
	inputBase := strings.TrimSuffix(filepath.Base(cfg.InputPath), filepath.Ext(cfg.InputPath))
	var reportPath string
	markdownIssueCount := -1

	buildReportData := func() report.ReportData {
		processingIssues := append([]report.ProcessingIssue(nil), issues...)
		rd := report.ReportData{
			Input:           inputSummary,
			Generator:       generatorInfo,
			Config:          cfg,
			Tree:            tree,
			Scans:           scans,
			Vulnerabilities: vulnResult,
			PolicyDecisions: policyEngine.Decisions()}
		rd.SandboxInfo.UnsafeOvr = cfg.Unsafe
		rd.SandboxInfo.Name = sandboxName
		rd.SandboxInfo.Available = sandboxAvailable
		rd.SandboxInfo.BwrapFound = bwrapFound
		rd.ProcessingIssues = processingIssues
		rd.StartTime = startTime
		rd.EndTime = endTime
		rd.BOM = assembledBOM
		rd.SBOMPath = sbomPath
		rd.Suppressions = suppressions
		rd.ToolVersions.SevenZip = extract.GetUsedSevenZipVersion()
		rd.ToolVersions.Unshield = extract.GetUsedUnshieldVersion()
		rd.ToolVersions.Unsquashfs = extract.GetUsedUnsquashfsVersion()
		if vulnResult != nil && vulnResult.GrypeVersion != "" {
			rd.ToolVersions.Grype = "grype " + vulnResult.GrypeVersion
			if vulnResult.DBSchemaVersion != "" {
				rd.ToolVersions.GrypeDB = "db: " + vulnResult.DBSchemaVersion
				if vulnResult.DBBuilt != "" {
					rd.ToolVersions.GrypeDB += ", built " + vulnResult.DBBuilt
				}
			}
		}
		return rd
	}

	mdCfg, mdCfgErr := func() (markdownRenderConfig, error) {
		switch cfg.ReportSelection {
		case config.ReportMarkdown, config.ReportBoth, config.ReportAll:
			return markdownRenderOptionsFromConfig(cfg)
		}
		return markdownRenderConfig{}, nil
	}()

	genMarkdown := func(w io.Writer) error {
		if mdCfgErr != nil {
			return mdCfgErr
		}
		return report.GenerateMarkdownWithEngine(buildReportData(), cfg.Language, w, mdCfg.Engine, mdCfg.Template)
	}

	// Write each requested report format. markdownPath is kept in outer scope so
	// the rewrite (below) can reference it after other formats are written.
	var markdownPath string
	switch cfg.ReportSelection {
	case config.ReportMarkdown, config.ReportBoth, config.ReportAll:
		markdownPath = filepath.Join(cfg.OutputDir, inputBase+".report.md")
		if writeReportFile("markdown", markdownPath, &reportPath, &fatalErr, addIssue, genMarkdown) {
			markdownIssueCount = len(issues)
		}
	}

	switch cfg.ReportSelection {
	case config.ReportJSON, config.ReportBoth, config.ReportAll:
		genJSON := report.GenerateJSON
		if cfg.LegacyJSON {
			genJSON = report.GenerateJSONLegacy
		}
		writeReportFile("json", filepath.Join(cfg.OutputDir, inputBase+".report.json"),
			&reportPath, &fatalErr, addIssue,
			func(w io.Writer) error { return genJSON(buildReportData(), w) })
	}

	switch cfg.ReportSelection {
	case config.ReportHTML, config.ReportAll:
		writeReportFile("html", filepath.Join(cfg.OutputDir, inputBase+".report.html"),
			&reportPath, &fatalErr, addIssue,
			func(w io.Writer) error { return report.GenerateHTML(buildReportData(), cfg.Language, w) })
	}

	if cfg.ReportSelection == config.ReportSARIF {
		writeReportFile("sarif", filepath.Join(cfg.OutputDir, inputBase+".sarif.json"),
			&reportPath, &fatalErr, addIssue,
			func(w io.Writer) error { return report.GenerateSARIF(buildReportData(), w) })
	}

	// If writing other formats added new issues, rewrite markdown to include them.
	if markdownIssueCount >= 0 && len(issues) > markdownIssueCount {
		writeReportFile("markdown", markdownPath, nil, &fatalErr, addIssue, genMarkdown)
	}

	// Step 8: Clean up temporary directories.
	if tree != nil {
		extract.CleanupNode(tree)
	}

	// Step 9: Determine exit code.
	exitCode := ExitSuccess
	switch {
	case fatalErr != nil:
		exitCode = ExitHardSecurity
	case policyEngine.HasHardSecurityIncident() || treeHasHardSecurity(tree):
		exitCode = ExitHardSecurity
	case policyEngine.HasSkip() || policyEngine.HasAbort() || treeHasIncomplete(tree) || hasScanFailures(scans):
		exitCode = ExitPartial
	}
	cfg.EmitProgress(config.ProgressNormal, "[extract-sbom] done in %s (exit=%d)", time.Since(startTime).Round(time.Millisecond), exitCode)

	return Result{
		ExitCode:   exitCode,
		SBOMPath:   sbomPath,
		ReportPath: reportPath,
		Issues:     append([]report.ProcessingIssue(nil), issues...),
		Error:      fatalErr,
	}
}
