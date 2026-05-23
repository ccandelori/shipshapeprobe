// Package deps audits the target project's npm dependencies. It shells
// out to npm/pnpm/yarn audit, parses both the npm v7+ vulnerabilities
// shape and the npm v6 / pnpm advisories shape, filters to
// high/critical, and grep-walks the api/, web/, shared/ workspaces to
// label which features depend on each vulnerable package.
//
// The probe needs no HTTP access and no session — it's pure local
// fs/exec, so it makes a clean end-to-end smoke for the runner.
package deps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

// Probe is the deps probe instance registered with the runner.
type Probe struct{}

func (p Probe) Category() finding.Category { return finding.CategoryDeps }

// init wires the probe into the central registry. Importing this
// package (via `_ "shipshapesec/internal/probes/deps"` or a normal
// import) is enough to make it discoverable.
func init() { probes.Register(Probe{}) }

var severityMap = map[string]severity.Level{
	"info":     severity.Info,
	"low":      severity.Low,
	"moderate": severity.Medium,
	"medium":   severity.Medium,
	"high":     severity.High,
	"critical": severity.Critical,
}

var reportableSeverities = map[severity.Level]bool{
	severity.High:     true,
	severity.Critical: true,
}

var featurePrefixes = [][2]string{
	{"api/", "backend"},
	{"web/", "frontend"},
	{"shared/", "shared types"},
}

var sourceSkipDirs = map[string]bool{
	"node_modules": true, "dist": true, "build": true, "coverage": true,
	".git": true, "uploads": true, "dev-dist": true, ".turbo": true,
	".next": true, ".cache": true,
}

var sourceFileExts = map[string]bool{
	".ts": true, ".tsx": true, ".js": true, ".jsx": true,
	".mjs": true, ".cjs": true,
}

// AuditCmd returns the audit shell command and args for shipDir, based
// on the lockfile present. Defaults to pnpm when no lockfile is found
// (Ship uses pnpm in production).
func AuditCmd(shipDir string) (string, []string) {
	if fileExists(filepath.Join(shipDir, "package-lock.json")) {
		return "npm", []string{"audit", "--json"}
	}
	if fileExists(filepath.Join(shipDir, "pnpm-lock.yaml")) {
		return "pnpm", []string{"audit", "--json"}
	}
	if fileExists(filepath.Join(shipDir, "yarn.lock")) {
		return "yarn", []string{"audit", "--json"}
	}
	return "pnpm", []string{"audit", "--json"}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// RunAudit shells out to (cmd args...) in shipDir and parses the JSON
// stdout. Audit tools exit non-zero when vulnerabilities are found;
// that's normal and we still parse stdout. Returns the parsed JSON as
// a generic map. Errors out only when stdout is empty or unparseable.
func RunAudit(ctx context.Context, shipDir, cmd string, args []string) (map[string]any, error) {
	c := exec.CommandContext(ctx, cmd, args...)
	c.Dir = shipDir
	out, err := c.Output()
	// exitErr is fine; we still want the stdout.
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return nil, fmt.Errorf("run %s: %w", cmd, err)
	}
	if len(strings.TrimSpace(string(out))) == 0 {
		return nil, fmt.Errorf("audit produced no output (cmd=%s; exit=%v)",
			cmd, exitErr)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil, fmt.Errorf("audit output is not valid JSON: %w", err)
	}
	return parsed, nil
}

// Vulnerability is the normalised shape we hold each audit entry in
// after coercing from whichever audit shape produced it.
type Vulnerability struct {
	Name         string
	Severity     severity.Level
	VersionRange string
	FixAvailable any // map[string]any, true, or false
	Via          []any
	Paths        []string
}

// ParseVulnerabilities reads an audit JSON map and returns the
// normalised vulns. Handles both npm v7+ (.vulnerabilities) and
// npm v6 / pnpm (.advisories) shapes. Unknown severities are dropped.
func ParseVulnerabilities(audit map[string]any) []Vulnerability {
	if vulns, ok := audit["vulnerabilities"].(map[string]any); ok && len(vulns) > 0 {
		return parseNPMv7(vulns)
	}
	if advs, ok := audit["advisories"].(map[string]any); ok && len(advs) > 0 {
		return parsePNPMAdvisories(advs)
	}
	return nil
}

func parseNPMv7(vulns map[string]any) []Vulnerability {
	out := make([]Vulnerability, 0, len(vulns))
	for _, raw := range vulns {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, _ := entry["name"].(string)
		sevStr, _ := entry["severity"].(string)
		sev, ok := severityMap[strings.ToLower(sevStr)]
		if !ok || name == "" {
			continue
		}
		rangeStr, _ := entry["range"].(string)
		via, _ := entry["via"].([]any)
		nodes, _ := entry["nodes"].([]any)
		paths := make([]string, 0, len(nodes))
		for _, n := range nodes {
			if s, ok := n.(string); ok {
				paths = append(paths, s)
			}
		}
		out = append(out, Vulnerability{
			Name:         name,
			Severity:     sev,
			VersionRange: rangeStr,
			FixAvailable: entry["fixAvailable"],
			Via:          via,
			Paths:        paths,
		})
	}
	return out
}

func parsePNPMAdvisories(advs map[string]any) []Vulnerability {
	out := make([]Vulnerability, 0, len(advs))
	for _, raw := range advs {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, _ := entry["module_name"].(string)
		sevStr, _ := entry["severity"].(string)
		sev, ok := severityMap[strings.ToLower(sevStr)]
		if !ok || name == "" {
			continue
		}
		vulnRange, _ := entry["vulnerable_versions"].(string)
		title, _ := entry["title"].(string)
		url, _ := entry["url"].(string)
		patched, _ := entry["patched_versions"].(string)

		var paths []string
		if findings, ok := entry["findings"].([]any); ok {
			for _, f := range findings {
				if fm, ok := f.(map[string]any); ok {
					if ps, ok := fm["paths"].([]any); ok {
						for _, p := range ps {
							if s, ok := p.(string); ok {
								paths = append(paths, s)
							}
						}
					}
				}
			}
		}

		var fix any
		hasFix := patched != "" && patched != "<0.0.0"
		if hasFix {
			fix = map[string]any{
				"name":          name,
				"version":       patched,
				"isSemVerMajor": false,
			}
		} else {
			fix = false
		}
		out = append(out, Vulnerability{
			Name:         name,
			Severity:     sev,
			VersionRange: vulnRange,
			FixAvailable: fix,
			Via: []any{
				map[string]any{"title": title, "url": url},
			},
			Paths: paths,
		})
	}
	return out
}

// IdentifyAffectedFeatures greps the Ship workspaces under shipDir for
// files that import pkgName. Returns the distinct feature labels
// matched (e.g., ["backend", "frontend"]).
func IdentifyAffectedFeatures(shipDir, pkgName string) []string {
	seen := map[string]bool{}
	var out []string
	pat := importPattern(pkgName)
	for _, fp := range featurePrefixes {
		root := filepath.Join(shipDir, fp[0])
		if !fileExists(root) {
			continue
		}
		hit := false
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if hit || err != nil {
				return nil
			}
			if d.IsDir() {
				if sourceSkipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if !sourceFileExts[filepath.Ext(d.Name())] {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			if pat.Match(data) {
				hit = true
			}
			return nil
		})
		if hit && !seen[fp[1]] {
			seen[fp[1]] = true
			out = append(out, fp[1])
		}
	}
	return out
}

func importPattern(pkg string) *regexp.Regexp {
	escaped := regexp.QuoteMeta(pkg)
	// from 'pkg' or "pkg/sub" or require('pkg') etc.
	return regexp.MustCompile(`(?:from\s+|require\(\s*)['"]` + escaped + `(?:/[^'"]*)?['"]`)
}

// GHSARe extracts a GitHub Security Advisory ID from a URL when present.
var ghsaRe = regexp.MustCompile(`(GHSA-[a-z0-9-]+)`)

func collectViaIDs(via []any) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range via {
		switch v := raw.(type) {
		case string:
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		case map[string]any:
			if url, _ := v["url"].(string); url != "" {
				if m := ghsaRe.FindString(url); m != "" && !seen[m] {
					seen[m] = true
					out = append(out, m)
					continue
				}
			}
			if title, _ := v["title"].(string); title != "" && !seen[title] {
				seen[title] = true
				out = append(out, title)
			}
		}
	}
	return out
}

func describeVia(via []any) string {
	ids := collectViaIDs(via)
	if len(ids) == 0 {
		return ""
	}
	return " (advisory: " + strings.Join(ids, ", ") + ")"
}

func describeFix(fix any) string {
	switch v := fix.(type) {
	case map[string]any:
		name, _ := v["name"].(string)
		version, _ := v["version"].(string)
		semver, _ := v["isSemVerMajor"].(bool)
		out := "Fix available: " + name + "@" + version
		if semver {
			out += " (major upgrade)"
		}
		return out
	case bool:
		if v {
			return "Fix available via package manager update"
		}
	}
	return "No fix currently available"
}

func vulnFinding(v Vulnerability, features []string, shipDir, cmd string, args []string) (*finding.Finding, error) {
	versionRange := v.VersionRange
	if versionRange == "" {
		versionRange = "unknown"
	}
	fixDesc := describeFix(v.FixAvailable)
	featuresStr := "Affected features: not detected in api/, web/, or shared/ source trees."
	if len(features) > 0 {
		featuresStr = "Affected features: " + strings.Join(features, ", ") + "."
	}
	description := fmt.Sprintf("Vulnerable dependency %s %s%s. %s. %s",
		v.Name, versionRange, describeVia(v.Via), fixDesc, featuresStr)

	var recommendation string
	switch fa := v.FixAvailable.(type) {
	case map[string]any:
		ver, _ := fa["version"].(string)
		recommendation = fmt.Sprintf("Upgrade %s to %s or later.", v.Name, ver)
	case bool:
		if fa {
			recommendation = fmt.Sprintf("Run the package manager's audit fix to update %s.", v.Name)
		} else {
			recommendation = fmt.Sprintf("Pin or replace %s until a patched version is released.", v.Name)
		}
	default:
		recommendation = fmt.Sprintf("Pin or replace %s until a patched version is released.", v.Name)
	}

	cmdStr := cmd + " " + strings.Join(args, " ")
	return finding.New(finding.Finding{
		Category:    finding.CategoryDeps,
		Title:       "Vulnerable dependency: " + v.Name,
		Severity:    v.Severity,
		Description: description,
		Repro: []string{
			"cd " + shipDir,
			cmdStr,
			fmt.Sprintf("Look for entries under %q", v.Name),
		},
		Evidence: map[string]any{
			"package":       v.Name,
			"version-range": versionRange,
			"fix-available": v.FixAvailable,
			"advisories":    collectViaIDs(v.Via),
			"features":      features,
		},
		Recommendation: recommendation,
	})
}

func noShipDirInfo(shipDir string) *finding.Finding {
	return finding.MustNew(finding.Finding{
		Category:       finding.CategoryDeps,
		Title:          "Ship workspace not found",
		Severity:       severity.Info,
		Description:    fmt.Sprintf("deps probe skipped: ship-dir %q does not exist. Pass --ship-dir to point at the Ship repository checkout.", shipDir),
		Recommendation: "Set --ship-dir to the path of the Ship repo checkout.",
	})
}

func auditFailedMedium(err error, cmdStr, shipDir string) *finding.Finding {
	return finding.MustNew(finding.Finding{
		Category:    finding.CategoryDeps,
		Title:       "Dependency audit could not run",
		Severity:    severity.Medium,
		Description: fmt.Sprintf("deps probe could not run %s: %s. Vulnerability data is unavailable for this run.", cmdStr, err),
		Repro:       []string{"cd " + shipDir, cmdStr},
		Evidence:    map[string]any{"command": cmdStr, "error": err.Error()},
		Recommendation: fmt.Sprintf("Verify network access and that the package manager for %s is installed.", cmdStr),
	})
}

// Run executes the probe. Categories: only :high and :critical
// vulnerabilities become findings; lower severities are dropped. Missing
// ship-dir returns one :info finding; audit-tool failure returns one
// :medium finding so the run is auditable rather than silent.
func (p Probe) Run(ctx context.Context, rc probes.RunContext) ([]*finding.Finding, error) {
	shipDir := rc.Cfg.ShipDir
	if !fileExists(shipDir) {
		return []*finding.Finding{noShipDirInfo(shipDir)}, nil
	}
	cmd, args := AuditCmd(shipDir)
	cmdStr := cmd + " " + strings.Join(args, " ")
	audit, err := RunAudit(ctx, shipDir, cmd, args)
	if err != nil {
		return []*finding.Finding{auditFailedMedium(err, cmdStr, shipDir)}, nil
	}
	vulns := ParseVulnerabilities(audit)
	var out []*finding.Finding
	for _, v := range vulns {
		if !reportableSeverities[v.Severity] {
			continue
		}
		features := IdentifyAffectedFeatures(shipDir, v.Name)
		f, err := vulnFinding(v, features, shipDir, cmd, args)
		if err != nil {
			continue
		}
		out = append(out, f)
	}
	return out, nil
}
