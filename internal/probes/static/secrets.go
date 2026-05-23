package static

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

// Patterns matched case-insensitively, line-by-line. The label is
// used in the finding title; redact truncates the matched token in
// evidence so the report itself doesn't become a secrets leak.
type secretPattern struct {
	Label  string
	Regex  *regexp.Regexp
	Redact bool
}

var secretPatterns = []secretPattern{
	{Label: "Stripe-style secret key (sk-...)", Regex: regexp.MustCompile(`(?i)sk-[A-Za-z0-9]{32,}`), Redact: true},
	{Label: "GitHub personal access token (ghp_...)", Regex: regexp.MustCompile(`(?i)ghp_[A-Za-z0-9]{30,}`), Redact: true},
	{Label: "Google API key (AIza...)", Regex: regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`), Redact: true},
	{Label: "api_key assignment", Regex: regexp.MustCompile(`(?i)api[_-]?key\s*[:=]`)},
	{Label: "password literal", Regex: regexp.MustCompile(`(?i)password\s*[:=]\s*['"]`)},
}

var (
	secretsFileExts = map[string]bool{
		".js":   true,
		".html": true,
		".css":  true,
	}
	secretsSkipDirs = map[string]bool{
		"node_modules": true,
	}
	// Files that document credentials by design (e.g. .env.example)
	// but never carry real ones.
	secretsSkipFiles = map[string]bool{
		".env.example": true,
	}
	serverSourceExts = map[string]bool{
		".ts":  true,
		".tsx": true,
		".js":  true,
		".mjs": true,
		".cjs": true,
	}
	serverSourceSkipDirs = map[string]bool{
		"node_modules": true, "dist": true, "build": true,
		".next": true, "coverage": true,
	}
	artifactExts = map[string]bool{
		".log": true, ".txt": true, ".out": true,
		".json": true, ".md": true,
	}
	artifactSkipDirs = map[string]bool{
		"node_modules": true, ".git": true, ".pnpm-store": true,
		"dist": true, "build": true, ".next": true,
	}
	// Path substrings that anchor the artifact scan to checked-in
	// log/report areas.
	artifactIncludeGlobs = []string{
		"baselines/", "coverage/", "fixtures/", "test-results/", "logs/",
	}
)

// reServerLogCall matches the call site of a logging API.
var reServerLogCall = regexp.MustCompile(
	`(?i)\b(?:console|logger|log|req\.log|res\.log|fastify\.log|app\.log)\.` +
		`(?:log|info|warn|error|debug|trace|fatal)\s*\(`)

// reSensitiveVar matches variable / property names whose interpolated
// values would be a secret if logged. Word-boundaried to suppress
// substring noise like "passwordless" or "nextPageToken".
var reSensitiveVar = regexp.MustCompile(
	`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|bearer|jwt|session[_-]?id|credentials?|client[_-]?secret|private[_-]?key|authorization)\b`)

// SecretHit is one match from a file scan.
type SecretHit struct {
	File    string
	Line    int
	Pattern string
	Match   string
}

// CommentLine reports whether the line is a pure source comment
// (line, block-comment continuation, or block-comment open). Used to
// keep secret-shaped strings that only appear in dev notes from
// generating noise.
func CommentLine(line string) bool {
	t := strings.TrimLeft(line, " \t")
	return strings.HasPrefix(t, "//") ||
		strings.HasPrefix(t, "/*") ||
		strings.HasPrefix(t, "*") ||
		strings.HasPrefix(t, "#")
}

func redactToken(s string) string {
	if len(s) <= 6 {
		return "***"
	}
	return s[:4] + "...[REDACTED]"
}

// ScanFileForSecrets returns secret-hit maps for every pattern that
// matches a non-comment line in `contents`. The first matching pattern
// per line wins; subsequent patterns are skipped so we don't double-
// count a single line.
func ScanFileForSecrets(filePath, contents string) []SecretHit {
	var out []SecretHit
	lines := strings.Split(contents, "\n")
	for i, line := range lines {
		if CommentLine(line) {
			continue
		}
		for _, p := range secretPatterns {
			loc := p.Regex.FindString(line)
			if loc == "" {
				continue
			}
			match := loc
			if p.Redact {
				match = redactToken(match)
			} else if len(match) > 80 {
				match = match[:80] + "..."
			}
			out = append(out, SecretHit{
				File:    filePath,
				Line:    i + 1,
				Pattern: p.Label,
				Match:   match,
			})
			break
		}
	}
	return out
}

// LogLeakHit is one server-log line that interpolates a sensitive var.
type LogLeakHit struct {
	File     string
	Line     int
	Call     string
	Variable string
}

// ScanFileForLogLeaks returns log calls that interpolate a sensitive
// variable name.
func ScanFileForLogLeaks(filePath, contents string) []LogLeakHit {
	var out []LogLeakHit
	lines := strings.Split(contents, "\n")
	for i, line := range lines {
		if CommentLine(line) {
			continue
		}
		if !reServerLogCall.MatchString(line) {
			continue
		}
		varHit := reSensitiveVar.FindString(line)
		if varHit == "" {
			continue
		}
		call := strings.TrimLeft(line, " \t")
		if len(call) > 160 {
			call = call[:160] + "..."
		}
		out = append(out, LogLeakHit{
			File:     filePath,
			Line:     i + 1,
			Call:     call,
			Variable: varHit,
		})
	}
	return out
}

func listFilesRecursive(dir string, exts, skipDirs map[string]bool) []string {
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, ".map") {
			return nil
		}
		if secretsSkipFiles[name] {
			return nil
		}
		if exts[filepath.Ext(name)] {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func artifactPath(p string) bool {
	for _, g := range artifactIncludeGlobs {
		if strings.Contains(p, g) {
			return true
		}
	}
	return false
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// ScanDistForSecrets walks distDir and returns secret hits across
// every matching file.
func ScanDistForSecrets(distDir string) []SecretHit {
	var out []SecretHit
	if !fileExists(distDir) {
		return nil
	}
	for _, p := range listFilesRecursive(distDir, secretsFileExts, secretsSkipDirs) {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		out = append(out, ScanFileForSecrets(p, string(data))...)
	}
	return out
}

// ScanSourceForLogLeaks walks srcDir and returns log-leak hits.
func ScanSourceForLogLeaks(srcDir string) []LogLeakHit {
	var out []LogLeakHit
	if !fileExists(srcDir) {
		return nil
	}
	for _, p := range listFilesRecursive(srcDir, serverSourceExts, serverSourceSkipDirs) {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		out = append(out, ScanFileForLogLeaks(p, string(data))...)
	}
	return out
}

// ScanCommittedArtifacts walks root for log/report files in known
// artifact directories and returns secret hits found within.
func ScanCommittedArtifacts(root string) []SecretHit {
	var out []SecretHit
	if !fileExists(root) {
		return nil
	}
	for _, p := range listFilesRecursive(root, artifactExts, artifactSkipDirs) {
		if !artifactPath(p) {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		out = append(out, ScanFileForSecrets(p, string(data))...)
	}
	return out
}

// ---------------------------------------------------------------------------
// Finding builders

func secretFinding(h SecretHit) *finding.Finding {
	return mustFinding(finding.Finding{
		Category: finding.CategoryStaticReview,
		Title:    "Secret: " + h.Pattern + " in client bundle",
		Severity: severity.High,
		Endpoint: h.File,
		Description: "Pattern matched at " + h.File + ":" + itoa(h.Line) + ". " +
			"The web/dist/ bundle is publicly served, so anything matched here is world-readable.",
		Repro: []string{
			"Open " + h.File,
			"Jump to line " + itoa(h.Line),
			"Confirm the matched token is a real credential, not a placeholder",
		},
		Evidence: map[string]any{
			"file":          h.File,
			"line":          h.Line,
			"pattern":       h.Pattern,
			"matched-token": h.Match,
		},
		Recommendation: "Move the secret server-side. Re-issue any credential that has shipped in a public bundle (it must be considered compromised).",
	})
}

func logLeakFinding(h LogLeakHit) *finding.Finding {
	return mustFinding(finding.Finding{
		Category: finding.CategoryStaticReview,
		Title:    "Secret: log call references '" + h.Variable + "' at " + h.File + ":" + itoa(h.Line),
		Severity: severity.Medium,
		Endpoint: h.File,
		Description: "A server-side log statement at " + h.File + ":" + itoa(h.Line) +
			" interpolates a value named '" + h.Variable + "'. If the interpolated argument " +
			"is the raw credential (rather than a metadata field like 'token_id' or a boolean " +
			"'hasPassword?'), every log shipment now contains the secret. Audit the call manually.",
		Repro: []string{
			"Open " + h.File,
			"Jump to line " + itoa(h.Line),
			"Inspect the interpolated value; confirm whether the raw credential is logged",
		},
		Evidence: map[string]any{
			"file":     h.File,
			"line":     h.Line,
			"call":     h.Call,
			"variable": h.Variable,
		},
		Recommendation: "Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.",
	})
}

func artifactSecretFinding(h SecretHit) *finding.Finding {
	return mustFinding(finding.Finding{
		Category: finding.CategoryStaticReview,
		Title:    "Secret: " + h.Pattern + " in committed artifact",
		Severity: severity.High,
		Endpoint: h.File,
		Description: "Pattern matched at " + h.File + ":" + itoa(h.Line) +
			". The file is committed to the target repo, so the matched token " +
			"is in every clone, fork, and any public mirror of the history.",
		Repro: []string{
			"Open " + h.File,
			"Jump to line " + itoa(h.Line),
			"Confirm the matched token is a real credential, not test data",
		},
		Evidence: map[string]any{
			"file":          h.File,
			"line":          h.Line,
			"pattern":       h.Pattern,
			"matched-token": h.Match,
		},
		Recommendation: "Re-issue any credential that has been committed (it must be considered compromised), then strip the value from history (git filter-repo or BFG).",
	})
}

func skipInfo(title, endpoint, description string) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:       finding.CategoryStaticReview,
		Title:          title,
		Severity:       severity.Info,
		Endpoint:       endpoint,
		Description:    description,
		Recommendation: "Re-run with --ship-dir pointing at a checkout of the target repo.",
	})
}

// itoa is a thin strconv.Itoa wrapper kept inline so callers don't
// need to add the import to every test/builder file.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ---------------------------------------------------------------------------
// Sub-tests

const defaultDistDir = "web/dist"

func resolveShipDir(rc probes.RunContext) string {
	if rc.Cfg.ShipDir != "" {
		return rc.Cfg.ShipDir
	}
	return "../ship"
}

func testSecretsExposure(_ context.Context, rc probes.RunContext) []*finding.Finding {
	distPath := filepath.Join(resolveShipDir(rc), defaultDistDir)
	if !fileExists(distPath) {
		return []*finding.Finding{
			skipInfo(
				"Secret: client bundle not built; skipping secrets-exposure scan",
				distPath,
				"Could not locate "+distPath+". Run `pnpm --filter web build` (or equivalent) and re-run the probe to scan the production bundle for embedded credentials.",
			),
		}
	}
	hits := ScanDistForSecrets(distPath)
	var out []*finding.Finding
	for _, h := range hits {
		out = appendNonNil(out, secretFinding(h))
	}
	return out
}

func testServerLogLeak(_ context.Context, rc probes.RunContext) []*finding.Finding {
	srcPath := filepath.Join(resolveShipDir(rc), "api", "src")
	if !fileExists(srcPath) {
		return []*finding.Finding{
			skipInfo(
				"Secret: server source not found; skipping log-leak scan",
				srcPath,
				"Could not locate "+srcPath+". The log-leak scan walks the server source tree for log calls that interpolate sensitive variable names; without a checked-out copy of the target, the scan is silently skipped.",
			),
		}
	}
	hits := ScanSourceForLogLeaks(srcPath)
	var out []*finding.Finding
	for _, h := range hits {
		out = appendNonNil(out, logLeakFinding(h))
	}
	return out
}

func testCommittedArtifactsSecrets(_ context.Context, rc probes.RunContext) []*finding.Finding {
	root := resolveShipDir(rc)
	if !fileExists(root) {
		return []*finding.Finding{
			skipInfo(
				"Secret: target repo not found; skipping committed-artifact scan",
				root,
				"Could not locate "+root+". The committed-artifact scan walks the target repo for committed log/report files (baselines, coverage, test-results) and runs the secret-pattern set over them. Without a checkout, the scan is skipped.",
			),
		}
	}
	hits := ScanCommittedArtifacts(root)
	var out []*finding.Finding
	for _, h := range hits {
		out = appendNonNil(out, artifactSecretFinding(h))
	}
	return out
}
