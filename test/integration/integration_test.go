package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// binaryPath is set in TestMain. Each test runs the real binary as
// a subprocess against a mock target so the CLI / runner / probes /
// reporters / suppress / history glue is exercised end-to-end.
var binaryPath string

func TestMain(m *testing.M) {
	// Build the binary once. The tests then run it as a subprocess
	// against per-test mock servers + temp dirs.
	tmp, err := os.MkdirTemp("", "sssec-int-bin-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mktmp:", err)
		os.Exit(1)
	}
	defer os.RemoveAll(tmp)

	bin := filepath.Join(tmp, "shipshapesec")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/shipshapesec")
	cmd.Dir = repoRoot()
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n%s", err, out)
		os.Exit(1)
	}
	binaryPath = bin
	os.Exit(m.Run())
}

func repoRoot() string {
	// test/integration/ → two levels up to the module root.
	wd, _ := os.Getwd()
	return filepath.Join(wd, "..", "..")
}

type runOpts struct {
	target      string
	args        []string
	expectExit  int
	expectExitC bool // if false, exit code isn't checked
}

type runResult struct {
	stdout   string
	stderr   string
	exitCode int
	tempDir  string
}

func runScan(t *testing.T, target string, extraArgs ...string) runResult {
	t.Helper()
	tmp := t.TempDir()
	args := []string{
		"scan",
		"--target", target,
		"--ws", strings.Replace(target, "http://", "ws://", 1),
		"--ship-dir", filepath.Join(tmp, "ship-not-here"),
		"--out", filepath.Join(tmp, "out"),
		"--history-dir", filepath.Join(tmp, "history"),
		"--baseline", filepath.Join(tmp, "baseline.json"),
		"--headless",
		"--quiet",
		"--timeout", "30s",
		// Explicit creds so the run models an authenticated scan: the
		// mock classifies dev@ as admin and anything else as a member.
		// Without --login the scan would emit a :high "used seed creds"
		// coverage finding.
		"--login", "dev@ship.local:admin123",
		"--non-admin-login", "member@ship.local:admin123",
	}
	args = append(args, extraArgs...)

	cmd := exec.Command(binaryPath, args...)
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	exit := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		exit = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("subprocess failed: %v\nstderr: %s", err, stderr.String())
	}
	return runResult{
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		exitCode: exit,
		tempDir:  tmp,
	}
}

func readFindings(t *testing.T, tmp string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tmp, "out", "findings.json"))
	if err != nil {
		t.Fatalf("read findings.json: %v", err)
	}
	var env map[string]any
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("parse findings.json: %v\n%s", err, string(data))
	}
	return env
}

// findFingerprint scans the findings array for the first one whose
// title contains `needle`. Used by suppression tests to grab a
// stable identifier without hard-coding it.
func findFingerprint(env map[string]any, needle string) string {
	findings, ok := env["findings"].([]any)
	if !ok {
		return ""
	}
	for _, raw := range findings {
		f, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		title, _ := f["title"].(string)
		if strings.Contains(title, needle) {
			fp, _ := f["fingerprint"].(string)
			return fp
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Tests

func TestScanAgainstCleanMockExitsZero(t *testing.T) {
	srv := NewMockShip(MockShipOpts{})
	defer srv.Close()

	// auth-only: the mock satisfies auth's expectations end-to-end.
	// Other probes need a lockfile (deps), TipTap doc surface (input),
	// or a real WS server (ws); static-review's rate-limit burst
	// expects a 429 limiter which the mock doesn't simulate.
	res := runScan(t, srv.URL, "--only", "auth")
	env := readFindings(t, res.tempDir)

	// Schema sanity.
	for _, k := range []string{"generated-at", "findings-count", "severity-summary",
		"max-severity", "exit-code", "findings"} {
		if _, ok := env[k]; !ok {
			t.Errorf("envelope missing key %q", k)
		}
	}

	// Clean mock + auth-only should not yield a high+ finding.
	if res.exitCode >= 3 {
		t.Errorf("clean mock should not yield high+ findings; exit=%d findings=%v\n%s",
			res.exitCode, env["max-severity"], titlesOf(env))
	}
}

func TestScanAgainstUnauthAdminRouteFlagsCritical(t *testing.T) {
	srv := NewMockShip(MockShipOpts{UnauthAdminRoute: true})
	defer srv.Close()

	res := runScan(t, srv.URL, "--only", "auth")
	env := readFindings(t, res.tempDir)

	// /api/admin/users reachable for a non-admin session is a
	// :critical finding (privilege-escalation), AND the unauth-routes
	// sub-test surfaces it as :high. The :critical wins.
	if env["max-severity"] != "critical" {
		t.Errorf("max-severity = %v; want critical (unauth admin route is privesc)", env["max-severity"])
	}
	if res.exitCode != 4 {
		t.Errorf("exit = %d; want 4 (critical)", res.exitCode)
	}
}

func TestSuppressionDropsExitCode(t *testing.T) {
	srv := NewMockShip(MockShipOpts{UnauthAdminRoute: true})
	defer srv.Close()

	// First run — capture every fingerprint touching /api/admin/users
	// (both the :critical privesc finding AND the :high unauth-route
	// finding) so suppressing them drops the max severity.
	res := runScan(t, srv.URL, "--only", "auth")
	env := readFindings(t, res.tempDir)
	fps := findAllFingerprints(env, "/api/admin/users")
	if len(fps) == 0 {
		t.Fatalf("expected admin-route findings; got titles:\n%s", titlesOf(env))
	}

	baseline := filepath.Join(res.tempDir, "baseline.json")
	for _, fp := range fps {
		addCmd := exec.Command(binaryPath, "suppress", "add", fp,
			"--reason", "integration-test",
			"--baseline", baseline,
			"--history-dir", filepath.Join(res.tempDir, "history"),
		)
		if out, err := addCmd.CombinedOutput(); err != nil {
			t.Fatalf("suppress add %s: %v\n%s", fp, err, out)
		}
	}

	// Second run — same target, same temp dir (so baseline applies).
	res2 := runScanIn(t, res.tempDir, srv.URL, "--only", "auth")
	env2 := readFindings(t, res2.tempDir)

	for _, fp := range fps {
		if !envHasSuppressed(env2, fp) {
			t.Errorf("expected fingerprint %s marked suppressed in second run", fp)
		}
	}
	if res2.exitCode >= 3 {
		t.Errorf("suppressed run should not exit high+; got %d", res2.exitCode)
	}
}

// findAllFingerprints scans the findings array for every entry whose
// title or endpoint contains needle.
func findAllFingerprints(env map[string]any, needle string) []string {
	findings, ok := env["findings"].([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, raw := range findings {
		f, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		title, _ := f["title"].(string)
		endpoint, _ := f["endpoint"].(string)
		if strings.Contains(title, needle) || strings.Contains(endpoint, needle) {
			if fp, _ := f["fingerprint"].(string); fp != "" {
				out = append(out, fp)
			}
		}
	}
	return out
}

// runScanIn re-uses an existing tempDir so the baseline + history
// from a previous run are visible to this one. Same scan flags
// otherwise.
func runScanIn(t *testing.T, tmp, target string, extraArgs ...string) runResult {
	t.Helper()
	args := []string{
		"scan",
		"--target", target,
		"--ws", strings.Replace(target, "http://", "ws://", 1),
		"--ship-dir", filepath.Join(tmp, "ship-not-here"),
		"--out", filepath.Join(tmp, "out"),
		"--history-dir", filepath.Join(tmp, "history"),
		"--baseline", filepath.Join(tmp, "baseline.json"),
		"--headless",
		"--quiet",
		"--timeout", "30s",
		// Explicit creds so the run models an authenticated scan: the
		// mock classifies dev@ as admin and anything else as a member.
		// Without --login the scan would emit a :high "used seed creds"
		// coverage finding.
		"--login", "dev@ship.local:admin123",
		"--non-admin-login", "member@ship.local:admin123",
	}
	args = append(args, extraArgs...)
	cmd := exec.Command(binaryPath, args...)
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	exit := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		exit = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("subprocess failed: %v\nstderr: %s", err, stderr.String())
	}
	return runResult{
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		exitCode: exit,
		tempDir:  tmp,
	}
}

func envHasSuppressed(env map[string]any, fp string) bool {
	findings, ok := env["findings"].([]any)
	if !ok {
		return false
	}
	for _, raw := range findings {
		f, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		gotFP, _ := f["fingerprint"].(string)
		gotSup, _ := f["suppressed"].(bool)
		if gotFP == fp && gotSup {
			return true
		}
	}
	return false
}

func TestHistoryAndDiff(t *testing.T) {
	srv := NewMockShip(MockShipOpts{UnauthAdminRoute: true})
	defer srv.Close()

	// First run — vulnerable target.
	res := runScan(t, srv.URL, "--only", "auth")
	_ = readFindings(t, res.tempDir)

	// Second run, same temp dir, target now "fixed".
	srv2 := NewMockShip(MockShipOpts{UnauthAdminRoute: false})
	defer srv2.Close()
	res2 := runScanIn(t, res.tempDir, srv2.URL, "--only", "auth")
	_ = readFindings(t, res2.tempDir)

	// history list should show 2 runs.
	listCmd := exec.Command(binaryPath, "history", "list",
		"--history-dir", filepath.Join(res2.tempDir, "history"),
		"--quiet",
	)
	out, err := listCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("history list: %v\n%s", err, out)
	}
	if strings.Count(string(out), "\n") < 3 { // header + 2 rows + trailing newline
		t.Errorf("expected 2 history rows; got:\n%s", out)
	}

	// diff should report at least one "fixed" finding (the admin
	// route went from 2xx to 401).
	diffCmd := exec.Command(binaryPath, "diff",
		"--history-dir", filepath.Join(res2.tempDir, "history"),
		"--format", "json",
	)
	out, _ = diffCmd.CombinedOutput()
	var diff map[string]any
	if err := json.Unmarshal(out, &diff); err != nil {
		t.Fatalf("diff json: %v\n%s", err, out)
	}
	counts, ok := diff["counts"].(map[string]any)
	if !ok {
		t.Fatalf("diff missing counts: %v", diff)
	}
	if fixed, _ := counts["fixed"].(float64); fixed < 1 {
		t.Errorf("expected at least 1 fixed finding; counts=%v", counts)
	}
}

func TestSARIFOutputIsValidJSON(t *testing.T) {
	srv := NewMockShip(MockShipOpts{UnauthAdminRoute: true})
	defer srv.Close()

	res := runScan(t, srv.URL, "--only", "auth", "--format", "sarif")

	// stdout should be a SARIF envelope.
	var sarif map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &sarif); err != nil {
		t.Fatalf("stdout not valid SARIF: %v\nstdout: %s", err, res.stdout)
	}
	if sarif["version"] != "2.1.0" {
		t.Errorf("SARIF version = %v; want 2.1.0", sarif["version"])
	}
	if _, ok := sarif["runs"]; !ok {
		t.Errorf("SARIF missing runs[]")
	}
}

func titlesOf(env map[string]any) string {
	findings, ok := env["findings"].([]any)
	if !ok {
		return "(no findings array)"
	}
	var sb strings.Builder
	for _, raw := range findings {
		f, _ := raw.(map[string]any)
		title, _ := f["title"].(string)
		sb.WriteString("  - ")
		sb.WriteString(title)
		sb.WriteString("\n")
	}
	return sb.String()
}
