package deps

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"shipshapesec/internal/severity"
)

func writeFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAuditCmdLockfileSelection(t *testing.T) {
	dir := t.TempDir()
	cmd, _ := AuditCmd(dir)
	if cmd != "pnpm" {
		t.Errorf("default = %q; want pnpm", cmd)
	}

	npmDir := t.TempDir()
	writeFile(t, filepath.Join(npmDir, "package-lock.json"), "{}")
	cmd, _ = AuditCmd(npmDir)
	if cmd != "npm" {
		t.Errorf("npm lockfile -> %q; want npm", cmd)
	}

	pnpmDir := t.TempDir()
	writeFile(t, filepath.Join(pnpmDir, "pnpm-lock.yaml"), "")
	cmd, _ = AuditCmd(pnpmDir)
	if cmd != "pnpm" {
		t.Errorf("pnpm lockfile -> %q", cmd)
	}

	yarnDir := t.TempDir()
	writeFile(t, filepath.Join(yarnDir, "yarn.lock"), "")
	cmd, _ = AuditCmd(yarnDir)
	if cmd != "yarn" {
		t.Errorf("yarn lockfile -> %q", cmd)
	}
}

const sampleNPMv7 = `{
  "vulnerabilities": {
    "lodash": {
      "name": "lodash",
      "severity": "high",
      "range": ">=4.0.0 <4.17.21",
      "fixAvailable": {"name": "lodash", "version": "4.17.21", "isSemVerMajor": false},
      "via": [{"title": "Prototype pollution", "url": "https://github.com/advisories/GHSA-29mw-wpgm-hmr9"}],
      "nodes": ["node_modules/lodash"]
    },
    "ignored-info": {
      "name": "ignored-info",
      "severity": "info",
      "range": "*",
      "fixAvailable": false,
      "via": [],
      "nodes": []
    }
  }
}`

const samplePNPM = `{
  "advisories": {
    "1234": {
      "module_name": "express",
      "severity": "critical",
      "title": "Some critical bug",
      "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
      "vulnerable_versions": "<4.20.0",
      "patched_versions": ">=4.20.0",
      "findings": [{"paths": ["express"]}]
    }
  }
}`

func TestParseVulnerabilitiesNPMv7(t *testing.T) {
	var audit map[string]any
	if err := json.Unmarshal([]byte(sampleNPMv7), &audit); err != nil {
		t.Fatal(err)
	}
	vulns := ParseVulnerabilities(audit)
	if len(vulns) != 2 {
		t.Fatalf("ParseVulnerabilities returned %d; want 2", len(vulns))
	}
	var lodash *Vulnerability
	for i := range vulns {
		if vulns[i].Name == "lodash" {
			lodash = &vulns[i]
		}
	}
	if lodash == nil {
		t.Fatal("lodash missing from parsed vulns")
	}
	if lodash.Severity != severity.High {
		t.Errorf("lodash severity = %q; want high", lodash.Severity)
	}
	if lodash.VersionRange != ">=4.0.0 <4.17.21" {
		t.Errorf("lodash range = %q", lodash.VersionRange)
	}
}

func TestParseVulnerabilitiesPNPM(t *testing.T) {
	var audit map[string]any
	if err := json.Unmarshal([]byte(samplePNPM), &audit); err != nil {
		t.Fatal(err)
	}
	vulns := ParseVulnerabilities(audit)
	if len(vulns) != 1 {
		t.Fatalf("ParseVulnerabilities returned %d; want 1", len(vulns))
	}
	v := vulns[0]
	if v.Name != "express" {
		t.Errorf("Name = %q", v.Name)
	}
	if v.Severity != severity.Critical {
		t.Errorf("Severity = %q; want critical", v.Severity)
	}
	if v.VersionRange != "<4.20.0" {
		t.Errorf("VersionRange = %q", v.VersionRange)
	}
	fix, ok := v.FixAvailable.(map[string]any)
	if !ok {
		t.Fatalf("FixAvailable should be a map; got %T", v.FixAvailable)
	}
	if fix["version"].(string) != ">=4.20.0" {
		t.Errorf("Fix version = %v", fix["version"])
	}
}

func TestParseVulnerabilitiesEmpty(t *testing.T) {
	v := ParseVulnerabilities(map[string]any{})
	if len(v) != 0 {
		t.Errorf("expected empty; got %d", len(v))
	}
}

func TestIdentifyAffectedFeaturesMatchesImports(t *testing.T) {
	ship := t.TempDir()
	writeFile(t, filepath.Join(ship, "api", "src", "index.ts"),
		"import { something } from 'lodash';")
	writeFile(t, filepath.Join(ship, "web", "src", "main.tsx"),
		"const _ = require(\"lodash/get\");")
	writeFile(t, filepath.Join(ship, "shared", "types.ts"),
		"// no import here")
	writeFile(t, filepath.Join(ship, "api", "node_modules", "lodash", "index.js"),
		"require('lodash');")

	features := IdentifyAffectedFeatures(ship, "lodash")
	if !slices.Contains(features, "backend") {
		t.Errorf("expected backend; got %v", features)
	}
	if !slices.Contains(features, "frontend") {
		t.Errorf("expected frontend; got %v", features)
	}
	if slices.Contains(features, "shared types") {
		t.Errorf("shared/ has no import; got %v", features)
	}
}

func TestIdentifyAffectedFeaturesNoneFound(t *testing.T) {
	ship := t.TempDir()
	writeFile(t, filepath.Join(ship, "api", "src", "x.ts"), "console.log('hi');")
	features := IdentifyAffectedFeatures(ship, "lodash")
	if len(features) != 0 {
		t.Errorf("expected no features; got %v", features)
	}
}

func TestCollectViaIDsDedupes(t *testing.T) {
	via := []any{
		map[string]any{"url": "https://github.com/advisories/GHSA-abc-def-ghi"},
		map[string]any{"url": "https://github.com/advisories/GHSA-abc-def-ghi"},
		map[string]any{"title": "Other issue"},
		"raw-string-via",
	}
	ids := collectViaIDs(via)
	want := []string{"GHSA-abc-def-ghi", "Other issue", "raw-string-via"}
	if !slices.Equal(ids, want) {
		t.Errorf("collectViaIDs = %v; want %v", ids, want)
	}
}
