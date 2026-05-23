package format

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// SARIF 2.1.0. We emit the minimum shape that satisfies the schema
// + the bits downstream tooling (GitHub Code Scanning, GitLab, etc.)
// actually reads: runs[].tool.driver, runs[].results[].
//
// Only stable, useful info goes into each result:
//   - ruleId: derived from category + a stable slug of the title,
//     so the same finding maps to the same rule across runs.
//   - level: severity → error / warning / note.
//   - message.text: title.
//   - locations.physicalLocation.artifactLocation.uri: endpoint.
//   - fingerprints["stable/v1"]: our Fingerprint.
//   - properties.severity: the raw severity string (so consumers
//     that care about info/low/medium/high/critical distinctions
//     don't lose them in the warn/error rollup).

type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool      `json:"tool"`
	Results []sarifResult  `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string                    `json:"id"`
	Name             string                    `json:"name,omitempty"`
	ShortDescription sarifMultiformatMessage   `json:"shortDescription,omitempty"`
	FullDescription  sarifMultiformatMessage   `json:"fullDescription,omitempty"`
	HelpURI          string                    `json:"helpUri,omitempty"`
	DefaultConfig    sarifReportingConfig      `json:"defaultConfiguration,omitempty"`
	Properties       map[string]any            `json:"properties,omitempty"`
}

type sarifMultiformatMessage struct {
	Text string `json:"text,omitempty"`
}

type sarifReportingConfig struct {
	Level string `json:"level,omitempty"`
}

type sarifResult struct {
	RuleID       string             `json:"ruleId"`
	Level        string             `json:"level"`
	Message      sarifMessage       `json:"message"`
	Locations    []sarifLocation    `json:"locations,omitempty"`
	Fingerprints map[string]string  `json:"fingerprints,omitempty"`
	Properties   map[string]any     `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func writeSARIF(w io.Writer, findings []*finding.Finding, toolVersion string) error {
	rules := map[string]sarifRule{}
	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		ruleID := sarifRuleID(f)
		if _, exists := rules[ruleID]; !exists {
			rules[ruleID] = sarifRule{
				ID:   ruleID,
				Name: ruleID,
				ShortDescription: sarifMultiformatMessage{
					Text: f.Title,
				},
				FullDescription: sarifMultiformatMessage{
					Text: nonEmpty(f.Description, f.Title),
				},
				DefaultConfig: sarifReportingConfig{
					Level: sarifLevel(f.Severity),
				},
				Properties: map[string]any{
					"category": string(f.Category),
				},
			}
		}
		res := sarifResult{
			RuleID:       ruleID,
			Level:        sarifLevel(f.Severity),
			Message:      sarifMessage{Text: f.Title},
			Fingerprints: map[string]string{"stable/v1": f.Fingerprint},
			Properties: map[string]any{
				"severity":    string(f.Severity),
				"category":    string(f.Category),
				"description": f.Description,
				"suppressed":  f.Suppressed,
			},
		}
		if f.Endpoint != "" {
			res.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: f.Endpoint},
				},
			}}
		}
		if f.Recommendation != "" {
			res.Properties["recommendation"] = f.Recommendation
		}
		results = append(results, res)
	}

	out := sarifReport{
		Schema:  "https://json.schemastore.org/sarif-2.1.0-rtm.6.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "shipshapesec",
					Version:        toolVersion,
					InformationURI: "https://github.com/sheep/shipshapesec",
					Rules:          ruleSlice(rules),
				},
			},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("encode sarif: %w", err)
	}
	return nil
}

// sarifLevel maps our severity model to SARIF's level enum.
func sarifLevel(l severity.Level) string {
	switch l {
	case severity.Critical, severity.High:
		return "error"
	case severity.Medium:
		return "warning"
	case severity.Low, severity.Info:
		return "note"
	default:
		return "none"
	}
}

// sarifRuleID slugifies (category, title) into a stable rule ID.
// Slug is lower-case, alphanumerics and dashes only, max 64 chars.
// Same category+title → same rule ID across runs.
func sarifRuleID(f *finding.Finding) string {
	slug := slugify(f.Title)
	if slug == "" {
		slug = "untitled"
	}
	return string(f.Category) + "." + slug
}

func slugify(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ', r == '-', r == '_', r == '/', r == ':', r == '.':
			b.WriteRune('-')
		}
		if b.Len() >= 64 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

func ruleSlice(m map[string]sarifRule) []sarifRule {
	out := make([]sarifRule, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	return out
}

func nonEmpty(s, fallback string) string {
	if s != "" {
		return s
	}
	return fallback
}
