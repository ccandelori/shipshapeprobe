package logging

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestParseFormat(t *testing.T) {
	cases := []struct {
		in   string
		want Format
	}{
		{"", FormatText},
		{"text", FormatText},
		{"TEXT", FormatText},
		{"json", FormatJSON},
		{"JSON", FormatJSON},
	}
	for _, c := range cases {
		got, err := ParseFormat(c.in)
		if err != nil {
			t.Errorf("ParseFormat(%q) err: %v", c.in, err)
		}
		if got != c.want {
			t.Errorf("ParseFormat(%q) = %q; want %q", c.in, got, c.want)
		}
	}
	if _, err := ParseFormat("yaml"); err == nil {
		t.Error("yaml should not parse")
	}
}

func TestParseLevel(t *testing.T) {
	cases := []struct {
		in   string
		want slog.Level
	}{
		{"", slog.LevelInfo},
		{"info", slog.LevelInfo},
		{"DEBUG", slog.LevelDebug},
		{"warn", slog.LevelWarn},
		{"warning", slog.LevelWarn},
		{"error", slog.LevelError},
	}
	for _, c := range cases {
		got, err := ParseLevel(c.in)
		if err != nil {
			t.Errorf("ParseLevel(%q) err: %v", c.in, err)
		}
		if got != c.want {
			t.Errorf("ParseLevel(%q) = %v; want %v", c.in, got, c.want)
		}
	}
	if _, err := ParseLevel("verbose"); err == nil {
		t.Error("verbose should not parse")
	}
}

func TestNewTextWritesHumanFormat(t *testing.T) {
	var buf bytes.Buffer
	l := New(Options{Format: FormatText, Writer: &buf})
	l.Info("hello", "world", 42)
	s := buf.String()
	if !strings.Contains(s, "hello") || !strings.Contains(s, "world=42") {
		t.Errorf("text format missing fields: %q", s)
	}
}

func TestNewJSONWritesStructured(t *testing.T) {
	var buf bytes.Buffer
	l := New(Options{Format: FormatJSON, Writer: &buf})
	l.Info("hello", "world", 42)
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("not valid json: %v\n%s", err, buf.String())
	}
	if rec["msg"] != "hello" {
		t.Errorf("msg = %v", rec["msg"])
	}
	if rec["world"].(float64) != 42 {
		t.Errorf("world = %v", rec["world"])
	}
	if rec["level"] != "INFO" {
		t.Errorf("level = %v", rec["level"])
	}
}

func TestLevelGating(t *testing.T) {
	var buf bytes.Buffer
	l := New(Options{Format: FormatText, Writer: &buf, Level: slog.LevelWarn})
	l.Info("ignored")
	l.Warn("kept")
	s := buf.String()
	if strings.Contains(s, "ignored") {
		t.Error("info should be gated out")
	}
	if !strings.Contains(s, "kept") {
		t.Error("warn should pass")
	}
}

func TestDiscardSilent(t *testing.T) {
	d := Discard()
	d.Error("should not panic")
}

func TestFromFlagsErrors(t *testing.T) {
	if _, err := FromFlags("yaml", "info"); err == nil {
		t.Error("invalid format should error")
	}
	if _, err := FromFlags("text", "verbose"); err == nil {
		t.Error("invalid level should error")
	}
	if _, err := FromFlags("json", "debug"); err != nil {
		t.Errorf("valid combo errored: %v", err)
	}
}
