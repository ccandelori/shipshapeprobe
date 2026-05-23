package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"shipshapesec/internal/finding"
)

func tmpFile(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	return filepath.Join(dir, name)
}

func TestDefaultIsPopulated(t *testing.T) {
	d := Default()
	if d.Target == "" || d.WS == "" || d.ShipDir == "" || d.Out == "" {
		t.Errorf("Default() missing fields: %+v", d)
	}
}

func TestParseArgsValueFlags(t *testing.T) {
	c, err := ParseArgs([]string{"--target", "http://x", "--ws", "ws://y"}, Default())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.Target != "http://x" {
		t.Errorf("Target = %q; want http://x", c.Target)
	}
	if c.WS != "ws://y" {
		t.Errorf("WS = %q; want ws://y", c.WS)
	}
}

func TestParseArgsBoolFlags(t *testing.T) {
	c, err := ParseArgs([]string{"--headless"}, Default())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !c.Headless {
		t.Error("Headless should be true")
	}
}

func TestParseArgsAlias(t *testing.T) {
	c, _ := ParseArgs([]string{"-h"}, Default())
	if !c.Help {
		t.Error("-h should map to --help")
	}
}

func TestParseArgsOnlyList(t *testing.T) {
	c, _ := ParseArgs([]string{"--only", "auth,websocket, static-review"}, Default())
	want := []finding.Category{
		finding.CategoryAuth,
		finding.CategoryWebsocket,
		finding.CategoryStaticReview,
	}
	if !slices.Equal(c.Only, want) {
		t.Errorf("Only = %v; want %v", c.Only, want)
	}
}

func TestParseArgsUnknownFlag(t *testing.T) {
	_, err := ParseArgs([]string{"--banana"}, Default())
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "unknown") {
		t.Errorf("wrong error message: %v", err)
	}
}

func TestParseArgsMissingValue(t *testing.T) {
	_, err := ParseArgs([]string{"--target"}, Default())
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "missing value") {
		t.Errorf("wrong error message: %v", err)
	}
}

func TestParseArgsBaseOverride(t *testing.T) {
	base := Default()
	base.Target = "http://from-base"
	c, _ := ParseArgs(nil, base)
	if c.Target != "http://from-base" {
		t.Errorf("base should persist; got %q", c.Target)
	}

	c, _ = ParseArgs([]string{"--target", "http://from-cli"}, base)
	if c.Target != "http://from-cli" {
		t.Errorf("CLI should override base; got %q", c.Target)
	}
}

func TestDotfilePathEnvOverride(t *testing.T) {
	t.Setenv(DotfileEnv, "/tmp/override.json")
	if got := DotfilePath(); got != "/tmp/override.json" {
		t.Errorf("DotfilePath = %q; want /tmp/override.json", got)
	}
}

func TestLoadDotfileMissingReturnsFalse(t *testing.T) {
	p := tmpFile(t, "missing.json")
	c, ok, err := LoadDotfile(p)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if ok {
		t.Error("ok should be false for missing file")
	}
	if c.Target != "" || c.WS != "" || len(c.Only) > 0 {
		t.Errorf("expected zero Config; got %+v", c)
	}
}

func TestSaveThenLoadRoundtrips(t *testing.T) {
	p := tmpFile(t, "config.json")
	original := Config{
		Target:        "http://r",
		WS:            "ws://r",
		ShipDir:       "/tmp/ship",
		Out:           "./reports",
		Login:         "user:pw",
		NonAdminLogin: "alice:pw",
		Only:          []finding.Category{finding.CategoryAuth, finding.CategoryDeps},
	}
	if err := SaveDotfile(p, original); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, ok, err := LoadDotfile(p)
	if err != nil || !ok {
		t.Fatalf("load: ok=%v err=%v", ok, err)
	}
	if loaded.Target != "http://r" {
		t.Errorf("Target round-trip failed: %q", loaded.Target)
	}
	if loaded.WS != "ws://r" {
		t.Errorf("WS round-trip failed: %q", loaded.WS)
	}
	if loaded.ShipDir != "/tmp/ship" {
		t.Errorf("ShipDir round-trip failed: %q", loaded.ShipDir)
	}
	if !slices.Equal(loaded.Only,
		[]finding.Category{finding.CategoryAuth, finding.CategoryDeps}) {
		t.Errorf("Only round-trip failed: %v", loaded.Only)
	}
	if loaded.Login != "" || loaded.NonAdminLogin != "" {
		t.Errorf("credentials should not persist; got %q / %q",
			loaded.Login, loaded.NonAdminLogin)
	}
}

func TestSaveDotfileMode0600(t *testing.T) {
	p := tmpFile(t, "config.json")
	if err := SaveDotfile(p, Config{Target: "http://x"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v; want 0600", info.Mode().Perm())
	}
}

func TestLoadDotfileMalformedReturnsError(t *testing.T) {
	p := tmpFile(t, "bad.json")
	if err := os.WriteFile(p, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := LoadDotfile(p)
	if err == nil {
		t.Error("expected parse error")
	}
}

func TestMergeOverlays(t *testing.T) {
	base := Default()
	base.Target = "http://base"
	overlay := Config{Target: "http://overlay", Out: "./out"}
	merged := Merge(base, overlay)
	if merged.Target != "http://overlay" {
		t.Errorf("overlay Target = %q", merged.Target)
	}
	if merged.WS != base.WS {
		t.Errorf("base WS lost: %q", merged.WS)
	}
	if merged.Out != "./out" {
		t.Errorf("overlay Out lost: %q", merged.Out)
	}
}

func TestUnknownCategories(t *testing.T) {
	c := Config{Only: []finding.Category{finding.CategoryAuth, "bogus", "nope"}}
	bad := UnknownCategories(c)
	if !slices.Equal(bad, []finding.Category{"bogus", "nope"}) {
		t.Errorf("UnknownCategories = %v; want [bogus nope]", bad)
	}
	if UnknownCategories(Config{}) != nil {
		t.Errorf("empty Only should return nil")
	}
}

func TestCategorySetEmptyMeansAll(t *testing.T) {
	c := Config{}
	got := CategorySet(c)
	for _, k := range finding.AllCategories {
		if !got[k] {
			t.Errorf("expected %q in set", k)
		}
	}
}

func TestParseError(t *testing.T) {
	_, err := ParseArgs([]string{"--foo", "--bar"}, Default())
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *ParseError; got %T", err)
	}
	if len(pe.Errors) != 2 {
		t.Errorf("expected 2 errors; got %d (%v)", len(pe.Errors), pe.Errors)
	}
}
