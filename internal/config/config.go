// Package config owns the runtime configuration for shipshapesec:
// defaults, CLI flag parsing, and dotfile persistence.
//
// Precedence (lowest to highest): hard-coded Default → values loaded
// from the dotfile → flags supplied on the command line. The dotfile
// is rewritten every time the TUI picker submits, so the next run
// pre-populates with the operator's last working setup. Credentials
// are deliberately excluded from the persisted set.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"shipshapesec/internal/finding"
)

// Config is the merged configuration handed to probes and the runner.
// Field tags map to the dotfile JSON shape; only PersistedKeys are
// written.
type Config struct {
	Target         string             `json:"target,omitempty"`
	WS             string             `json:"ws,omitempty"`
	ShipDir        string             `json:"ship-dir,omitempty"`
	Out            string             `json:"out,omitempty"`
	Login          string             `json:"-"` // never persisted
	NonAdminLogin  string             `json:"-"` // never persisted
	Headless       bool               `json:"-"`
	Help           bool               `json:"-"`
	Only           []finding.Category `json:"only,omitempty"`
}

// Default returns a Config populated with the canonical defaults. Each
// call returns a fresh value so callers can mutate without affecting
// other callers.
func Default() Config {
	return Config{
		Target:  "http://localhost:3000",
		WS:      "ws://localhost:3000",
		ShipDir: "../ship",
		Out:     "./reports",
	}
}

// DotfileEnv is the env var that overrides the dotfile path.
const DotfileEnv = "SHIPSHAPESEC_CONFIG"

// DotfileName is the default filename under $HOME.
const DotfileName = ".shipshapesec.json"

// DotfilePath resolves the dotfile location. Honours $SHIPSHAPESEC_CONFIG
// when set; otherwise falls back to ~/.shipshapesec.json. Returns ""
// when the home directory can't be determined.
func DotfilePath() string {
	if env := os.Getenv(DotfileEnv); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, DotfileName)
}

// LoadDotfile reads `path` and returns the parsed Config. Returns
// (Config{}, false, nil) when the file does not exist. Returns
// (Config{}, false, err) on read/parse errors.
func LoadDotfile(path string) (Config, bool, error) {
	if path == "" {
		return Config{}, false, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Config{}, false, nil
		}
		return Config{}, false, fmt.Errorf("read %s: %w", path, err)
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, false, fmt.Errorf("parse %s: %w", path, err)
	}
	return c, true, nil
}

// SaveDotfile writes the persistable subset of c to `path` with mode
// 0600. Credentials and runtime-only flags (Headless, Help) are not
// saved. The directory is created if missing.
func SaveDotfile(path string, c Config) error {
	if path == "" {
		return errors.New("empty dotfile path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// Merge overlays src's non-zero fields onto base. Slices replace
// wholesale (not concatenate). Returns the merged value.
func Merge(base, src Config) Config {
	out := base
	if src.Target != "" {
		out.Target = src.Target
	}
	if src.WS != "" {
		out.WS = src.WS
	}
	if src.ShipDir != "" {
		out.ShipDir = src.ShipDir
	}
	if src.Out != "" {
		out.Out = src.Out
	}
	if src.Login != "" {
		out.Login = src.Login
	}
	if src.NonAdminLogin != "" {
		out.NonAdminLogin = src.NonAdminLogin
	}
	if src.Headless {
		out.Headless = true
	}
	if src.Help {
		out.Help = true
	}
	if len(src.Only) > 0 {
		out.Only = slices.Clone(src.Only)
	}
	return out
}

// ParseError aggregates every problem found while parsing CLI args.
// Returned (as a single error) only when at least one problem exists.
type ParseError struct {
	Errors []string
}

func (e *ParseError) Error() string {
	if len(e.Errors) == 1 {
		return e.Errors[0]
	}
	return strings.Join(e.Errors, "; ")
}

var valueFlagTargets = map[string]func(*Config, string) error{
	"--target":          func(c *Config, v string) error { c.Target = v; return nil },
	"--ws":              func(c *Config, v string) error { c.WS = v; return nil },
	"--ship-dir":        func(c *Config, v string) error { c.ShipDir = v; return nil },
	"--out":             func(c *Config, v string) error { c.Out = v; return nil },
	"--login":           func(c *Config, v string) error { c.Login = v; return nil },
	"--non-admin-login": func(c *Config, v string) error { c.NonAdminLogin = v; return nil },
	"--only":            func(c *Config, v string) error { return setOnly(c, v) },
}

var boolFlagTargets = map[string]func(*Config){
	"--headless": func(c *Config) { c.Headless = true },
	"--help":     func(c *Config) { c.Help = true },
}

var aliases = map[string]string{
	"-h": "--help",
}

func setOnly(c *Config, raw string) error {
	parts := strings.Split(raw, ",")
	out := make([]finding.Category, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, finding.Category(p))
	}
	c.Only = out
	return nil
}

// ParseArgs parses argv (sans program name) into a Config layered on
// `base`. Errors are accumulated so callers can surface them all in
// one pass before exiting. A returned (Config, nil) is always
// populated with `base` even when args is empty.
func ParseArgs(args []string, base Config) (Config, error) {
	c := base
	var errs []string
	i := 0
	for i < len(args) {
		raw := args[i]
		flag := raw
		if alias, ok := aliases[flag]; ok {
			flag = alias
		}
		if setter, ok := valueFlagTargets[flag]; ok {
			if i+1 >= len(args) {
				errs = append(errs, "missing value for "+flag)
				break
			}
			if err := setter(&c, args[i+1]); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %s", flag, err))
			}
			i += 2
			continue
		}
		if setter, ok := boolFlagTargets[flag]; ok {
			setter(&c)
			i++
			continue
		}
		errs = append(errs, "unknown argument: "+raw)
		i++
	}
	if len(errs) > 0 {
		return c, &ParseError{Errors: errs}
	}
	return c, nil
}

// UnknownCategories returns the entries in c.Only that are not part of
// finding.AllCategories. Order is stable (matches c.Only).
func UnknownCategories(c Config) []finding.Category {
	if len(c.Only) == 0 {
		return nil
	}
	var bad []finding.Category
	for _, k := range c.Only {
		if !finding.IsValidCategory(k) {
			bad = append(bad, k)
		}
	}
	return bad
}

// CategorySet returns Only as a map for fast membership checks. Empty
// Only resolves to a set containing every category.
func CategorySet(c Config) map[finding.Category]bool {
	if len(c.Only) == 0 {
		out := make(map[finding.Category]bool, len(finding.AllCategories))
		for _, k := range finding.AllCategories {
			out[k] = true
		}
		return out
	}
	out := make(map[finding.Category]bool, len(c.Only))
	for _, k := range c.Only {
		out[k] = true
	}
	return out
}

// OnlyStrings returns Only as a stable, deduplicated list of strings.
// Useful for stable JSON serialisation and for the picker which
// renders them in display order.
func OnlyStrings(c Config) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(c.Only))
	for _, k := range c.Only {
		s := string(k)
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

