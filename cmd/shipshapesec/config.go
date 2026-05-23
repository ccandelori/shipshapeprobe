package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"shipshapesec/internal/config"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Inspect and edit the saved configuration",
	Long: `View or modify the dotfile at ~/.shipshapesec.json (or
$SHIPSHAPESEC_CONFIG). This is what pre-populates the picker + scan
defaults on subsequent runs.

Credentials are intentionally NOT persisted — even if you set them
here, they're stripped on Save.`,
}

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Print the current config (dotfile, merged with defaults)",
	RunE:  runConfigShow,
}

var configGetCmd = &cobra.Command{
	Use:   "get <key>",
	Short: "Print one config key",
	Args:  cobra.ExactArgs(1),
	RunE:  runConfigGet,
}

var configSetCmd = &cobra.Command{
	Use:   "set <key> <value>",
	Short: "Set a config key in the dotfile",
	Args:  cobra.ExactArgs(2),
	RunE:  runConfigSet,
}

var configPathCmd = &cobra.Command{
	Use:   "path",
	Short: "Print the dotfile path the CLI will use",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println(config.DotfilePath())
	},
}

func init() {
	configCmd.AddCommand(configShowCmd)
	configCmd.AddCommand(configGetCmd)
	configCmd.AddCommand(configSetCmd)
	configCmd.AddCommand(configPathCmd)
	rootCmd.AddCommand(configCmd)
}

func runConfigShow(cmd *cobra.Command, args []string) error {
	base := config.Default()
	if loaded, ok, err := config.LoadDotfile(config.DotfilePath()); err != nil {
		return err
	} else if ok {
		base = config.Merge(base, loaded)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(base)
}

func runConfigGet(cmd *cobra.Command, args []string) error {
	cfg, err := loadEffectiveConfig()
	if err != nil {
		return err
	}
	v, ok := configKeyValue(cfg, args[0])
	if !ok {
		return fmt.Errorf("unknown key %q (valid: %s)",
			args[0], strings.Join(configKeys(), ", "))
	}
	fmt.Println(v)
	return nil
}

func runConfigSet(cmd *cobra.Command, args []string) error {
	cfg, err := loadEffectiveConfig()
	if err != nil {
		return err
	}
	if err := setConfigKey(&cfg, args[0], args[1]); err != nil {
		return err
	}
	if err := config.SaveDotfile(config.DotfilePath(), cfg); err != nil {
		return err
	}
	fmt.Printf("set %s=%s in %s\n", args[0], args[1], config.DotfilePath())
	return nil
}

func loadEffectiveConfig() (config.Config, error) {
	base := config.Default()
	loaded, ok, err := config.LoadDotfile(config.DotfilePath())
	if err != nil {
		return base, err
	}
	if ok {
		base = config.Merge(base, loaded)
	}
	return base, nil
}

func configKeys() []string {
	return []string{"target", "ws", "ship-dir", "out"}
}

func configKeyValue(c config.Config, key string) (string, bool) {
	switch key {
	case "target":
		return c.Target, true
	case "ws":
		return c.WS, true
	case "ship-dir":
		return c.ShipDir, true
	case "out":
		return c.Out, true
	default:
		return "", false
	}
}

func setConfigKey(c *config.Config, key, value string) error {
	switch key {
	case "target":
		c.Target = value
	case "ws":
		c.WS = value
	case "ship-dir":
		c.ShipDir = value
	case "out":
		c.Out = value
	default:
		return fmt.Errorf("unknown key %q (valid: %s)",
			key, strings.Join(configKeys(), ", "))
	}
	return nil
}
