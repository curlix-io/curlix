package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/fleet"
)

// runPrintEffectiveConfig implements
// `curlix sidecar --config curlix.yaml --print-effective-config`:
// local YAML vs central (fleet-pulled) vs merged, per field with
// source, secrets as references only. It is offline and read-only:
// it never enrolls, never resolves secret references, and never
// prints a secret value. Central config comes from
// --central-config <file.json> when given (preview a pulled config
// before applying it), else from the last config applied in this
// process, else none (merged = local YAML floor).
func runPrintEffectiveConfig(sidecar bool, configPath, centralPath string) int {
	if !sidecar {
		fmt.Fprintln(stderr, "curlix: --print-effective-config is a Sidecar flag; run `curlix sidecar --config curlix.yaml --print-effective-config`")
		return 2
	}
	if configPath == "" {
		configPath = config.ConfigFileFromEnv()
	}
	if configPath == "" {
		fmt.Fprintln(stderr, "curlix sidecar: --print-effective-config needs --config curlix.yaml")
		return 2
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "curlix sidecar: read config file: %v\n", err)
		return 2
	}
	var central *fleet.CentralConfig
	if centralPath != "" {
		data, err := os.ReadFile(centralPath)
		if err != nil {
			fmt.Fprintf(stderr, "curlix sidecar: read central config file: %v\n", err)
			return 2
		}
		var parsed fleet.CentralConfig
		if err := json.Unmarshal(data, &parsed); err != nil {
			// Field name only, never the value (see fleet).
			fmt.Fprintf(stderr, "curlix sidecar: central config: %v\n", err)
			return 2
		}
		central = &parsed
	} else if applied, ok := fleet.CurrentCentral(); ok {
		central = &applied
	}
	report, err := config.EffectiveConfigReport(raw, central)
	if err != nil {
		fmt.Fprintf(stderr, "curlix sidecar: %v\n", err)
		return 2
	}
	fmt.Fprint(stdout, report)
	return 0
}
