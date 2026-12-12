package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/spf13/cobra"
)

func newOrderCommand(path *string) *cobra.Command {
	root := &cobra.Command{Use: "order", Short: "Prepare and inspect protected work orders"}
	root.AddCommand(&cobra.Command{Use: "import ORDER FILE", Short: "Import a signed team revision", Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := loadConfig(*path)
		if err != nil {
			return err
		}
		desk, err := factory.OpenOrderDesk(cfg, true)
		if err != nil {
			return err
		}
		raw, err := readOrderFile(args[1], forge.MaxTeamInputBytes)
		if err != nil {
			return err
		}
		report, err := desk.Import(args[0], raw)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}})
	root.AddCommand(&cobra.Command{Use: "plan ORDER", Short: "Compile team submissions in a protected Cube", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := loadConfig(*path)
		if err != nil {
			return err
		}
		desk, err := factory.OpenOrderDesk(cfg, true)
		if err != nil {
			return err
		}
		runtime, err := factory.NewRuntime(cmd.Context(), factory.RuntimeOptions{Config: cfg})
		if err != nil {
			return err
		}
		defer runtime.Close(cmd.Context())
		draft, err := desk.Plan(cmd.Context(), runtime.Provider, args[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(draft)
	}})
	return root
}
func readOrderFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("oversized order input")
	}
	return raw, nil
}
