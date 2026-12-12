package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/spf13/cobra"
)

func newOrderCommand(path *string) *cobra.Command {
	root := &cobra.Command{Use: "order", Short: "Prepare and inspect protected work orders"}
	root.AddCommand(&cobra.Command{Use: "sign-input FILE TEAM_KEY", Short: "Sign an offline planning team submission", Args: cobra.ExactArgs(2), RunE: signOrderInput})
	root.AddCommand(&cobra.Command{Use: "harness-digest NAME", Short: "Print the SHA-256 pin for a configured harness", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := loadConfig(*path)
		if err != nil {
			return err
		}
		hash, err := cfg.OrderHarnessDigest(args[0])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), hash)
		return err
	}})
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
	for _, spec := range []struct {
		use, short string
		count      int
	}{
		{"show ORDER", "Show the current review record", 1},
		{"health ORDER STALE_AFTER", "Check one order for operator alerts after a duration such as 30m", 2},
		{"export ORDER", "Write the protected review bundle to stdout", 1},
		{"stop ORDER", "Fence an order and request cancellation", 1},
		{"reconcile ORDER", "Verify a held order has drained and return to planning", 1},
		{"resume ORDER", "Dispatch previously authorized work", 1},
		{"challenge ORDER REVIEWER ROLE CONTENT", "Issue a signed challenge for one reviewer and answer file", 4},
		{"decide ORDER RESPONSE", "Record a gateway-signed human decision and dispatch authorized work", 2},
	} {
		root.AddCommand(&cobra.Command{Use: spec.use, Short: spec.short, Args: cobra.ExactArgs(spec.count),
			RunE: func(cmd *cobra.Command, args []string) error {
				cfg, err := loadConfig(*path)
				if err != nil {
					return err
				}
				return runOrderCommand(cmd, cfg, args)
			}})
	}
	root.AddCommand(&cobra.Command{
		Use: "worker coordinator|execution", Short: "Serve one protected worker role",
		ValidArgs: []string{"coordinator", "execution"},
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(*path)
			if err != nil {
				return err
			}
			return factory.RunOrderWorker(cmd.Context(), cfg, args[0])
		},
	})
	root.AddCommand(&cobra.Command{
		Use: "verify BUNDLE PUBLIC_KEYS", Short: "Verify a protected export offline against independently trusted public keys",
		Args: cobra.ExactArgs(2), RunE: verifyOrderExport,
	})
	return root
}

func runOrderCommand(cmd *cobra.Command, cfg factory.Config, args []string) error {
	id := args[0]
	write := cmd.Name() == "stop" || cmd.Name() == "reconcile" || cmd.Name() == "challenge" || cmd.Name() == "decide"
	desk, err := factory.OpenOrderDesk(cfg, write)
	if err != nil {
		return err
	}
	out := json.NewEncoder(cmd.OutOrStdout())
	switch cmd.Name() {
	case "health":
		threshold, err := time.ParseDuration(args[1])
		if err != nil || threshold <= 0 {
			return errors.New("need a positive staleness duration")
		}
		health, err := desk.Health(id, threshold)
		if err != nil {
			return err
		}
		if err = out.Encode(health); err != nil {
			return err
		}
		if len(health.Alerts) != 0 {
			return errors.New("work order needs attention")
		}
		return nil
	case "show":
		view, err := desk.View(id)
		if err != nil {
			return err
		}
		return out.Encode(view)
	case "export":
		bundle, err := desk.Export(id)
		if err != nil {
			return err
		}
		return out.Encode(bundle)
	case "stop":
		return desk.Stop(cmd.Context(), id)
	case "reconcile":
		r, err := factory.NewRuntime(cmd.Context(), factory.RuntimeOptions{Config: cfg})
		if err != nil {
			return err
		}
		defer r.Close(cmd.Context())
		return desk.Reconcile(cmd.Context(), r.Provider, id)
	case "resume":
		return desk.Dispatch(cmd.Context(), id)
	}
	authority, err := orderPermissionReader(cfg)
	if err != nil {
		return err
	}
	if cmd.Name() == "challenge" {
		var content factory.OrderAnswer
		if err := readOrderDecision(args[3], &content); err != nil {
			return err
		}
		challenge, err := desk.Issue(cmd.Context(), authority, id, args[1], args[2], content)
		if err != nil {
			return err
		}
		return out.Encode(challenge)
	}
	var response factory.OrderResponse
	if err := readOrderDecision(args[1], &response); err != nil {
		return err
	}
	stage, err := desk.Decide(cmd.Context(), authority, id, response)
	if err != nil {
		return err
	}
	if stage == "Running" {
		if err := desk.Dispatch(cmd.Context(), id); err != nil {
			return fmt.Errorf("decision saved, dispatch unavailable. Retry with factory order resume %q: %w", id, err)
		}
	}
	return out.Encode(map[string]string{"stage": stage})
}

func orderPermissionReader(cfg factory.Config) (factory.OrderAuthority, error) {
	if cfg.Orders.PermissionTokenFile == "" {
		return nil, errors.New("orders.permission_token_file is required for work order decisions")
	}
	github := cfg.ForgeConnector.GitHub
	github.Enabled = true
	github.TokenFile = cfg.Orders.PermissionTokenFile
	return forge.NewGitHub(github)
}

func readOrderDecision(path string, value any) error {
	raw, err := secretfile.Read(path, 1<<20)
	if err != nil {
		return err
	}
	// Refuse duplicate keys or trailing input before binding the answer.
	data, err := evidence.Canonicalize(raw)
	if err != nil || len(data) == 0 || data[0] != '{' {
		return errors.New("expected a single work order decision object")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("invalid work order decision fields")
	}
	return nil
}

func verifyOrderExport(cmd *cobra.Command, args []string) error {
	keys, err := evidence.LoadPublicKeys(args[1])
	if err != nil {
		return err
	}
	// The desk exports up to 256 MiB of binary attachments as base64,
	// plus signed metadata. Check the precise compact export encoding.
	raw, err := readOrderFile(args[0], 384<<20)
	if err != nil {
		return err
	}
	var bundle evidence.OrderBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return errors.New("invalid work order export")
	}
	canonical, err := json.Marshal(bundle)
	if err != nil || !bytes.Equal(bytes.TrimSuffix(raw, []byte("\n")), canonical) {
		return errors.New("expected a canonical work order export")
	}
	verdict, err := evidence.VerifyOrder(bundle, evidence.OrderVerifyOptions{PublicKeys: keys})
	if err := json.NewEncoder(cmd.OutOrStdout()).Encode(verdict); err != nil {
		return err
	}
	if err != nil || !verdict.Trusted || !verdict.Integrity {
		return errors.New("work order evidence verification failed")
	}
	if !verdict.Complete || !verdict.MachineReady {
		return errors.New("work order machine checks are incomplete or blocked")
	}
	return nil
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

func signOrderInput(cmd *cobra.Command, args []string) error {
	var src forge.TeamInput
	if err := readOrderDecision(args[0], &src); err != nil {
		return err
	}
	if src.Digest != "" || len(src.Signature) > 0 || src.Version > 1 || src.Version < 0 {
		return errors.New("need an unsigned v1 team submission")
	}
	key, err := evidence.LoadSigningKey(args[1])
	if err != nil {
		return err
	}
	src.SignedAt = time.Now().UTC()
	if err = src.Sign(key); err != nil {
		return err
	}
	b, err := json.Marshal(src)
	if err != nil || len(b) > forge.MaxTeamInputBytes {
		return errors.New("invalid or oversized signed input")
	}
	_, err = cmd.OutOrStdout().Write(b)
	return err
}
