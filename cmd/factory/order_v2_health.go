package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/spf13/cobra"
)

// V2 operational commands. The private health probe and the restore checks are
// operator-only surfaces: they emit counts, codes and anchors, never prompts,
// people, account names, leases or raw evidence. The worker command serves one
// V2 role on its isolated queue after validating role, activation, queues,
// credentials, durable roots and expected environment values; a verification
// role whose credential-free config/profile and activity registration are not
// configured fails closed before a poller starts.
const (
	v2OpsFileMax     = 8 << 20
	v2OpsGuestMax    = 10_000
	v2OpsIdentityMax = 256
)

// addOrderV2Operations attaches the V2 operational commands to the existing
// `order v2` group. It is called from main so this file can add the health,
// restore and verifier-worker surfaces without editing the order command
// constructor another unit owns.
func addOrderV2Operations(order *cobra.Command, path *string) {
	if order == nil {
		return
	}
	v2, _, err := order.Find([]string{"v2"})
	if err != nil || v2 == nil || v2.Name() != "v2" {
		return
	}
	for _, command := range []*cobra.Command{
		newOrderV2WorkerCommand(path),
		newOrderV2HealthCommand(path),
		newOrderV2RestoreCommand(path),
		newOrderV2InventoryCommand(path),
		newOrderV2ReconcileCreationCommand(path),
		newOrderV2ReconcileTrialCommand(path),
		newOrderV2CleanupGuestsCommand(path),
	} {
		if existing, _, findErr := v2.Find([]string{command.Name()}); findErr == nil && existing.Name() == command.Name() {
			continue
		}
		v2.AddCommand(command)
	}
}

func newOrderV2WorkerCommand(path *string) *cobra.Command {
	return &cobra.Command{
		Use:   "worker coordinator|execution|verification",
		Short: "Serve one V2 worker role on its isolated queue",
		Long: `Serve one opt-in V2 worker role on its dedicated Temporal queue.

The coordinator holds the journal signing key and registers the V2 order
workflow, the attempt workflow and all journal/lifecycle activities. The
journal-free execution worker registers only the attempt workflow and must not
receive the journal key, permission token or delivery capabilities. The
verification worker validates its credential-free role configuration and fails
closed until its activity registration is supplied.

Role, activation, queue split, credential files, durable roots and the
ESF_EXPECT_V2_* / ESF_EXPECT_ORDER_PROJECT environment values are validated
before any Temporal poller is registered.`,
		ValidArgs: []string{factory.V2RoleCoordinator, factory.V2RoleExecution, factory.V2RoleVerification},
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := factory.LoadV2WorkerConfig(*path, args[0])
			if err != nil {
				return err
			}
			return factory.RunV2OrderWorker(cmd.Context(), cfg, args[0])
		},
	}
}

func newOrderV2HealthCommand(path *string) *cobra.Command {
	var guestsPath string
	var authorityWindow time.Duration
	cmd := &cobra.Command{
		Use:   "health ORDER STALE_AFTER",
		Short: "Report private V2 order health for an alert manager",
		Long: `Report durable V2 order health as JSON.

The report contains the stage, mode, timestamps, counts and alert codes only.
It carries no prompt, person, account name, lease, guest identity or raw
evidence. A non-empty alert set exits nonzero so an alert manager can act on it.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			threshold, err := time.ParseDuration(args[1])
			if err != nil || threshold <= 0 {
				return errors.New("need a positive staleness duration")
			}
			guests, err := v2OpsGuests(guestsPath)
			if err != nil {
				return err
			}
			desk, err := openV2ReadDesk(path)
			if err != nil {
				return err
			}
			health, err := desk.HealthV2(args[0], factory.V2HealthQuery{
				StaleAfter: threshold, AuthorityWindow: authorityWindow, Guests: guests,
			})
			if err != nil {
				return err
			}
			if err = json.NewEncoder(cmd.OutOrStdout()).Encode(health); err != nil {
				return err
			}
			if !health.Healthy() {
				return errors.New("V2 work order needs attention")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&guestsPath, "guests", "", "optional owner-only JSON list of provider-owned guests ({id, metadata})")
	cmd.Flags().DurationVar(&authorityWindow, "authority-window", 0, "warn this long before grant expiry (default: the staleness duration)")
	return cmd
}

func newOrderV2RestoreCommand(path *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "restore",
		Short: "Capture and verify V2 restore anchors before admission resumes",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "baseline",
		Short: "Capture the independently retained V2 restore baseline",
		Long: `Capture the verified order heads, balances and grants as JSON.

Run it while the coordinator is fenced, redirect the output to a private file
outside the restored volumes, and pass that file to "restore check". Keep the
file regular and owner-only (chmod 600): symlinks and public files are refused.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			desk, err := openV2ReadDesk(path)
			if err != nil {
				return err
			}
			baseline, err := desk.RestoreBaseline()
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(baseline)
		},
	})
	var guestsPath string
	check := &cobra.Command{
		Use:   "check BASELINE",
		Short: "Refuse a restored V2 pair that is missing orders or older decisions",
		Long: `Compare the restored order and audit volumes with an independent baseline.

Mismatched anchors, a missing order, an older decision or balance, and an
unreconciled guest all block admission. The baseline and guest inventory must
be regular owner-only files (chmod 600). A non-safe report exits nonzero.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := v2OpsReadFile(args[0])
			if err != nil {
				return err
			}
			var baseline factory.V2RestoreBaseline
			if err = v2OpsDecode(raw, &baseline); err != nil {
				return err
			}
			guests, err := v2OpsGuests(guestsPath)
			if err != nil {
				return err
			}
			desk, err := openV2ReadDesk(path)
			if err != nil {
				return err
			}
			report, err := desk.CheckRestore(baseline, guests)
			if err != nil {
				return err
			}
			if err = json.NewEncoder(cmd.OutOrStdout()).Encode(report); err != nil {
				return err
			}
			if !report.Safe() {
				return errors.New("restored V2 state is not safe for admission")
			}
			return nil
		},
	}
	check.Flags().StringVar(&guestsPath, "guests", "", "optional owner-only JSON list of provider-owned guests ({id, metadata})")
	cmd.AddCommand(check)
	return cmd
}

// openV2ReadDesk opens the V2 journal without the coordinator signing key. A
// health or restore probe therefore cannot write a decision or grant authority.
func openV2ReadDesk(path *string) (*factory.V2Desk, error) {
	cfg, err := loadConfig(*path)
	if err != nil {
		return nil, err
	}
	return factory.OpenV2OrderDesk(cfg, false)
}

// v2OpsGuests reads the optional provider inventory. An absent file leaves the
// probe without a guest source, which the health and restore checks report as
// guest_inventory_unavailable rather than a clean result.
func v2OpsGuests(path string) (func() ([]sandbox.Info, error), error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := v2OpsReadFile(path)
	if err != nil {
		return nil, err
	}
	records, err := factory.DecodeV2GuestInventory(raw)
	if err != nil {
		return nil, err
	}
	infos := make([]sandbox.Info, 0, len(records))
	for _, record := range records {
		infos = append(infos, sandbox.Info{ID: record.ID, Metadata: record.Metadata})
	}
	return func() ([]sandbox.Info, error) { return infos, nil }, nil
}

func v2OpsReadFile(path string) ([]byte, error) {
	raw, err := secretfile.Read(path, v2OpsFileMax)
	if err != nil {
		return nil, errors.New("cannot read V2 operator file")
	}
	return raw, nil
}

func v2OpsDecode(raw []byte, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return errors.New("invalid V2 operator file")
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("invalid V2 operator file")
	}
	return nil
}
