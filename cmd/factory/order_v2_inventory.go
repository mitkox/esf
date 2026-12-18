package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/mitkox/esf/internal/factory"
	"github.com/spf13/cobra"
)

// V2 operator inventory, reconciliation and owned-guest cleanup. These
// commands never grant authority or create work: inventory and cleanup use a
// provider whose create guard refuses every Create, and reconciliation only
// resolves a funded effect that the journal already recorded.
var (
	v2InventoryOrderPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	v2InventoryEffectPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
)

func newOrderV2InventoryCommand(path *string) *cobra.Command {
	return &cobra.Command{
		Use:   "inventory [FILE]",
		Short: "Export the authenticated provider guest inventory for health and restore",
		Long: `Read the provider's live guest inventory through the coordinator's Cube
credentials and write bounded JSON compatible with the health and restore
--guests option: a list of {"id": ..., "metadata": {...}} records.

With FILE, the target must be an absolute canonical path in an owner-only
directory and is written as a regular owner-only (0600) file. Without FILE the
JSON is written to stdout; protect the redirected file yourself.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var target string
			if len(args) == 1 {
				target = args[0]
				if err := factory.ValidateV2GuestInventoryPath(target); err != nil {
					return orderRefused(err)
				}
			}
			cfg, err := loadConfig(*path)
			if err != nil {
				return err
			}
			records, err := factory.V2ProviderInventory(cmd.Context(), cfg)
			if err != nil {
				return orderUnavailable(err)
			}
			if target != "" {
				if err = factory.WriteV2GuestInventory(target, records); err != nil {
					return orderRefused(err)
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
					Guests   int  `json:"guests"`
					Exported bool `json:"exported"`
				}{Guests: len(records), Exported: true})
			}
			raw, err := factory.EncodeV2GuestInventory(records)
			if err != nil {
				return orderRefused(err)
			}
			_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
			return err
		},
	}
}

func newOrderV2ReconcileCreationCommand(path *string) *cobra.Command {
	var guestsPath, evidencePath string
	cmd := &cobra.Command{
		Use:   "reconcile-creation ORDER EFFECT",
		Short: "Resolve one lost V2 creation reply from the owned guest inventory",
		Long: `Resolve a creation right whose reply was lost using the provider guest
inventory (or an owner-only --guests inventory file). Exactly one guest owned by
this order and effect binds the reservation. Several guests keep the hold as
ambiguous ownership. No guest releases the ceiling only with signed no-start
evidence supplied by --evidence; otherwise the ceiling stays held until
reconciliation proves the outcome.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			orderID, effectID := args[0], args[1]
			if !v2InventoryOrderPattern.MatchString(orderID) || !v2InventoryEffectPattern.MatchString(effectID) {
				return orderRefused(errors.New("invalid V2 order or effect identity"))
			}
			var evidence *factory.V2AdmissionEvidence
			if strings.TrimSpace(evidencePath) != "" {
				raw, err := v2OpsReadFile(evidencePath)
				if err != nil {
					return orderRefused(err)
				}
				var decoded factory.V2AdmissionEvidence
				if err = v2OpsDecode(raw, &decoded); err != nil {
					return orderRefused(err)
				}
				evidence = &decoded
			}
			cfg, err := loadConfig(*path)
			if err != nil {
				return err
			}
			var claim factory.V2FirstUseClaim
			if strings.TrimSpace(guestsPath) != "" {
				guests, err := v2OpsGuests(guestsPath)
				if err != nil {
					return orderRefused(err)
				}
				infos, err := guests()
				if err != nil {
					return orderUnavailable(err)
				}
				desk, err := factory.OpenV2OrderDesk(cfg, true)
				if err != nil {
					return orderUnavailable(err)
				}
				claim, err = desk.ReconcileCreation(orderID, effectID, infos, evidence)
				if err != nil {
					return orderRefused(err)
				}
			} else {
				claim, err = factory.ReconcileV2Creation(cmd.Context(), cfg, orderID, effectID, evidence)
				if err != nil {
					if errors.Is(err, factory.ErrV2ActivationRefused) || errors.Is(err, factory.ErrV2CutoverStale) ||
						errors.Is(err, factory.ErrV2CutoverAccount) {
						return orderRefused(err)
					}
					return orderUnavailable(err)
				}
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				Order      string `json:"order"`
				Effect     string `json:"effect"`
				Status     string `json:"status"`
				GuestBound bool   `json:"guest_bound"`
			}{Order: orderID, Effect: effectID, Status: claim.Status, GuestBound: claim.GuestID != ""})
		},
	}
	cmd.Flags().StringVar(&guestsPath, "guests", "", "optional owner-only JSON guest inventory instead of the provider")
	cmd.Flags().StringVar(&evidencePath, "evidence", "", "optional owner-only observer-signed no-start evidence file")
	return cmd
}

func newOrderV2ReconcileTrialCommand(path *string) *cobra.Command {
	return &cobra.Command{
		Use:   "reconcile-trial ORDER",
		Short: "Reconcile owned V2 trial guests and cleanup from provider inventory",
		Long: `Reconcile interrupted V2 trial sessions for one order using the provider
guest inventory. Confirmed cleanup is recorded and unresolved ownership stays
visible. It never records a trial receipt or creates a trial guest.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			orderID := args[0]
			if !v2InventoryOrderPattern.MatchString(orderID) {
				return orderRefused(errors.New("invalid V2 order identity"))
			}
			var suffix [8]byte
			if _, err := rand.Read(suffix[:]); err != nil {
				return err
			}
			cfg, err := loadConfig(*path)
			if err != nil {
				return err
			}
			result, err := factory.ReconcileV2Trial(cmd.Context(), cfg, orderID, "trial-reconcile-"+hex.EncodeToString(suffix[:]))
			if err != nil {
				if errors.Is(err, factory.ErrV2ActivationRefused) || errors.Is(err, factory.ErrOrderV2Trial) {
					return orderRefused(err)
				}
				return orderUnavailable(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				Order     string `json:"order"`
				Recovered int    `json:"recovered"`
				Uncertain int    `json:"uncertain"`
			}{Order: orderID, Recovered: len(result.Recovered), Uncertain: len(result.Uncertain)})
		},
	}
}

func newOrderV2CleanupGuestsCommand(path *string) *cobra.Command {
	return &cobra.Command{
		Use:   "cleanup-guests [ORDER]",
		Short: "Destroy only proven-owned attempt, qualification and trial guests",
		Long: `Destroy live provider guests whose ownership marker and durable
order/effect claim binding prove they are owned attempt, qualification or trial
guests. Unrelated, planning or unattributed guests are retained. Removal is
reported only after a fresh provider inventory confirms absence; the output
contains counts only. Without ORDER every journal order is considered.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var orderID string
			if len(args) == 1 {
				orderID = args[0]
				if !v2InventoryOrderPattern.MatchString(orderID) {
					return orderRefused(errors.New("invalid V2 order identity"))
				}
			}
			cfg, err := loadConfig(*path)
			if err != nil {
				return err
			}
			report, err := factory.CleanupV2OwnedGuests(cmd.Context(), cfg, orderID)
			if encodeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(report); encodeErr != nil {
				return encodeErr
			}
			if err != nil {
				if errors.Is(err, factory.ErrV2ActivationRefused) {
					return orderRefused(err)
				}
				return orderUnavailable(err)
			}
			return nil
		},
	}
}
