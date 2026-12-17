package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/spf13/cobra"
)

func newOrderCommand(path *string) *cobra.Command {
	root := &cobra.Command{Use: "order", Short: "Prepare and inspect protected work orders"}
	root.AddCommand(newOrderV2Command(path))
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
			return factory.RunOrderWorkerGroup(cmd.Context(), cfg, args[0])
		},
	})
	root.AddCommand(&cobra.Command{
		Use: "verify BUNDLE PUBLIC_KEYS", Short: "Verify a protected export offline against independently trusted public keys",
		Args: cobra.ExactArgs(2), RunE: verifyOrderExport,
	})
	return root
}

// newOrderV2Command exposes the private V2 intake, inspection and operator
// surfaces. Envelopes are signed by the operator gateway; this CLI never
// handles a gateway private key. Without --socket it drives the local
// coordinator desk directly, which keeps fixture tests independent of the live
// socket. Worker, dispatch, scan, wake and stop are the production V2
// coordinator controls. Package review and export are visible; their
// production human path is `order gateway package ...` and `order gateway
// export`, which authenticate each local principal through the local gateway.
// The local forms here are explicit compatibility/administrative operations on
// the coordinator journal and never replace gateway authentication in
// production.
func newOrderV2Command(path *string) *cobra.Command {
	v2 := &cobra.Command{
		Use:   "v2",
		Short: "Submit, contribute to, inspect and operate V2 team work orders",
		Long: `Submit, contribute to and inspect V2 team work orders.

V2 is opt-in per project through a validated orders.v2_mode activation row
(shadow, protected or drain). The coordinator worker starts and resumes one
durable workflow per order, scans pending starts after restart and
periodically, reconciles duplicate starts, signals wake-ups and fences before
cancelling. Execution and verification workers run as separate journal-free
roles on their own V2 queues.

The production operator path is the local gateway ("order gateway submit",
contribute, inbox, pickup, confirm, package, feedback, resolve, export); each
invocation authenticates its local principal
through the group-owned private socket. Offline "verify" needs no gateway or
coordinator access. The submit/contribute/inspect commands here accept
pre-signed envelopes or read assertions; package/export here are local
coordinator-journal compatibility operations.`,
	}
	var socket string
	v2.PersistentFlags().StringVar(&socket, "socket", "", "private V2 gateway socket; omit to use the coordinator desk")
	v2.AddCommand(&cobra.Command{
		Use: "serve SOCKET", Short: "Serve the private V2 gateway socket",
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			gateway, err := openV2Gateway(*path)
			if err != nil {
				return err
			}
			return gateway.Serve(cmd.Context(), args[0])
		},
	})
	v2.AddCommand(&cobra.Command{
		Use: "submit ENVELOPE", Short: "Submit one gateway-signed feature request",
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			var intake chat.OrderIntake
			if err := readV2SignedFile(args[0], &intake); err != nil {
				return err
			}
			if intake.Purpose != chat.OrderPurposeRequest {
				return errors.New("submit needs a request envelope")
			}
			return runV2Intake(cmd, *path, socket, intake)
		},
	})
	v2.AddCommand(&cobra.Command{
		Use: "contribute ORDER ENVELOPE", Short: "Add one gateway-signed contribution to an order",
		Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
			var intake chat.OrderIntake
			if err := readV2SignedFile(args[1], &intake); err != nil {
				return err
			}
			if intake.Purpose != chat.OrderPurposeContribute || intake.Order != args[0] {
				return errors.New("contribution envelope does not bind this order")
			}
			return runV2Intake(cmd, *path, socket, intake)
		},
	})
	v2.AddCommand(&cobra.Command{
		Use: "inspect ORDER ASSERTION", Short: "Inspect one order through a signed read assertion",
		Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
			var assertion chat.OrderReadAssertion
			if err := readV2SignedFile(args[1], &assertion); err != nil {
				return err
			}
			if assertion.Purpose != chat.OrderPurposeInspect || assertion.Order != args[0] {
				return errors.New("read assertion does not bind this order")
			}
			return runV2Inspect(cmd, *path, socket, assertion)
		},
	})
	v2.AddCommand(&cobra.Command{
		Use: "dispatch ORDER", Short: "Start or reconcile the durable V2 coordinator for one order",
		Long: `Start or reconcile the durable V2 coordinator workflow for one order.

The stable workflow id makes a duplicate start reconcile against the recorded
execution instead of starting a second run. The journal's committed start
request is the only authority; this command grants nothing.`,
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(*path)
			if err != nil {
				return err
			}
			result, err := factory.StartV2Flow(cmd.Context(), cfg, args[0])
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	})
	v2.AddCommand(&cobra.Command{
		Use: "scan", Short: "Start every V2 order whose journal permits a coordinator run",
		Long: `Start every V2 order whose journal currently needs a coordinator run.

Every pending stage is reported, including planning, scope review, execution,
review and returned work. Independent start failures are reported without
hiding the successful starts and make the command exit nonzero.`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(*path)
			if err != nil {
				return err
			}
			results, err := factory.ScanV2FlowStarts(cmd.Context(), cfg)
			if encodeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(results); encodeErr != nil {
				return encodeErr
			}
			return err
		},
	})
	v2.AddCommand(&cobra.Command{
		Use: "wake ORDER", Short: "Ask the V2 coordinator to reread the journal now",
		Long: `Signal the existing V2 coordinator workflow to reread the journal now.

The signal grants no authority; it only prompts the journal reread the durable
timer would reach. The stable workflow id starts or resumes the recorded run.`,
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(*path)
			if err != nil {
				return err
			}
			if err = factory.WakeV2Flow(cmd.Context(), cfg, args[0]); err != nil {
				return err
			}
			return nil
		},
	})
	v2.AddCommand(&cobra.Command{
		Use: "stop ORDER", Short: "Fence a V2 order before requesting cancellation",
		Long: `Record the durable operator-stop hold, then request workflow cancellation.

The hold is written to the journal before Temporal cancellation is requested,
so a lost cancellation reply cannot make the order eligible for new work. A
repeated stop is idempotent.`,
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(*path)
			if err != nil {
				return err
			}
			return factory.StopV2Flow(cmd.Context(), cfg, args[0])
		},
	})
	v2.AddCommand(newV2CutoverCommand(path))
	v2.AddCommand(newV2PackageCommand(path))
	v2.AddCommand(newV2ExportCommand(path))
	v2.AddCommand(newV2VerifyCommand())
	v2.AddCommand(&cobra.Command{
		Use: "team-import ORDER FILE", Short: "Import one signed team statement into an order",
		Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readOrderFile(args[1], forge.MaxTeamInputBytes)
			if err != nil {
				return err
			}
			if socket != "" {
				result, err := factory.TeamImportV2Gateway(cmd.Context(), socket, args[0], raw)
				if err != nil {
					return err
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
			}
			gateway, err := openV2Gateway(*path)
			if err != nil {
				return err
			}
			result, err := gateway.SubmitTeam(args[0], raw)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	})
	return v2
}

// ── V2 opening balance (cutover) ────────────────────────────────────────────
//
// The operator forwards one bounded file the trusted observer service already
// signed. This CLI never signs and never holds an observer key.

const v2CLICutoverBytes = 1 << 20

func newV2CutoverCommand(path *string) *cobra.Command {
	cutover := &cobra.Command{Use: "cutover", Short: "Bind and inspect the V2 project opening balance"}
	cutover.AddCommand(&cobra.Command{
		Use: "bind FILE", Short: "Bind one observer-signed opening balance; identical bytes replay",
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			candidate, err := readV2CutoverFile(args[0])
			if err != nil {
				return err
			}
			desk, _, err := openV2OrderDeskCLI(*path, true)
			if err != nil {
				return err
			}
			status, err := desk.VerifyCutover(candidate)
			if failure := classifyV2CutoverFailure(status, err); failure != nil {
				return failure
			}
			bound, err := desk.BindCutover(candidate)
			if err != nil {
				if errors.Is(err, factory.ErrV2CutoverConflict) {
					return orderRefused(errors.New("cutover evidence differs from the already bound opening balance"))
				}
				return classifyV2CutoverFailure(status, err)
			}
			committed, statusErr := desk.CutoverStatus()
			result := struct {
				Bound         bool                    `json:"bound"`
				Account       string                  `json:"account"`
				At            time.Time               `json:"at"`
				OpeningMicros int64                   `json:"opening_micros"`
				Status        factory.V2CutoverStatus `json:"status"`
			}{Bound: true, Account: bound.Account, At: bound.At, OpeningMicros: bound.OpeningMicros, Status: committed}
			if err = json.NewEncoder(cmd.OutOrStdout()).Encode(result); err != nil {
				return err
			}
			if failure := classifyV2CutoverFailure(committed, statusErr); failure != nil {
				return failure
			}
			return nil
		},
	})
	cutover.AddCommand(&cobra.Command{
		Use: "status", Short: "Report the bound opening balance and whether admission accepts it",
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			desk, _, err := openV2OrderDeskCLI(*path, false)
			if err != nil {
				return err
			}
			status, err := desk.CutoverStatus()
			if encodeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(status); encodeErr != nil {
				return encodeErr
			}
			return classifyV2CutoverFailure(status, err)
		},
	})
	return cutover
}

// classifyV2CutoverFailure maps the read-only opening-balance state to the
// documented exit classes. Missing, invalid and mismatched evidence is a
// refusal; evidence older than the journals is reported as stale.
func classifyV2CutoverFailure(status factory.V2CutoverStatus, err error) error {
	switch status.State {
	case factory.V2CutoverStateMissing:
		return orderRefused(errors.New("no opening balance is bound for this project"))
	case factory.V2CutoverStateStale:
		return orderStale(errors.New("cutover evidence is older than the project journals or incomplete"))
	case factory.V2CutoverStateMismatched:
		return orderRefused(errors.New("cutover evidence names a different billable account"))
	case factory.V2CutoverStateInvalid:
		return orderRefused(errors.New("cutover evidence is not valid observer-signed evidence"))
	case factory.V2CutoverStateBound, factory.V2CutoverStateValid:
		if err != nil {
			return orderRefused(errors.New("cutover evidence was refused"))
		}
		return nil
	}
	if err != nil {
		return orderRefused(errors.New("cutover evidence was refused"))
	}
	return nil
}

// readV2CutoverFile strictly decodes one bounded owner-only cutover document.
// The observer signature is verified through the budget path; this CLI never
// signs, so an operator cannot turn a bad opening balance into evidence.
func readV2CutoverFile(path string) (factory.V2Cutover, error) {
	var cutover factory.V2Cutover
	raw, err := secretfile.Read(path, v2CLICutoverBytes)
	if err != nil {
		return cutover, orderRefused(errors.New("unreadable owner-only cutover evidence file"))
	}
	// Reject duplicate keys, trailing values and malformed JSON before the
	// typed decode. The signed bytes must remain the exact compact encoding.
	if _, err = evidence.Canonicalize(raw); err != nil {
		return cutover, orderRefused(errors.New("invalid cutover evidence file"))
	}
	if err = json.Unmarshal(raw, &cutover); err != nil {
		return cutover, orderRefused(errors.New("invalid cutover evidence fields"))
	}
	return cutover, nil
}

// ── V2 package review, export and verify ───────────────────────────────────
//
// These commands forward pre-signed gateway files to the coordinator. They
// never sign a gateway action and never hold a gateway private key. Exit
// classes (see orderExitCode) let an operator or supervisor distinguish a
// refusal, a stale subject, an already recorded outcome and an unavailable
// dependency.

var v2CLIDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

const (
	orderExitOK          = 0
	orderExitFailure     = 1
	orderExitRefused     = 2
	orderExitStale       = 3
	orderExitClosed      = 4
	orderExitUnavailable = 5

	v2CLIPackageResponseVersion = "esf/order/package-response/v2"

	// These are the durable V2 journal actions the coordinator records for a
	// package route and invitation. The CLI names the action; the coordinator
	// validates it.
	v2CLIClosureRoute = "closure_route"
	v2CLIClosureIssue = "closure_issue"
)

// orderCommandError carries the exit class of one work order failure. main
// maps it to the process status; every other command error keeps status 1.
type orderCommandError struct {
	code int
	err  error
}

func (e orderCommandError) Error() string { return e.err.Error() }
func (e orderCommandError) Unwrap() error { return e.err }

// orderExitCode reports the process status for one command error: 0 success,
// 2 refused (decode, signature, integrity), 3 stale or no usable anchor,
// 4 recorded closed outcome, 5 unavailable dependency, 1 otherwise.
func orderExitCode(err error) int {
	if err == nil {
		return orderExitOK
	}
	var classified orderCommandError
	if errors.As(err, &classified) {
		return classified.code
	}
	return orderExitFailure
}

func orderRefused(err error) error { return orderCommandError{code: orderExitRefused, err: err} }
func orderStale(err error) error   { return orderCommandError{code: orderExitStale, err: err} }
func orderClosed(err error) error  { return orderCommandError{code: orderExitClosed, err: err} }
func orderUnavailable(err error) error {
	return orderCommandError{code: orderExitUnavailable, err: err}
}

// v2PackageResponseFile is the gateway reply for one package invitation: the
// signed decision event plus the frozen human answer the challenge bound.
type v2PackageResponseFile struct {
	Version string                  `json:"version"`
	Event   chat.V2DecisionEvent    `json:"event"`
	Answer  factory.V2PackageAnswer `json:"answer"`
}

func newV2PackageCommand(path *string) *cobra.Command {
	pkg := &cobra.Command{
		Use: "package", Short: "Route and record V2 package review decisions",
		Long: `Route and record V2 package review decisions.

These commands operate directly on the local coordinator journal for
compatibility and administration. Production operator package actions use
"order gateway package route|status|accept|return|reject" through the local
gateway, which authenticates each local principal and signs the response.`,
	}
	pkg.AddCommand(&cobra.Command{
		Use: "route ORDER", Short: "Route the current candidate to its required review seats",
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			desk, cfg, err := openV2OrderDeskCLI(*path, true)
			if err != nil {
				return err
			}
			authority, err := v2CLIAuthority(cfg)
			if err != nil {
				return err
			}
			event, err := newV2CLIEvent(v2CLIClosureRoute, "operator", desk.Project())
			if err != nil {
				return orderUnavailable(err)
			}
			route, err := desk.V2RoutePackage(cmd.Context(), authority, args[0], event)
			if err != nil {
				return classifyV2PackageError(desk, args[0], err)
			}
			if err = json.NewEncoder(cmd.OutOrStdout()).Encode(route); err != nil {
				return err
			}
			if len(route.Blocked) != 0 {
				return orderRefused(errors.New("package review has routing blocks"))
			}
			return nil
		},
	})
	pkg.AddCommand(&cobra.Command{
		Use:   "issue ORDER ASSIGNMENT PERSON ANSWER",
		Short: "Issue a signed review invitation for an exact assignment and frozen answer",
		Args:  cobra.ExactArgs(4),
		RunE: func(cmd *cobra.Command, args []string) error {
			answer, err := readV2PackageAnswerFile(args[3])
			if err != nil {
				return err
			}
			desk, cfg, err := openV2OrderDeskCLI(*path, true)
			if err != nil {
				return err
			}
			authority, err := v2CLIAuthority(cfg)
			if err != nil {
				return err
			}
			event, err := newV2CLIEvent(v2CLIClosureIssue, args[2], desk.Project())
			if err != nil {
				return orderUnavailable(err)
			}
			challenge, receipt, err := desk.V2IssuePackage(cmd.Context(), authority, args[0], event, args[1], args[2], answer)
			if err != nil {
				return classifyV2PackageError(desk, args[0], err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				Challenge chat.V2DecisionChallenge `json:"challenge"`
				Receipt   factory.V2Receipt        `json:"receipt"`
			}{Challenge: challenge, Receipt: receipt})
		},
	})
	pkg.AddCommand(&cobra.Command{
		Use: "decide ORDER RESPONSE", Short: "Record one gateway-signed package decision",
		Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
			response, err := readV2PackageResponseFile(args[1])
			if err != nil {
				return err
			}
			binding := response.Event.Challenge.Binding
			if binding.OrderID != args[0] || binding.Purpose != chat.V2DecisionPackage {
				return orderRefused(errors.New("package decision does not bind this order and purpose"))
			}
			desk, cfg, err := openV2OrderDeskCLI(*path, true)
			if err != nil {
				return err
			}
			authority, err := v2CLIAuthority(cfg)
			if err != nil {
				return err
			}
			outcome, err := desk.V2Dispose(cmd.Context(), authority, args[0], factory.V2PackageResponse{
				Event: response.Event, Answer: response.Answer,
			})
			if err != nil {
				return classifyV2DisposeError(desk, binding, err)
			}
			if err = json.NewEncoder(cmd.OutOrStdout()).Encode(outcome); err != nil {
				return err
			}
			if outcome.Historical || (outcome.Outcome != "" && outcome.Receipt.EventID == "") {
				return orderClosed(errors.New("package decision was already recorded"))
			}
			return nil
		},
	})
	pkg.AddCommand(&cobra.Command{
		Use: "status ORDER", Short: "Report the current package outcome, pending roles and corrections",
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			desk, _, err := openV2OrderDeskCLI(*path, false)
			if err != nil {
				return err
			}
			status, err := desk.V2PackageStatusFor(args[0])
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return orderRefused(errors.New("unknown V2 order"))
				}
				return orderUnavailable(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(status)
		},
	})
	return pkg
}

func newV2ExportCommand(path *string) *cobra.Command {
	return &cobra.Command{
		Use: "export ORDER [DIGEST]", Short: "Write the current or historical V2 package export to stdout",
		Long: `Write one V2 candidate evidence bundle.

This local compatibility form reads the coordinator journal directly and does
not authenticate a human principal. Production operators export through the
local gateway: "order gateway export ORDER [DIGEST]". Verification remains
offline: "order v2 verify BUNDLE PUBLIC_KEYS" reads only the bundle and trusted
keys and never calls the gateway or coordinator.`,
		Args: cobra.RangeArgs(1, 2), RunE: func(cmd *cobra.Command, args []string) error {
			digest := ""
			if len(args) == 2 {
				if !v2CLIDigestPattern.MatchString(args[1]) {
					return orderRefused(errors.New("invalid candidate digest"))
				}
				digest = args[1]
			}
			desk, _, err := openV2OrderDeskCLI(*path, false)
			if err != nil {
				return err
			}
			bundle, err := desk.V2ExportEvidence(args[0], digest)
			if err != nil {
				return orderRefused(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(bundle)
		},
	}
}

func newV2VerifyCommand() *cobra.Command {
	var head, asOf string
	var generation uint64
	var requireCurrent bool
	verify := &cobra.Command{
		Use: "verify BUNDLE PUBLIC_KEYS", Short: "Verify a V2 export offline against trusted keys and an external head",
		Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
			if (head == "") != (generation == 0) {
				return orderRefused(errors.New("--head and --generation belong together"))
			}
			if requireCurrent && head == "" {
				return orderRefused(errors.New("--require-current needs an external head"))
			}
			var trusted time.Time
			if asOf != "" {
				parsed, err := time.Parse(time.RFC3339Nano, asOf)
				if err != nil {
					return orderRefused(errors.New("invalid --as-of timestamp"))
				}
				trusted = parsed.UTC()
			}
			if head != "" && trusted.IsZero() {
				return orderRefused(errors.New("an external head needs --as-of from a trusted clock"))
			}
			if head != "" && !v2CLIDigestPattern.MatchString(head) {
				return orderRefused(errors.New("invalid --head digest"))
			}
			keys, err := evidence.LoadPublicKeys(args[1])
			if err != nil {
				return orderRefused(errors.New("unreadable order public keys"))
			}
			raw, err := readOrderFile(args[0], 384<<20)
			if err != nil {
				return orderRefused(errors.New("unreadable V2 export"))
			}
			var bundle evidence.OrderV2Bundle
			if json.Unmarshal(raw, &bundle) != nil {
				return orderRefused(errors.New("invalid V2 order export"))
			}
			canonical, err := json.Marshal(bundle)
			if err != nil || !bytes.Equal(bytes.TrimSuffix(raw, []byte("\n")), canonical) {
				return orderRefused(errors.New("expected a canonical V2 order export"))
			}
			verdict, err := factory.VerifyV2OrderEvidence(bundle, factory.V2EvidenceTrust{
				PublicKeys: keys, AsOf: trusted, ActiveCandidate: head, ActiveGeneration: generation,
			})
			if encodeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(verdict); encodeErr != nil {
				return encodeErr
			}
			if err != nil {
				if errors.Is(err, evidence.ErrV2Freshness) {
					return orderStale(err)
				}
				return orderRefused(err)
			}
			if !verdict.Trusted || !verdict.Integrity {
				return orderRefused(errors.New("V2 order evidence verification failed"))
			}
			if requireCurrent && !verdict.Current {
				return orderStale(errors.New("V2 export is not the current candidate"))
			}
			switch verdict.Outcome {
			case evidence.OrderV2OutcomeReturned, evidence.OrderV2OutcomeRejected:
				return orderClosed(errors.New("V2 export records a closed non-acceptance"))
			case evidence.OrderV2OutcomeAccepted:
				if !verdict.Complete || !verdict.MachineReady {
					return orderRefused(errors.New("V2 acceptance evidence is incomplete or not ready"))
				}
			}
			return nil
		},
	}
	verify.Flags().StringVar(&head, "head", "", "independently trusted active candidate digest")
	verify.Flags().Uint64Var(&generation, "generation", 0, "generation of the trusted active candidate")
	verify.Flags().StringVar(&asOf, "as-of", "", "trusted checkpoint time as RFC 3339")
	verify.Flags().BoolVar(&requireCurrent, "require-current", false, "fail unless the trusted head is this candidate")
	return verify
}

func readV2PackageAnswerFile(path string) (factory.V2PackageAnswer, error) {
	var answer factory.V2PackageAnswer
	if err := readV2SignedFile(path, &answer); err != nil {
		return answer, orderRefused(errors.New("invalid V2 package answer file"))
	}
	if err := validateV2PackageAnswer(answer); err != nil {
		return answer, orderRefused(err)
	}
	return answer, nil
}

func readV2PackageResponseFile(path string) (v2PackageResponseFile, error) {
	var response v2PackageResponseFile
	if err := readV2SignedFile(path, &response); err != nil {
		return response, orderRefused(errors.New("invalid V2 package decision response"))
	}
	if response.Version != v2CLIPackageResponseVersion {
		return response, orderRefused(errors.New("unknown V2 package decision response version"))
	}
	if err := validateV2PackageAnswer(response.Answer); err != nil {
		return response, orderRefused(err)
	}
	if response.Event.Verdict != response.Answer.Verdict {
		return response, orderRefused(errors.New("package decision event and answer disagree"))
	}
	return response, nil
}

// validateV2PackageAnswer bounds and maps one gateway answer file. The
// coordinator still rechecks the exact manual IDs assigned to the reviewer.
func validateV2PackageAnswer(answer factory.V2PackageAnswer) error {
	if len(answer.Correction) > 4096 || len(answer.Reason) > 1024 || len(answer.Answers) > 64 {
		return errors.New("package answer exceeds its bounds")
	}
	switch answer.Verdict {
	case "accept":
		if answer.Criterion != "" || answer.Correction != "" || answer.Reason != "" {
			return errors.New("an acceptance carries no correction, criterion or rejection reason")
		}
		if len(answer.Answers) == 0 {
			return errors.New("an acceptance must answer the reviewer's assigned judgments")
		}
		for id, passed := range answer.Answers {
			if strings.TrimSpace(id) != id || id == "" || len(id) > 64 || !passed {
				return errors.New("acceptance judgments must all be positive bounded IDs")
			}
		}
	case "return":
		if !v2CLIAnswerToken(answer.Criterion) || strings.TrimSpace(answer.Correction) == "" {
			return errors.New("a return needs a failed obligation and a concrete correction")
		}
		if len(answer.Answers) != 0 || answer.Reason != "" {
			return errors.New("a return carries only its correction")
		}
	case "reject":
		if answer.Criterion != "" || answer.Correction != "" || len(answer.Answers) != 0 {
			return errors.New("a rejection carries no replacement conditions")
		}
	default:
		return errors.New("unknown package verdict")
	}
	return nil
}

func v2CLIAnswerToken(value string) bool {
	if value == "" || len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' || r == ':' || r == '@' || r == '#') {
			return false
		}
	}
	return true
}

func openV2OrderDeskCLI(path string, write bool) (*factory.V2Desk, factory.Config, error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, factory.Config{}, orderUnavailable(err)
	}
	desk, err := factory.OpenV2OrderDesk(cfg, write)
	if err != nil {
		return nil, cfg, orderUnavailable(err)
	}
	return desk, cfg, nil
}

func v2CLIAuthority(cfg factory.Config) (factory.OrderAuthority, error) {
	authority, err := orderPermissionReader(cfg)
	if err != nil {
		return nil, orderUnavailable(err)
	}
	return authority, nil
}

func newV2CLIEvent(action, principal, project string) (factory.V2Event, error) {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return factory.V2Event{}, err
	}
	event, err := factory.NewV2Event(action, principal, project, time.Now().UTC(), nil)
	if err != nil {
		return factory.V2Event{}, err
	}
	if err = event.WithEventID("cli-" + hex.EncodeToString(nonce[:])); err != nil {
		return factory.V2Event{}, err
	}
	return event, nil
}

// classifyV2PackageError maps a route or invitation failure to an exit class.
// The durable state is preferred over message text.
func classifyV2PackageError(desk *factory.V2Desk, order string, err error) error {
	if status, statusErr := desk.V2PackageStatusFor(order); statusErr == nil && status.Outcome != "" {
		return orderClosed(err)
	}
	if factory.IsV2DecisionStale(err) {
		return orderStale(err)
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "not awaiting"), strings.Contains(message, "no published candidate"),
		strings.Contains(message, "evidence is not recorded"), strings.Contains(message, "stale"),
		strings.Contains(message, "changed"), strings.Contains(message, "expired"):
		return orderStale(err)
	case strings.Contains(message, "unavailable"), strings.Contains(message, "disabled"):
		return orderUnavailable(err)
	default:
		return orderRefused(err)
	}
}

// classifyV2DisposeError maps a package decision failure to an exit class.
func classifyV2DisposeError(desk *factory.V2Desk, binding chat.V2DecisionBinding, err error) error {
	if order, _, loadErr := desk.Load(binding.OrderID); loadErr == nil {
		if order.Generation != binding.Generation {
			return orderStale(err)
		}
		switch order.Stage {
		case factory.V2StageAccepted, factory.V2StageReturned, factory.V2StageRejected:
			return orderClosed(err)
		}
	}
	if factory.IsV2DecisionStale(err) {
		return orderStale(err)
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "stale"), strings.Contains(message, "changed"), strings.Contains(message, "expired"):
		return orderStale(err)
	case strings.Contains(message, "unavailable"):
		return orderUnavailable(err)
	default:
		return orderRefused(err)
	}
}

func openV2Gateway(path string) (*factory.V2Gateway, error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, err
	}
	desk, err := factory.OpenV2OrderDesk(cfg, true)
	if err != nil {
		return nil, err
	}
	keys, err := factory.V2GatewayKeysFromPolicy(desk.Policy())
	if err != nil {
		return nil, err
	}
	return factory.NewV2Gateway(desk, keys)
}

func runV2Intake(cmd *cobra.Command, path, socket string, intake chat.OrderIntake) error {
	var (
		result factory.V2GatewayResult
		err    error
	)
	if socket != "" {
		switch intake.Purpose {
		case chat.OrderPurposeRequest:
			result, err = factory.SubmitV2Gateway(cmd.Context(), socket, intake)
		case chat.OrderPurposeContribute:
			result, err = factory.ContributeV2Gateway(cmd.Context(), socket, intake)
		default:
			return errors.New("unsupported intake purpose")
		}
	} else {
		gateway, openErr := openV2Gateway(path)
		if openErr != nil {
			return openErr
		}
		switch intake.Purpose {
		case chat.OrderPurposeRequest:
			result, err = gateway.Submit(intake)
		case chat.OrderPurposeContribute:
			result, err = gateway.Contribute(intake)
		default:
			return errors.New("unsupported intake purpose")
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
}

func runV2Inspect(cmd *cobra.Command, path, socket string, assertion chat.OrderReadAssertion) error {
	var (
		view factory.V2GatewayView
		err  error
	)
	if socket != "" {
		view, err = factory.InspectV2Gateway(cmd.Context(), socket, assertion)
	} else {
		gateway, openErr := openV2Gateway(path)
		if openErr != nil {
			return openErr
		}
		view, err = gateway.Inspect(assertion)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(cmd.OutOrStdout()).Encode(view)
}

// readV2SignedFile reads one canonical signed object. The signature covers the
// decoded fields; duplicate keys and unknown fields are refused first.
func readV2SignedFile(path string, value any) error {
	raw, err := secretfile.Read(path, chat.MaxOrderIntakeBytes)
	if err != nil {
		return err
	}
	data, err := evidence.Canonicalize(raw)
	if err != nil || len(data) == 0 || data[0] != '{' {
		return errors.New("expected a single signed V2 gateway object")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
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
