package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/operator"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/spf13/cobra"
)

// addOrderGatewayOperations attaches the local operator gateway service and
// browser-session bootstrap commands to the existing order command tree. The
// gateway config and keys stay with the gateway service; the CLI never reads a
// gateway private key or the console bearer.
func addOrderGatewayOperations(order *cobra.Command) {
	if order == nil {
		return
	}
	gateway := &cobra.Command{
		Use:   "gateway",
		Short: "Run the local operator gateway and issue browser sessions",
		Long: `Authenticate distinct local operators and serve signed read-only console access.

The local gateway runs without a Teams service or enterprise identity provider.
It maps kernel-attested local OS principals (distinct UIDs over a group-owned
private Unix socket) through an owner-only operator registry to policy people,
projects and read role classes, and holds the intake, decision and read signing
keys outside ESF. Browser sessions are per-operator, short-lived and bootstrapped
from one-time links issued to the authenticated local operator. Console reads
are proxied as GETs with fresh gateway-signed assertions bound to the exact
path, head, projection and subject.

The gateway's private command socket connection to the coordinator is
service-restricted; human operators connect only to the group-owned operator
socket.`,
	}
	gateway.AddCommand(newOrderGatewayServeCommand())
	gateway.AddCommand(newOrderGatewaySessionCommand())
	gateway.AddCommand(newOrderGatewayProofCommand())
	gateway.AddCommand(newOrderGatewaySubmitCommand())
	gateway.AddCommand(newOrderGatewayContributeCommand())
	gateway.AddCommand(newOrderGatewayInspectCommand())
	gateway.AddCommand(newOrderGatewayInboxCommand())
	gateway.AddCommand(newOrderGatewayAckCommand())
	gateway.AddCommand(newOrderGatewayPickupCommand())
	gateway.AddCommand(newOrderGatewayConfirmCommand())
	gateway.AddCommand(newOrderGatewayPackageCommand())
	gateway.AddCommand(newOrderGatewayFeedbackCommand())
	gateway.AddCommand(newOrderGatewayAskOwnerCommand())
	gateway.AddCommand(newOrderGatewayResolveCommand())
	gateway.AddCommand(newOrderGatewayExportCommand())
	gateway.AddCommand(newOrderGatewayTrialCommand())
	order.AddCommand(gateway)
}

func newOrderGatewayServeCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "serve CONFIG",
		Short: "Serve the local operator gateway from an owner-only config file",
		Long: `Serve the local operator gateway from an owner-only JSON config file.

Configuration, operator registry, console bearer, signing keys and optional TLS
material must be regular owner-only files. The operator socket directory must
be canonical and not world-accessible; the coordinator command socket directory
must be owner-only. A non-loopback browser listener requires TLS. The gateway
prints only its bound browser and operator socket addresses; it never prints a
key, bearer, bootstrap token or private byte.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := operator.LoadConfig(args[0])
			if err != nil {
				return orderRefused(err)
			}
			gateway, err := operator.NewGateway(cfg)
			if err != nil {
				return orderUnavailable(err)
			}
			err = gateway.ServeReady(cmd.Context(), func(browserAddress, socketPath string) {
				fmt.Fprintf(cmd.OutOrStdout(), "factory order gateway: browser %s\n", browserAddress)
				fmt.Fprintf(cmd.OutOrStdout(), "factory order gateway: operator socket %s\n", socketPath)
			})
			if err != nil {
				return orderUnavailable(err)
			}
			return nil
		},
	}
}

func newOrderGatewaySessionCommand() *cobra.Command {
	var socket, role string
	command := &cobra.Command{
		Use:   "session",
		Short: "Issue a one-time browser session link for the current local operator",
		Long: `Ask the local gateway for a one-time loopback browser session link.

The gateway derives your local principal from the kernel peer credentials of
this connection to the group-owned operator socket and maps it through its
owner-only registry. The printed link is single-use and short-lived; opening it
sets an HttpOnly browser session bound to your policy person, project and read
role class. The CLI reads no gateway key and no console bearer.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(socket) == "" {
				return orderRefused(errors.New("--socket is required for a local operator session"))
			}
			session, err := operator.RequestSession(cmd.Context(), socket, role)
			if err != nil {
				var refusal *operator.OperatorRefusalError
				if errors.As(err, &refusal) {
					return orderRefused(err)
				}
				return orderUnavailable(err)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), session.URL)
			return err
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&role, "role", "", "read role class (reader, contributor, reviewer or trial); default is the registry entry's first role")
	return command
}

func newOrderGatewayProofCommand() *cobra.Command {
	proof := &cobra.Command{
		Use:   "proof",
		Short: "Run the independent local proof service",
		Long: `Serve fail-closed proof acknowledgements from a separate local process.

The proof service holds the dedicated proof private key and a read-only view of
the V2 journal and audit roots. It independently rechecks the current order
subject, evidence digests, person, role and policy for every request and
returns either one allow signature or no signature. It never opens a writer
desk, never logs private request content and accepts only the coordinator's
same-user peer credentials on an owner-only Unix socket.`,
	}
	proof.AddCommand(newOrderGatewayProofServeCommand())
	return proof
}

func newOrderGatewayProofServeCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "serve CONFIG",
		Short: "Serve the local proof service from an owner-only config file",
		Long: `Serve the local proof service from an owner-only JSON config file.

The config names the project, owner-only policy and proof private key files,
the trusted order journal public key, the read-only V2 journal and audit roots
and an owner-only private socket. The policy must explicitly select the
dedicated proof key mode with a key distinct from the read key and matching the
proof key file. Missing, mismatched, legacy-read or malformed settings fail
before a listener opens. The command prints only its bound socket path; it
never prints a key or private byte.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := operator.LoadProofConfig(args[0])
			if err != nil {
				return orderRefused(err)
			}
			service, err := operator.NewProofService(cfg)
			if err != nil {
				return orderUnavailable(err)
			}
			err = service.ServeReady(cmd.Context(), func(socketPath string) {
				fmt.Fprintf(cmd.OutOrStdout(), "factory order gateway proof: socket %s\n", socketPath)
			})
			if err != nil {
				return orderUnavailable(err)
			}
			return nil
		},
	}
}

// ── U4 authenticated operator actions ───────────────────────────────────────
//
// Every subcommand below authenticates independently on the group-owned
// operator socket. The gateway derives the local principal from kernel peer
// credentials and its owner-only registry and signs the coordinator action;
// the CLI reads no gateway private key, console bearer or coordinator journal.

func gatewayActionClient(socket string) (*operator.Client, error) {
	if strings.TrimSpace(socket) == "" {
		return nil, orderRefused(errors.New("--socket is required for operator gateway actions"))
	}
	client, err := operator.NewClient(socket)
	if err != nil {
		return nil, orderRefused(err)
	}
	return client, nil
}

func classifyGatewayActionError(err error) error {
	if err == nil {
		return nil
	}
	var commandErr orderCommandError
	if errors.As(err, &commandErr) {
		return err
	}
	var refusal *operator.OperatorRefusalError
	if errors.As(err, &refusal) {
		switch refusal.Class {
		case "stale", "stale-revision", "stale-candidate", "expired",
			"challenge-expired", "authorization-expired", "binding-mismatch", "policy-changed":
			return orderStale(err)
		case "closed", "historical":
			return orderClosed(err)
		case "unavailable":
			return orderUnavailable(err)
		default:
			return orderRefused(err)
		}
	}
	return orderUnavailable(err)
}

func decodeGatewayJSON(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func readGatewayJSONFile(path string, value any, limit int64) error {
	raw, err := secretfile.Read(path, limit)
	if err != nil {
		return orderRefused(errors.New("unreadable owner-only action file"))
	}
	data, err := evidence.Canonicalize(raw)
	if err != nil {
		return orderRefused(errors.New("invalid action JSON file"))
	}
	if err = decodeGatewayJSON(data, value); err != nil {
		return orderRefused(errors.New("invalid action file fields"))
	}
	return nil
}

func readGatewayAnswerFile(path string) (*factory.V2DecisionAnswer, *factory.V2PackageAnswer, error) {
	raw, err := secretfile.Read(path, chat.MaxOrderIntakeBytes)
	if err != nil {
		return nil, nil, orderRefused(errors.New("unreadable owner-only answer file"))
	}
	data, err := evidence.Canonicalize(raw)
	if err != nil {
		return nil, nil, orderRefused(errors.New("invalid answer file"))
	}
	var probe struct {
		Verdict string `json:"verdict"`
	}
	if err = json.Unmarshal(data, &probe); err != nil {
		return nil, nil, orderRefused(errors.New("invalid answer file"))
	}
	switch probe.Verdict {
	case "accept", "return", "reject":
		var answer factory.V2PackageAnswer
		if err = decodeGatewayJSON(data, &answer); err != nil {
			return nil, nil, orderRefused(errors.New("invalid package answer fields"))
		}
		if err = validateV2PackageAnswer(answer); err != nil {
			return nil, nil, orderRefused(err)
		}
		return nil, &answer, nil
	case "authorize", "revise", "decline", "approve", "correct", "uphold", "change":
		var answer factory.V2DecisionAnswer
		if err = decodeGatewayJSON(data, &answer); err != nil {
			return nil, nil, orderRefused(errors.New("invalid decision answer fields"))
		}
		if answer.Verdict != probe.Verdict {
			return nil, nil, orderRefused(errors.New("decision answer verdict is inconsistent"))
		}
		return &answer, nil, nil
	default:
		return nil, nil, orderRefused(errors.New("answer needs an explicit supported verdict"))
	}
}

func newOrderGatewaySubmitCommand() *cobra.Command {
	var socket, requestID string
	command := &cobra.Command{
		Use:   "submit TEXT",
		Short: "Submit one ordinary-language V2 request through the local gateway",
		Long: `Submit one ordinary-language feature request through the local gateway.

The gateway authenticates your local principal from the private operator socket
peer credentials, signs the intake envelope with its intake key and forwards it
to the coordinator. Reusing --request-id with identical content returns the
recorded order; changed content under the same request ID is refused. This CLI
never reads a gateway key or console bearer.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[0]) == "" {
				return orderRefused(errors.New("request text is required"))
			}
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			result, err := client.Submit(cmd.Context(), args[0], requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&requestID, "request-id", "", "stable request identity for idempotent replay")
	return command
}

func newOrderGatewayContributeCommand() *cobra.Command {
	var socket, requestID, parent, candidateDigest string
	var revision, generation uint64
	command := &cobra.Command{
		Use:   "contribute ORDER TEXT",
		Short: "Add one signed contribution against an order revision",
		Long: `Add one contribution to an existing V2 order through the local gateway.

The gateway derives the author from your authenticated local principal and
signs a contribution envelope bound to the order, the revision you saw and any
parent or candidate reference. Reusing --request-id with identical content
returns the recorded outcome; changed content is refused.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[1]) == "" {
				return orderRefused(errors.New("contribution text is required"))
			}
			if candidateDigest != "" && !v2CLIDigestPattern.MatchString(candidateDigest) {
				return orderRefused(errors.New("invalid candidate digest"))
			}
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			result, err := client.Contribute(cmd.Context(), args[0], args[1], requestID, revision, parent, candidateDigest, generation)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&requestID, "request-id", "", "stable contribution identity for idempotent replay")
	command.Flags().Uint64Var(&revision, "revision", 0, "order revision the author saw")
	command.Flags().StringVar(&parent, "parent", "", "parent contribution request ID")
	command.Flags().StringVar(&candidateDigest, "candidate-digest", "", "displayed candidate digest")
	command.Flags().Uint64Var(&generation, "generation", 0, "displayed candidate generation")
	return command
}

func newOrderGatewayInspectCommand() *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use:   "inspect ORDER",
		Short: "Inspect one V2 order through the authenticated local gateway",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			view, err := client.Inspect(cmd.Context(), args[0])
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(view)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	return command
}

func newOrderGatewayInboxCommand() *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use:   "inbox ORDER",
		Short: "List pending decision deliveries for the authenticated operator",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			inbox, err := client.Inbox(cmd.Context(), args[0])
			if err != nil {
				return classifyGatewayActionError(err)
			}
			if inbox == nil {
				inbox = []factory.V2Delivery{}
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(inbox)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	return command
}

func newOrderGatewayAckCommand() *cobra.Command {
	var socket, requestID string
	command := &cobra.Command{
		Use:   "ack ORDER DELIVERY",
		Short: "Durably acknowledge one decision delivery",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			delivery, receipt, err := client.AckWithRequest(cmd.Context(), args[0], args[1], requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				Delivery factory.V2Delivery `json:"delivery"`
				Receipt  factory.V2Receipt  `json:"receipt"`
			}{delivery, receipt})
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&requestID, "request-id", "", "stable acknowledgement identity for idempotent replay")
	return command
}

func newOrderGatewayPickupCommand() *cobra.Command {
	var socket, requestID string
	command := &cobra.Command{
		Use:   "pickup ORDER ASSIGNMENT ANSWER",
		Short: "Pick up one assignment and show its exact subject, consequences and challenge",
		Long: `Ask the coordinator for a fresh factory-signed challenge on one eligible
assignment with the frozen answer from ANSWER.

The printed JSON contains the exact presentation (request, alternatives,
consequences and recommendation), the assignment, delivery and challenge. No
vote or disposition is recorded until a separate explicit confirmation. Save the
output and pass it to "order gateway confirm ORDER PICKUP --confirm-verdict
VERDICT".`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			decision, pkg, err := readGatewayAnswerFile(args[2])
			if err != nil {
				return err
			}
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			pickup, err := client.Pickup(cmd.Context(), args[0], args[1], decision, pkg, requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(pickup)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&requestID, "request-id", "", "stable pickup identity for idempotent replay")
	return command
}

func newOrderGatewayConfirmCommand() *cobra.Command {
	var socket, confirmVerdict string
	command := &cobra.Command{
		Use:   "confirm ORDER PICKUP --confirm-verdict VERDICT",
		Short: "Explicitly confirm a frozen answer against its factory-signed challenge",
		Long: `Confirm the frozen answer shown by pickup and record it exactly once.

--confirm-verdict is required and must equal the answer verdict: no verdict is
preselected or defaulted. The gateway signs the response with its decision key;
the coordinator rechecks the current local principal, role, permission, proof
access, policy, subject and generation before counting one vote or disposition.
A duplicate confirmation of the same signed response returns the recorded
outcome without a second vote.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(confirmVerdict) == "" {
				return orderRefused(errors.New("--confirm-verdict is required; no verdict is preselected"))
			}
			var pickup factory.V2GatewayPickupResult
			if err := readGatewayJSONFile(args[1], &pickup, 4<<20); err != nil {
				return err
			}
			if pickup.Order != "" && pickup.Order != args[0] {
				return orderRefused(errors.New("pickup file binds another order"))
			}
			challenge := pickup.Challenge
			var decision *factory.V2DecisionAnswer
			var pkg *factory.V2PackageAnswer
			switch challenge.Binding.Purpose {
			case chat.V2DecisionPackage:
				if pickup.Package == nil || pickup.Decision != nil {
					return orderRefused(errors.New("pickup file has no package answer"))
				}
				answer := *pickup.Package
				if answer.Verdict != confirmVerdict {
					return orderRefused(errors.New("explicit confirmation verdict does not match the frozen package answer"))
				}
				pkg = &answer
			default:
				if pickup.Decision == nil || pickup.Package != nil {
					return orderRefused(errors.New("pickup file has no decision answer"))
				}
				answer := *pickup.Decision
				if answer.Verdict != confirmVerdict {
					return orderRefused(errors.New("explicit confirmation verdict does not match the frozen decision answer"))
				}
				decision = &answer
			}
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			confirmation, err := client.Confirm(cmd.Context(), args[0], challenge, decision, pkg, confirmVerdict)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			if err = json.NewEncoder(cmd.OutOrStdout()).Encode(confirmation); err != nil {
				return err
			}
			return gatewayConfirmationExit(confirmation)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&confirmVerdict, "confirm-verdict", "", "explicit answer verdict (required; never preselected)")
	return command
}

func gatewayConfirmationExit(confirmation factory.V2GatewayConfirmation) error {
	if confirmation.Package != nil {
		if confirmation.Package.Historical || (confirmation.Package.Outcome != "" && confirmation.Package.Receipt.EventID == "") {
			return orderClosed(errors.New("package decision was already recorded"))
		}
	}
	return nil
}

func newOrderGatewayPackageCommand() *cobra.Command {
	pkg := &cobra.Command{
		Use:   "package",
		Short: "Route, inspect and explicitly confirm V2 package review actions",
		Long: `Authenticated V2 package review actions through the local gateway.

route and status are operator reads/writes authenticated as your local
principal. accept, return and reject pick up a fresh factory-signed challenge
for the exact candidate and assignment, show the exact presentation and require
an explicit matching --confirm VERDICT on the answer file; no verdict is
preselected. Acceptance gates (distinct-person quorum, required trial receipts,
machine checks and unresolved corrections or holds) are enforced by the
coordinator.`,
	}
	pkg.AddCommand(newOrderGatewayPackageRouteCommand())
	pkg.AddCommand(newOrderGatewayPackageStatusCommand())
	for _, verdict := range []string{"accept", "return", "reject"} {
		pkg.AddCommand(newOrderGatewayPackageDecisionCommand(verdict))
	}
	return pkg
}

func newOrderGatewayPackageRouteCommand() *cobra.Command {
	var socket, requestID string
	command := &cobra.Command{
		Use:   "route ORDER",
		Short: "Route the current candidate to its required review seats",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			route, err := client.PackageRoute(cmd.Context(), args[0], requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			if err = json.NewEncoder(cmd.OutOrStdout()).Encode(route); err != nil {
				return err
			}
			if len(route.Blocked) != 0 {
				return orderRefused(errors.New("package review has routing blocks"))
			}
			return nil
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&requestID, "request-id", "", "stable route identity")
	return command
}

func newOrderGatewayPackageStatusCommand() *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use:   "status ORDER",
		Short: "Report current package obligations, outcomes and corrections",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			status, err := client.PackageStatus(cmd.Context(), args[0])
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(status)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	return command
}

func newOrderGatewayPackageDecisionCommand(verdict string) *cobra.Command {
	var socket, confirmVerdict, requestID string
	command := &cobra.Command{
		Use:   verdict + " ORDER ASSIGNMENT ANSWER --confirm " + verdict,
		Short: "Pick up and explicitly confirm a package " + verdict + " disposition",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			if confirmVerdict == "" || confirmVerdict != verdict {
				return orderRefused(errors.New("explicit --confirm " + verdict + " is required; no verdict is preselected"))
			}
			decision, pkg, err := readGatewayAnswerFile(args[2])
			if err != nil {
				return err
			}
			if pkg == nil || decision != nil || pkg.Verdict != verdict || pkg.Verdict != confirmVerdict {
				return orderRefused(errors.New("package answer does not match the explicit " + verdict + " confirmation"))
			}
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			pickup, err := client.Pickup(cmd.Context(), args[0], args[1], nil, pkg, requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			confirmation, err := client.Confirm(cmd.Context(), args[0], pickup.Challenge, nil, pkg, confirmVerdict)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			output := struct {
				Order        string                         `json:"order"`
				Assignment   string                         `json:"assignment"`
				Presentation factory.V2DecisionPresentation `json:"presentation"`
				Challenge    chat.V2DecisionChallenge       `json:"challenge"`
				Delivery     factory.V2Delivery             `json:"delivery"`
				Confirmed    bool                           `json:"confirmed"`
				Confirmation factory.V2GatewayConfirmation  `json:"confirmation"`
			}{
				Order: args[0], Assignment: args[1], Presentation: pickup.Presentation,
				Challenge: pickup.Challenge, Delivery: pickup.Delivery, Confirmed: true,
				Confirmation: confirmation,
			}
			if err = json.NewEncoder(cmd.OutOrStdout()).Encode(output); err != nil {
				return err
			}
			return gatewayConfirmationExit(confirmation)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&confirmVerdict, "confirm", "", "explicit confirmation verdict (required; must be "+verdict+")")
	command.Flags().StringVar(&requestID, "request-id", "", "stable pickup identity")
	return command
}

func newOrderGatewayFeedbackCommand() *cobra.Command {
	var socket, requestID string
	command := &cobra.Command{
		Use:   "feedback ORDER CLAIM [ADVICE]",
		Short: "Submit one owner-readable feedback claim through the gateway",
		Long: `Submit one bounded feedback claim over attributed order contributions.

CLAIM is an owner-only JSON V2FeedbackClaim; optional ADVICE supplies a
recommendation, consequence, recipient or affected team. Unknown or unmapped
input is refused or held with a visible outcome, never silently dropped.`,
		Args: cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			var claim factory.V2FeedbackClaim
			if err := readGatewayJSONFile(args[1], &claim, 1<<20); err != nil {
				return err
			}
			var advice *factory.V2FeedbackAdvice
			if len(args) == 3 {
				var parsed factory.V2FeedbackAdvice
				if err := readGatewayJSONFile(args[2], &parsed, 1<<20); err != nil {
					return err
				}
				advice = &parsed
			}
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			outcome, err := client.Feedback(cmd.Context(), args[0], claim, advice, requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(outcome)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&requestID, "request-id", "", "stable feedback report identity")
	return command
}

func newOrderGatewayAskOwnerCommand() *cobra.Command {
	var socket, requestID string
	command := &cobra.Command{
		Use:   "ask-owner ORDER REPORT",
		Short: "Route one competing-interpretation report to its mapped owner",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			route, err := client.AskOwner(cmd.Context(), args[0], args[1], requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(route)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&requestID, "request-id", "", "stable owner-ask identity")
	return command
}

func newOrderGatewayResolveCommand() *cobra.Command {
	var socket, verdict, reason, requestID string
	command := &cobra.Command{
		Use:   "resolve ORDER REPORT --verdict uphold|change",
		Short: "Record a mapped owner's durable feedback resolution",
		Long: `Record the mapped owner's resolution of one feedback report.

--verdict is required and must be uphold or change; no verdict is preselected.
The gateway authenticates your local principal; the coordinator verifies you
are the report's mapped owner under the current policy and records only a valid
transition.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if verdict != "uphold" && verdict != "change" {
				return orderRefused(errors.New("--verdict uphold|change is required"))
			}
			resolution := factory.V2FeedbackResolution{Report: args[1], Verdict: verdict, Reason: reason}
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			outcome, err := client.Resolve(cmd.Context(), args[0], resolution, requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(outcome)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&verdict, "verdict", "", "owner resolution: uphold or change (required)")
	command.Flags().StringVar(&reason, "reason", "", "bounded reason for the owner resolution")
	command.Flags().StringVar(&requestID, "request-id", "", "stable resolution identity")
	return command
}

func newOrderGatewayExportCommand() *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use:   "export ORDER [DIGEST]",
		Short: "Export one authenticated V2 candidate evidence bundle",
		Long: `Export the current or named candidate evidence bundle through the gateway.

Verification stays offline: "order v2 verify BUNDLE PUBLIC_KEYS" reads only the
written bundle and independently trusted keys and never calls the gateway or
coordinator.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			digest := ""
			if len(args) == 2 {
				if !v2CLIDigestPattern.MatchString(args[1]) {
					return orderRefused(errors.New("invalid candidate digest"))
				}
				digest = args[1]
			}
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			bundle, err := client.Export(cmd.Context(), args[0], digest)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(bundle)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	return command
}

func newOrderGatewayTrialCommand() *cobra.Command {
	trial := &cobra.Command{
		Use:   "trial",
		Short: "Obtain and end reviewer-bound trial sessions and run the lab relay",
		Long: `Reviewer trial operations through the local operator gateway.

"trial begin" authenticates the local reviewer principal, asks the coordinator
to reserve a bounded trial session for the exact order, assignment and current
candidate, and prints the reviewer-bound viewer URL, signed grant and viewer
assertion. "trial end" politely ends the session owned by the authenticated
reviewer. "trial relay CONFIG" runs the lab trial relay service that serves
allowlisted TLS guest/viewer channels and calls the coordinator Check/control
RPC. The CLI reads no gateway private key, journal key or coordinator secret.`,
	}
	trial.AddCommand(newOrderGatewayTrialBeginCommand())
	trial.AddCommand(newOrderGatewayTrialEndCommand())
	trial.AddCommand(newOrderGatewayTrialRelayCommand())
	return trial
}

func newOrderGatewayTrialBeginCommand() *cobra.Command {
	var socket, assignment, candidate, requestID string
	command := &cobra.Command{
		Use:   "begin ORDER",
		Short: "Prepare one reviewer-bound trial session and viewer URL",
		Long: `Ask the local gateway for a reviewer-bound trial session.

The gateway authenticates your local OS principal, forwards a signed trial
begin action to the coordinator's private trial socket, and prints the viewer
URL plus the coordinator-signed grant and short-lived viewer assertion. Only an
eligible assigned reviewer receives a session for the current sealed candidate;
wrong principal, withdrawn role, missing assignment, wrong candidate, expired
or replayed requests are refused.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			result, err := client.TrialBegin(cmd.Context(), args[0], assignment, candidate, requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&assignment, "assignment", "", "trial assignment id the reviewer is assigned to")
	command.Flags().StringVar(&candidate, "candidate", "", "optional exact current candidate digest")
	command.Flags().StringVar(&requestID, "request-id", "", "stable request identity for idempotent replay")
	return command
}

func newOrderGatewayTrialEndCommand() *cobra.Command {
	var socket, session, requestID string
	command := &cobra.Command{
		Use:   "end ORDER",
		Short: "End one trial session owned by the authenticated reviewer",
		Long: `Politely end one reviewer-bound trial session through the gateway.

The gateway signs an end action for the authenticated reviewer and the exact
session. A different principal or session is refused. The relay refuses new
frames immediately; the verification worker tears down the disposable guest
and the coordinator seals a trial receipt only after confirmed cleanup and
signed usage settlement.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := gatewayActionClient(socket)
			if err != nil {
				return err
			}
			result, err := client.TrialEnd(cmd.Context(), args[0], session, requestID)
			if err != nil {
				return classifyGatewayActionError(err)
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	command.Flags().StringVar(&socket, "socket", "", "group-owned local operator gateway Unix socket")
	command.Flags().StringVar(&session, "session", "", "trial session id to end")
	command.Flags().StringVar(&requestID, "request-id", "", "stable request identity for idempotent replay")
	return command
}

func newOrderGatewayTrialRelayCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "relay CONFIG",
		Short: "Run the lab trial relay from an owner-only config file",
		Long: `Run the local trial relay service from an owner-only JSON config file.

The relay serves allowlisted guest and reviewer viewer channels, requires TLS
for every non-loopback listener, verifies coordinator-signed control frames and
calls the coordinator's private Check/control RPC at authorization, attachment,
renewal and every forwarded frame. It reads no journal and holds no gateway
key. Missing, loose, plaintext-remote or malformed configuration fails before
any listener opens.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := operator.LoadRelayConfig(args[0])
			if err != nil {
				return orderRefused(err)
			}
			service, err := operator.NewRelayService(cfg)
			if err != nil {
				return orderUnavailable(err)
			}
			err = service.ServeReady(cmd.Context(), func(address string) {
				fmt.Fprintf(cmd.OutOrStdout(), "factory order gateway trial relay: %s\n", address)
			})
			if err != nil {
				return orderUnavailable(err)
			}
			return nil
		},
	}
}
