package main

// The evidence command group.
//
// `factory evidence verify` is the offline half of the signed change evidence
// bundle: an auditor who holds the bundle and the factory's public key can
// prove the document was signed by the factory and was not modified after
// signing, without contacting the factory, Temporal, CubeSandbox or any
// provider.
//
// Verification never reads a private key, never calls a network service and
// never prints bundle content beyond bounded identifiers. The private key is a
// factory-side file and is not part of this command's input at all.

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/mitkox/esf/internal/evidence"
)

// evidenceVerifyJSON is the machine-readable verdict.
type evidenceVerifyJSON struct {
	Verdict             string              `json:"verdict"`
	SchemaVersion       string              `json:"schema_version"`
	ChangeID            string              `json:"change_id"`
	Repository          string              `json:"repository"`
	FinalState          evidence.FinalState `json:"final_state"`
	BundleDigest        string              `json:"bundle_digest"`
	KeyID               string              `json:"key_id"`
	KeyRef              string              `json:"key_ref"`
	SignedAt            string              `json:"signed_at"`
	Approvals           int                 `json:"approvals"`
	CurrentApprovals    int                 `json:"current_approvals"`
	MergeCommit         string              `json:"merge_commit,omitempty"`
	DeployTarget        string              `json:"deploy_target,omitempty"`
	DeployEnvironment   string              `json:"deploy_environment,omitempty"`
	DeployedRevision    string              `json:"deployed_revision,omitempty"`
	RolledBack          bool                `json:"rolled_back"`
	Attachments         int                 `json:"attachments"`
	AttachmentsVerified int                 `json:"attachments_verified"`
	NonClaims           []string            `json:"non_claims"`
}

// newEvidenceCommand is the `factory evidence` command group.
func newEvidenceCommand(configPath *string) *cobra.Command {
	command := &cobra.Command{
		Use:   "evidence",
		Short: "Inspect and verify signed change evidence bundles",
		Long: `Verify the factory's signed change evidence bundle offline.

A bundle is the change-level record of one lifecycle outcome: identity, work
item, task and spec hashes, commits, deterministic gate and CI results, policy
digest, approvals, merge, deploy and rollback receipts, stage timestamps,
non-claims and attachment digests. Verification proves the document was signed
by the factory-held Ed25519 key and that no field was changed after signing.
It does not contact the factory or any provider.

The private signing key is never an input to this command and is never printed.`,
		SilenceUsage: true,
	}
	command.AddCommand(newEvidenceVerifyCommand(configPath))
	return command
}

// newEvidenceVerifyCommand builds `factory evidence verify`.
func newEvidenceVerifyCommand(configPath *string) *cobra.Command {
	var (
		publicKey   string
		attachments string
		asJSON      bool
	)
	_ = configPath // configured-key lookup is wired by the lifecycle deployment, not this package.

	command := &cobra.Command{
		Use:   "verify <bundle>",
		Short: "Verify a signed change evidence bundle offline",
		Long: `Verify one signed change evidence bundle offline.

--public-key accepts a PEM public-key file, an OpenSSH "ssh-ed25519 ..." line,
or - for stdin. It may contain several public keys: during key rotation the
operator retains the old public key, and the bundle records which key id signed
it. Without a key the command fails closed.

--attachments additionally recomputes every recorded attachment digest under a
directory. Without it the signed digests are verified but the files are not.

A modified field, attachment digest or signature fails verification and exits
non-zero. The command prints only the verdict and bounded identifiers; it never
prints key material or bundle content.`,
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(publicKey) == "" {
				return fmt.Errorf("no public key supplied: pass --public-key <path|-> with the factory's verification key")
			}
			result, err := evidence.VerifyFile(args[0], evidence.VerifyOptions{
				PublicKeyPath:  publicKey,
				AttachmentRoot: attachments,
			})
			if err != nil {
				// Redact again at the display boundary: a failed bundle was
				// written by someone else and its error text must not be able
				// to print a credential-shaped value.
				return fmt.Errorf("evidence verification failed for %s: %s", safeEvidencePath(args[0]), safeEvidenceText(err.Error()))
			}
			if asJSON {
				return printEvidenceJSON(cmd.OutOrStdout(), result)
			}
			printEvidenceVerdict(cmd.OutOrStdout(), args[0], result)
			return nil
		},
	}
	command.Flags().StringVar(&publicKey, "public-key", "", "PEM/OpenSSH public key file to verify with, or - for stdin (required)")
	command.Flags().StringVar(&attachments, "attachments", "", "directory holding the recorded attachments; when set their digests are recomputed")
	command.Flags().BoolVar(&asJSON, "json", false, "emit the verdict as JSON")
	return command
}

func printEvidenceVerdict(out io.Writer, path string, result evidence.VerifyResult) {
	fmt.Fprintln(out, "EVIDENCE VERIFIED")
	fmt.Fprintf(out, "Bundle:         %s\n", safeEvidencePath(path))
	fmt.Fprintf(out, "Schema:         %s\n", safeEvidenceText(result.SchemaVersion))
	fmt.Fprintf(out, "Change:         %s\n", safeEvidenceText(result.ChangeID))
	fmt.Fprintf(out, "Repository:     %s\n", safeEvidenceText(result.Repository))
	fmt.Fprintf(out, "Final state:    %s\n", safeEvidenceText(string(result.FinalState)))
	fmt.Fprintf(out, "Signed at:      %s\n", result.SignedAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(out, "Signing key:    %s (%s)\n", safeEvidenceText(result.KeyID), safeEvidenceText(result.KeyRef))
	fmt.Fprintf(out, "Bundle digest:  %s\n", safeEvidenceText(result.BundleDigest))
	fmt.Fprintf(out, "Approvals:      %d (%d current)\n", result.Approvals, result.CurrentApprovals)
	if result.MergeCommit != "" {
		fmt.Fprintf(out, "Merge commit:   %s\n", safeEvidenceText(result.MergeCommit))
	}
	if result.DeployTarget != "" {
		fmt.Fprintf(out, "Deploy:         %s/%s @ %s\n", safeEvidenceText(result.DeployTarget), safeEvidenceText(result.DeployEnvironment), safeEvidenceText(result.DeployedRevision))
	}
	if result.RolledBack {
		fmt.Fprintln(out, "Rollback:       restored the prior deployment")
	}
	if result.AttachmentsVerified > 0 {
		fmt.Fprintf(out, "Attachments:    %d recorded, %d verified\n", result.Attachments, result.AttachmentsVerified)
	} else {
		fmt.Fprintf(out, "Attachments:    %d recorded, contents not checked (pass --attachments <dir>)\n", result.Attachments)
	}
	for _, claim := range result.NonClaims {
		fmt.Fprintf(out, "Non-claim:      %s\n", safeEvidenceText(claim))
	}
	fmt.Fprintln(out, "VERDICT: VERIFIED")
}

func printEvidenceJSON(out io.Writer, result evidence.VerifyResult) error {
	payload := evidenceVerifyJSON{
		Verdict:             "VERIFIED",
		SchemaVersion:       safeEvidenceText(result.SchemaVersion),
		ChangeID:            safeEvidenceText(result.ChangeID),
		Repository:          safeEvidenceText(result.Repository),
		FinalState:          result.FinalState,
		BundleDigest:        safeEvidenceText(result.BundleDigest),
		KeyID:               safeEvidenceText(result.KeyID),
		KeyRef:              safeEvidenceText(result.KeyRef),
		SignedAt:            result.SignedAt.UTC().Format("2006-01-02T15:04:05Z"),
		Approvals:           result.Approvals,
		CurrentApprovals:    result.CurrentApprovals,
		MergeCommit:         safeEvidenceText(result.MergeCommit),
		DeployTarget:        safeEvidenceText(result.DeployTarget),
		DeployEnvironment:   safeEvidenceText(result.DeployEnvironment),
		DeployedRevision:    safeEvidenceText(result.DeployedRevision),
		RolledBack:          result.RolledBack,
		Attachments:         result.Attachments,
		AttachmentsVerified: result.AttachmentsVerified,
		NonClaims:           make([]string, 0, len(result.NonClaims)),
	}
	for _, claim := range result.NonClaims {
		payload.NonClaims = append(payload.NonClaims, safeEvidenceText(claim))
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(payload)
}

// safeEvidencePath makes a user-supplied path printable without letting
// control characters or a credential-shaped filename reach the terminal.
func safeEvidencePath(path string) string {
	if path == "-" {
		return "stdin"
	}
	return safeEvidenceText(path)
}

// safeEvidenceText redacts credential-shaped content and escapes control
// characters, so a value read from a bundle cannot rewrite the operator's
// terminal or leak a secret even if the bundle was produced elsewhere.
func safeEvidenceText(text string) string {
	redacted := evidence.RedactText(text)
	var builder strings.Builder
	for _, r := range redacted {
		if unicode.IsControl(r) {
			quoted := strconv.QuoteRune(r)
			builder.WriteString(quoted[1 : len(quoted)-1])
			continue
		}
		builder.WriteRune(r)
	}
	return builder.String()
}
