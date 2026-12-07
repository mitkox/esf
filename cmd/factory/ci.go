package main

// The CI ingress command.
//
// `factory ci ingest` accepts one signed provider CI result and stores it as
// lifecycle evidence. It is the caller the lifecycle's CI wait expects: without
// it every CI-enabled lifecycle ends in NEEDS_HUMAN because no authenticated
// result ever exists for the current head.
//
// The command does not trust its own input. The signed result is checked by the
// configured CI ingester (provider, expected repository, expected head,
// expected check context, HMAC signing key and bounded clock skew) and only a
// result that passes every check is persisted. Identical duplicates converge on
// the stored record; a conflicting conclusion for the same run is refused.
//
// The command prints the record key and status only. It never prints the
// signing key or any credential.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
)

// CI ingress input bounds. A signed result is a short operator/CI record, not a
// document.
const (
	maxCIResultBytes = 1 << 20
)

// ciIngestOptions is the untrusted input of one ingestion. Either a signed
// result file/stdin or the individual signed-result flags are used, never both.
type ciIngestOptions struct {
	ChangeID   string
	ResultFile string

	Provider     string
	Repository   string
	RunID        string
	Commit       string
	CheckContext string
	Conclusion   string
	Actor        string
	ActorKind    string
	ObservedAt   string
	Signature    string

	JSON bool
}

// newCICommand is the `factory ci` command group.
func newCICommand(configPath *string) *cobra.Command {
	command := &cobra.Command{
		Use:   "ci",
		Short: "Ingest authenticated CI results for a lifecycle change",
		Long: `Accept authenticated provider CI results.

A CI result is accepted only when it is signed with the operator-configured
[forge.ci] signing key and names the current review target of one lifecycle
change: its repository, the captured head, and the configured required check
context. Results that are unsigned, unattributable, stale, future-dated, from
another provider, repository or check context, or that conflict with an already
stored result are refused and never stored.

The command prints the record key and status only. It never prints the signing
key or any credential. The lifecycle stays disabled unless [lifecycle]
enabled = true.`,
		SilenceUsage: true,
	}
	command.AddCommand(newCIIngestCommand(configPath))
	return command
}

// newCIIngestCommand builds `factory ci ingest`.
func newCIIngestCommand(configPath *string) *cobra.Command {
	var opts ciIngestOptions

	command := &cobra.Command{
		Use:   "ingest",
		Short: "Accept one signed CI result bound to a lifecycle change",
		Long: `Accept one signed CI result for a lifecycle change.

The signed result names the provider, run, repository, commit, check context,
conclusion, reporting actor, observation time and HMAC signature. Supply it
either as a JSON document (--result-file, with - for stdin) or as the
individual flags.

The expected review target is never taken from the payload: the change's
durable record, captured triage record and published review surface supply the
repository, head and artifact, and [forge.ci].check_context supplies the
required check. A result for another revision is stale; a different result for
the same run, commit and check is a conflict; an identical replay converges.

This command never carries a merge or deploy authority and prints no secret.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(*configPath)
			if err != nil {
				return err
			}
			if _, err := runCIIngest(cmd.Context(), cfg, opts, cmd.OutOrStdout()); err != nil {
				return err
			}
			return nil
		},
	}

	command.Flags().StringVar(&opts.ChangeID, "change", "", "lifecycle change id the result is bound to (required)")
	command.Flags().StringVar(&opts.ResultFile, "result-file", "", "signed result JSON document, or - for stdin")
	command.Flags().StringVar(&opts.Provider, "provider", "", "CI provider key (defaults to [forge.ci].provider)")
	command.Flags().StringVar(&opts.Repository, "repository", "", "provider owner/name the result names (defaults to the change repository)")
	command.Flags().StringVar(&opts.RunID, "run-id", "", "provider run identifier")
	command.Flags().StringVar(&opts.Commit, "commit", "", "40-64 character commit the result names")
	command.Flags().StringVar(&opts.CheckContext, "check-context", "", "check context the result names (defaults to [forge.ci].check_context)")
	command.Flags().StringVar(&opts.Conclusion, "conclusion", "", "check conclusion (success, failure, cancelled, timed_out, skipped, neutral, action_required)")
	command.Flags().StringVar(&opts.Actor, "actor", "", "provider-attributed reporting identity")
	command.Flags().StringVar(&opts.ActorKind, "actor-kind", "", "optional provider account kind of the reporting identity")
	command.Flags().StringVar(&opts.ObservedAt, "observed-at", "", "RFC3339 check completion time reported by the provider (normalized to UTC)")
	command.Flags().StringVar(&opts.Signature, "signature", "", "HMAC-SHA256 signature over the canonical result")
	command.Flags().BoolVar(&opts.JSON, "json", false, "emit the stored record key and status as JSON")
	return command
}

// runCIIngest validates, authenticates and stores one CI result. It is the
// testable command body: the caller supplies configuration and the untrusted
// input, and the command prints only the accepted record key and status.
func runCIIngest(ctx context.Context, cfg factory.Config, opts ciIngestOptions, out io.Writer) (forge.CIResultRecord, error) {
	if !cfg.Lifecycle.Enabled {
		return forge.CIResultRecord{}, fmt.Errorf("CI ingestion requires the lifecycle: %w", factory.ErrLifecycleDisabled)
	}
	if !cfg.ForgeConnector.CI.Enabled {
		return forge.CIResultRecord{}, errors.New("CI ingestion is disabled ([forge.ci] enabled = false)")
	}
	if err := cfg.Validate(); err != nil {
		return forge.CIResultRecord{}, err
	}
	changeID := strings.TrimSpace(opts.ChangeID)
	if changeID == "" {
		return forge.CIResultRecord{}, errors.New("--change is required: a CI result is bound to one lifecycle change")
	}
	artifactRoot, err := filepath.Abs(strings.TrimSpace(cfg.Storage.DataDir))
	if err != nil {
		return forge.CIResultRecord{}, fmt.Errorf("resolve artifact root: %w", err)
	}
	binding, err := factory.LoadLifecycleIngressBinding(artifactRoot, changeID)
	if err != nil {
		return forge.CIResultRecord{}, err
	}
	if !binding.Published {
		// A CI result is evidence for the published pull-request head. Before
		// publication the reviewed head does not exist on the provider yet, so
		// there is nothing an authenticated result could be bound to.
		return forge.CIResultRecord{}, errors.New("the change has no published review surface: a CI result binds to the published review head")
	}
	signed, err := opts.signedResult(cfg, binding)
	if err != nil {
		return forge.CIResultRecord{}, err
	}
	checkContext := strings.TrimSpace(cfg.ForgeConnector.CI.CheckContext)
	ingester, err := forge.NewCIIngester(ciIngesterConfig(cfg, artifactRoot))
	if err != nil {
		return forge.CIResultRecord{}, err
	}
	record, err := ingester.Ingest(ctx, binding.CIExpectation(checkContext), signed)
	if err != nil {
		// The ingester's error names the refusal class and never a secret.
		return forge.CIResultRecord{}, fmt.Errorf("CI result refused: %w", err)
	}
	if err := printCIIngestResult(out, record, opts.JSON); err != nil {
		return forge.CIResultRecord{}, err
	}
	return record, nil
}

// ciIngesterConfig copies the configured ingester settings and pins the artifact
// root the runtime uses. The signing key path is configuration; its value is
// only ever read by the ingester.
func ciIngesterConfig(cfg factory.Config, artifactRoot string) forge.CIConfig {
	ciConfig := cfg.ForgeConnector.CI.CIConfig
	ciConfig.ArtifactRoot = artifactRoot
	return ciConfig
}

// signedResult builds the signed result from exactly one of the two inputs.
func (o ciIngestOptions) signedResult(cfg factory.Config, binding factory.LifecycleIngressBinding) (forge.SignedCIResult, error) {
	if file := strings.TrimSpace(o.ResultFile); file != "" {
		if o.hasResultFlags() {
			return forge.SignedCIResult{}, errors.New("use either --result-file or the individual result flags, not both")
		}
		data, err := readIngressInput(file, maxCIResultBytes)
		if err != nil {
			return forge.SignedCIResult{}, err
		}
		return decodeSignedCIResult(data)
	}
	if strings.TrimSpace(o.Signature) == "" {
		return forge.SignedCIResult{}, errors.New("a signed result is required: use --result-file or the individual result flags including --signature")
	}
	var observedAt time.Time
	if raw := strings.TrimSpace(o.ObservedAt); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return forge.SignedCIResult{}, errors.New("--observed-at must be an RFC3339 timestamp")
		}
		observedAt = parsed.UTC()
	}
	provider := strings.TrimSpace(o.Provider)
	if provider == "" {
		provider = strings.TrimSpace(cfg.ForgeConnector.CI.Provider)
	}
	repository := strings.TrimSpace(o.Repository)
	if repository == "" {
		repository = strings.TrimSpace(binding.Repository)
	}
	checkContext := strings.TrimSpace(o.CheckContext)
	if checkContext == "" {
		checkContext = strings.TrimSpace(cfg.ForgeConnector.CI.CheckContext)
	}
	return forge.SignedCIResult{
		Result: forge.CIResult{
			Provider:     provider,
			Repository:   repository,
			RunID:        strings.TrimSpace(o.RunID),
			Commit:       strings.TrimSpace(o.Commit),
			CheckContext: checkContext,
			Conclusion:   forge.CIConclusion(strings.TrimSpace(o.Conclusion)),
			Actor:        strings.TrimSpace(o.Actor),
			ActorKind:    strings.TrimSpace(o.ActorKind),
			ObservedAt:   observedAt,
		},
		Signature: strings.TrimSpace(o.Signature),
	}, nil
}

// hasResultFlags reports whether any individual signed-result flag was set.
func (o ciIngestOptions) hasResultFlags() bool {
	for _, value := range []string{
		o.Provider, o.Repository, o.RunID, o.Commit, o.CheckContext,
		o.Conclusion, o.Actor, o.ActorKind, o.ObservedAt, o.Signature,
	} {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

// ciFlatSignedResult is the flat JSON shape an operator may paste: the result
// fields and the signature at the top level. The canonical nested shape
// ({"result": {...}, "signature": "..."}) is accepted too.
type ciFlatSignedResult struct {
	forge.CIResult
	Signature string `json:"signature"`
}

// decodeSignedCIResult decodes either the canonical SignedCIResult document or
// the flat operator form. Both are decoded strictly so a misspelled field is a
// refusal rather than a silently ignored signature input.
func decodeSignedCIResult(data []byte) (forge.SignedCIResult, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return forge.SignedCIResult{}, errors.New("--result-file is not a valid JSON object")
	}
	if _, nested := probe["result"]; nested {
		var signed forge.SignedCIResult
		if err := decodeStrictJSON(data, &signed); err != nil {
			return forge.SignedCIResult{}, fmt.Errorf("decode signed CI result: %w", err)
		}
		return signed, nil
	}
	var flat ciFlatSignedResult
	if err := decodeStrictJSON(data, &flat); err != nil {
		return forge.SignedCIResult{}, fmt.Errorf("decode signed CI result: %w", err)
	}
	return forge.SignedCIResult{Result: flat.CIResult, Signature: flat.Signature}, nil
}

// ciIngestView is the safe JSON projection printed by the command. It contains
// the record key and status only.
type ciIngestView struct {
	Status       string    `json:"status"`
	Provider     string    `json:"provider"`
	RunID        string    `json:"run_id"`
	Commit       string    `json:"commit"`
	CheckContext string    `json:"check_context"`
	Conclusion   string    `json:"conclusion"`
	Digest       string    `json:"result_digest"`
	IngestedAt   time.Time `json:"ingested_at"`
}

// printCIIngestResult writes the stored record key and status. It never prints a
// credential or signing key.
func printCIIngestResult(out io.Writer, record forge.CIResultRecord, asJSON bool) error {
	status := "accepted"
	if record.Duplicate {
		status = "duplicate (converged on the stored result)"
	}
	view := ciIngestView{
		Status:       status,
		Provider:     record.Result.Provider,
		RunID:        record.Result.RunID,
		Commit:       record.Result.Commit,
		CheckContext: record.Result.CheckContext,
		Conclusion:   string(record.Result.Conclusion),
		Digest:       record.ResultDigest,
		IngestedAt:   record.IngestedAt.UTC(),
	}
	if asJSON {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(view)
	}
	fmt.Fprintf(out, "CI result:   %s\n", status)
	fmt.Fprintf(out, "Provider:    %s\n", view.Provider)
	fmt.Fprintf(out, "Run:         %s\n", view.RunID)
	fmt.Fprintf(out, "Commit:      %s\n", view.Commit)
	fmt.Fprintf(out, "Check:       %s\n", view.CheckContext)
	fmt.Fprintf(out, "Conclusion:  %s\n", view.Conclusion)
	fmt.Fprintf(out, "Digest:      %s\n", view.Digest)
	return nil
}

// ── shared ingress input helpers ────────────────────────────────────────────

// readIngressInput reads a bounded input file, or stdin for "-". It refuses an
// empty path so a command never silently blocks on an operator's terminal.
func readIngressInput(path string, limit int64) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("an input file is required (use - for stdin)")
	}
	var reader io.Reader
	if path == "-" {
		reader = io.LimitReader(os.Stdin, limit+1)
	} else {
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("read input %s: %w", path, err)
		}
		defer file.Close()
		reader = io.LimitReader(file, limit+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, errors.New("read input failed")
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return data, nil
}

// decodeStrictJSON decodes exactly one JSON document and refuses unknown fields.
func decodeStrictJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("input must contain one JSON document")
	}
	return nil
}
