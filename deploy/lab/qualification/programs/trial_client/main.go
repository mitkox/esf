// Command trial_client is the pinned guest-side trial runtime for the ESF lab.
// It is invoked by the verification worker as:
//
//	trial_client <browser path> /run/esf/trial/manifest.json
//
// It verifies the installed candidate and trial instructions, renders the
// candidate UI through the browser, opens only the allowlisted TLS relay
// channel with factory.V2TrialTransport and exchanges framed display/export
// and input data until the relay closes or the session deadline expires.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
	"github.com/mitkox/esf/internal/factory"
)

const (
	maxManifest      = 256 << 10
	maxInstructions  = 1 << 20
	maxBrowserOutput = 1 << 20
)

type browserOutput struct {
	Display string `json:"Display"`
	Export  string `json:"Export"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "trial_client:", err)
		os.Exit(1)
	}
}

func run() error {
	browserArg := ""
	manifestPath := lab.TrialManifestPath
	switch len(os.Args) {
	case 1:
	case 2:
		browserArg = os.Args[1]
	default:
		browserArg = os.Args[1]
		manifestPath = os.Args[2]
	}
	if strings.TrimSpace(manifestPath) == "" {
		manifestPath = lab.TrialManifestPath
	}
	manifestRaw, err := lab.ReadRegularFileBounded(manifestPath, maxManifest)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	var manifest factory.V2TrialGuestManifest
	if err := lab.DecodeStrict(manifestRaw, &manifest); err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if err := validateManifestBasics(manifest); err != nil {
		return err
	}
	browserPath := strings.TrimSpace(browserArg)
	if browserPath == "" {
		browserPath = manifest.BrowserPath
	}
	if browserPath == "" {
		return errors.New("no trial browser path is available")
	}
	packageBytes, err := lab.ReadRegularFileBounded(manifest.PackagePath, lab.MaxPackageBytes)
	if err != nil {
		return fmt.Errorf("read installed package: %w", err)
	}
	if lab.DigestBytes(packageBytes) != manifest.PackageDigest {
		return errors.New("installed package digest differs from the manifest")
	}
	instructions, err := lab.ReadRegularFileBounded(manifest.InstructionsPath, maxInstructions)
	if err != nil {
		return fmt.Errorf("read trial instructions: %w", err)
	}
	if len(instructions) == 0 || lab.DigestBytes(instructions) != manifest.InstructionsDigest {
		return errors.New("installed trial instructions differ from the manifest")
	}

	deadline := manifest.ExpiresAt
	if !manifest.AbsoluteDeadline.IsZero() && (deadline.IsZero() || manifest.AbsoluteDeadline.Before(deadline)) {
		deadline = manifest.AbsoluteDeadline
	}
	if deadline.IsZero() {
		return errors.New("manifest has no session deadline")
	}
	if !deadline.After(time.Now()) {
		return errors.New("trial session deadline already expired")
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, browserPath, "--package", manifest.PackagePath, "--instructions", manifest.InstructionsPath)
	cmd.Dir = lab.Workspace
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("trial browser failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if stdout.Len() == 0 || stdout.Len() > maxBrowserOutput {
		return errors.New("trial browser produced empty or oversized output")
	}
	var rendered browserOutput
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rendered); err != nil {
		return fmt.Errorf("trial browser output is invalid: %w", err)
	}
	if strings.TrimSpace(rendered.Display) == "" || strings.TrimSpace(rendered.Export) == "" {
		return errors.New("trial browser output has an empty display or export")
	}

	tlsConfig, err := trialTLSConfig(manifest)
	if err != nil {
		return err
	}
	transport := &factory.V2TrialTransport{
		RelayAddress:  manifest.Relay,
		AllowedRelays: []string{manifest.Relay},
		Limits:        manifest.Limits,
		TLS:           tlsConfig,
	}
	client := &factory.V2TrialGuestClient{
		Transport: transport, DisplayText: rendered.Display, ExportCSV: []byte(rendered.Export),
	}
	if err := client.Run(ctx, manifest); err != nil {
		return fmt.Errorf("trial relay session: %w", err)
	}
	return nil
}

func validateManifestBasics(m factory.V2TrialGuestManifest) error {
	if m.Schema != factory.V2TrialGuestManifestSchema {
		return errors.New("unknown trial guest manifest schema")
	}
	if strings.TrimSpace(m.Session) == "" || strings.TrimSpace(m.Guest) == "" ||
		strings.TrimSpace(m.Relay) == "" || strings.TrimSpace(m.Ticket) == "" ||
		strings.TrimSpace(m.Fixture) == "" || strings.TrimSpace(m.Origin) == "" {
		return errors.New("trial manifest is missing session identity or relay fields")
	}
	if !lab.ValidDigest(m.PackageDigest) || !lab.ValidDigest(m.InstructionsDigest) || !lab.ValidDigest(m.EvidenceDigest) {
		return errors.New("trial manifest has an invalid evidence digest")
	}
	if len(m.AllowedInputs) == 0 {
		return errors.New("trial manifest has no allowed inputs")
	}
	if m.Limits == (factory.V2TrialLimits{}) {
		return errors.New("trial manifest has no explicit limits")
	}
	if m.PackagePath != lab.TrialPackagePath || m.InstructionsPath != lab.TrialInstructionsPath {
		return errors.New("trial manifest package paths differ from the installed candidate paths")
	}
	if m.IssuedAt.IsZero() || m.ExpiresAt.IsZero() || m.AbsoluteDeadline.IsZero() {
		return errors.New("trial manifest has no deadline")
	}
	if m.ClientPath == "" || m.BrowserPath == "" {
		return errors.New("trial manifest has no pinned client or browser path")
	}
	return nil
}

func trialTLSConfig(m factory.V2TrialGuestManifest) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(m.Relay)
	if err != nil {
		return nil, fmt.Errorf("invalid relay address: %w", err)
	}
	loopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if !loopback && !m.RelayTLS {
		return nil, errors.New("non-loopback trial relay requires TLS")
	}
	if !m.RelayTLS {
		return nil, nil
	}
	ca, err := lab.ReadRegularFileBounded(lab.TrialCAFile, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("read lab CA bundle %s: %w", lab.TrialCAFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("lab CA bundle has no usable certificate")
	}
	// ServerName is left empty so factory.V2TrialTransport sets it to the
	// manifest relay host. The relay certificate must carry an IP/DNS SAN for
	// that configured host.
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}
