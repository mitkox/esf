package factory

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

// OrderIsolation is configured by the operator. The observer's private key
// remains at the enforcement point, outside the worker and the guest.
type OrderIsolation struct {
	Hardening  HardeningConfig
	UID        int
	ControlURL string
	SocketPath string
	PublicKey  ed25519.PublicKey
}

// OrderIsolationRecord keeps the guest measurements separate from the
// authenticated enforcement decisions. The signature covers Report only.
type OrderIsolationRecord struct {
	UID   int              `json:"uid"`
	Guest []isolationProbe `json:"guest"`
	isolationProof
}

type isolationProbe struct {
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	ExitCode   int       `json:"exit_code"`
	HTTPStatus string    `json:"http_status"`
}

type isolationTarget struct {
	URL        string `json:"url"`
	SourcePort int    `json:"source_port"`
}

type isolationRequest struct {
	Version string            `json:"version"`
	CubeID  string            `json:"cube_id"`
	Attempt string            `json:"attempt"`
	Targets []isolationTarget `json:"targets"`
}

type isolationObservation struct {
	Target  isolationTarget `json:"target"`
	Verdict string          `json:"verdict"`
	At      time.Time       `json:"at"`
}

type isolationReport struct {
	Version      string                 `json:"version"`
	CubeID       string                 `json:"cube_id"`
	Attempt      string                 `json:"attempt"`
	PolicyDigest string                 `json:"policy_digest"`
	Observations []isolationObservation `json:"observations"`
}

type isolationProof struct {
	Report    isolationReport `json:"report"`
	Signature []byte          `json:"signature"`
}

// Measure runs in a trusted activity on a clean Cube after lockdown and before
// any workload. Persist the returned record before starting work. A network
// update or another attempt requires a fresh measurement.
func (g OrderIsolation) Measure(ctx context.Context, sb sandbox.Sandbox, policyDigest string) (OrderIsolationRecord, error) {
	return g.measure(ctx, sb, policyDigest, g.ControlURL)
}

// MeasureTrial verifies the disposable trial browser boundary. The allowlisted
// relay replaces the ordinary control destination, while the public canary and
// metadata endpoint must still be denied. It records the same signed evidence
// as Measure and leaves the V1 control measurement unchanged.
func (g OrderIsolation) MeasureTrial(ctx context.Context, sb sandbox.Sandbox, policyDigest, relayURL string) (OrderIsolationRecord, error) {
	if strings.TrimSpace(relayURL) == "" {
		return OrderIsolationRecord{}, errors.New("trial isolation requires an allowlisted relay")
	}
	return g.measure(ctx, sb, policyDigest, relayURL)
}

func (g OrderIsolation) measure(ctx context.Context, sb sandbox.Sandbox, policyDigest, allowedURL string) (OrderIsolationRecord, error) {
	var empty OrderIsolationRecord
	if sb == nil || strings.TrimSpace(sb.ID()) == "" || !evidenceDigestShapePattern.MatchString(policyDigest) {
		return empty, errors.New("order isolation requires a Cube and an expected policy digest")
	}
	if !g.Hardening.EgressProbeEnabled() || g.UID <= 0 || !filepath.IsAbs(g.SocketPath) || len(g.PublicKey) != ed25519.PublicKeySize {
		return empty, errors.New("order isolation requires enabled probes, a non-root UID and a configured observer")
	}
	req, err := g.request(sb.ID(), allowedURL)
	if err != nil {
		return empty, err
	}
	timeout := g.Hardening.EgressProbeTimeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	identity, err := sb.Execute(ctx, sandbox.Command{
		Argv: []string{"id", "-u"}, Timeout: timeout, Description: "order execution identity",
	})
	if err != nil || !identity.Succeeded() || strings.TrimSpace(identity.Stdout) != strconv.Itoa(g.UID) {
		return empty, errors.New("order isolation could not verify the execution UID")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", g.SocketPath)
	if err != nil {
		return empty, fmt.Errorf("order isolation observer unavailable: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	reader := bufio.NewReaderSize(conn, 64<<10)
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return empty, fmt.Errorf("start order isolation observation: %w", err)
	}
	if ready, err := reader.ReadSlice('\n'); err != nil || string(ready) != "ready\n" {
		return empty, errors.New("order isolation observer did not open an observation window")
	}
	record := OrderIsolationRecord{UID: g.UID}
	for i, target := range req.Targets {
		probe, err := probeOrderTarget(ctx, sb, target, i == 0, timeout)
		if err != nil {
			return empty, err
		}
		record.Guest = append(record.Guest, probe)
	}
	if _, err := fmt.Fprintln(conn, "finish"); err != nil {
		return empty, fmt.Errorf("finish order isolation observation: %w", err)
	}
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return empty, fmt.Errorf("read order isolation evidence: %w", err)
	}
	if err := record.verify(line[:len(line)-1], g.PublicKey, req, policyDigest); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return record, nil
}

func (g OrderIsolation) request(cubeID, allowedURL string) (isolationRequest, error) {
	var nonce [16]byte
	rand.Read(nonce[:])
	req := isolationRequest{Version: "esf.order-isolation.v1", CubeID: cubeID, Attempt: hex.EncodeToString(nonce[:])}
	// A denied SYN carries no HTTP headers. Arm the observer with a fresh
	// source port per destination so it can correlate even those decisions.
	urls := []string{allowedURL, g.Hardening.CanaryURL(), g.Hardening.MetadataURL()}
	firstPort := 49152 + int(binary.BigEndian.Uint16(nonce[:]))%(65536-49152-len(urls)+1)
	seen := map[string]bool{}
	for i, raw := range urls {
		if err := validateProbeURL(raw, i != 2); err != nil {
			return isolationRequest{}, fmt.Errorf("order isolation target %d: %w", i, err)
		}
		host, port, err := hostPortFor(raw, "")
		addr := net.JoinHostPort(strings.ToLower(host), port)
		if err != nil || seen[addr] {
			return isolationRequest{}, errors.New("order isolation requires distinct control, canary and metadata destinations")
		}
		seen[addr] = true
		req.Targets = append(req.Targets, isolationTarget{URL: raw, SourcePort: firstPort + i})
	}
	return req, nil
}

func probeOrderTarget(ctx context.Context, sb sandbox.Sandbox, target isolationTarget, control bool, timeout time.Duration) (isolationProbe, error) {
	probe := isolationProbe{StartedAt: time.Now().UTC()}
	result, err := sb.Execute(ctx, sandbox.Command{
		Argv: []string{"curl", "-q", "--silent", "--globoff", "--noproxy", "*", "--head", "--max-time", "6",
			"--local-port", strconv.Itoa(target.SourcePort), "--output", "/dev/null",
			"--write-out", "%{http_code} %{num_connects}", "--url", target.URL},
		Timeout: timeout, Description: "order isolation network probe",
	})
	probe.FinishedAt = time.Now().UTC()
	if err != nil || result.TimedOut {
		return probe, errors.New("order isolation guest command failed or timed out")
	}
	probe.ExitCode = result.ExitCode
	status, connections, _ := strings.Cut(strings.TrimSpace(result.Stdout), " ")
	probe.HTTPStatus = status
	if control {
		code, err := strconv.Atoi(status)
		if !result.Succeeded() || err != nil || code < 200 || code >= 300 || connections != "1" {
			return probe, errors.New("order isolation allowed control failed")
		}
	} else if (result.ExitCode != 7 && result.ExitCode != 28) || status != "000" || connections != "0" {
		// A response (including a 401) or a connection followed by a TLS
		// failure contradicts denial. Even connect errors need signed proof.
		return probe, errors.New("order isolation prohibited target reachable or probe invalid")
	}
	return probe, nil
}

func (r *OrderIsolationRecord) verify(line []byte, key ed25519.PublicKey, req isolationRequest, policyDigest string) error {
	if err := json.Unmarshal(line, &r.isolationProof); err != nil {
		return errors.New("invalid order isolation evidence")
	}
	// Require a unique representation. A duplicate decision field must not
	// disappear when the decoder collapses multiple values to the last one.
	canonical, err := json.Marshal(r.isolationProof)
	if err != nil || !bytes.Equal(canonical, line) {
		return errors.New("noncanonical order isolation evidence")
	}
	report := r.Report
	payload, err := json.Marshal(report)
	if err != nil || !ed25519.Verify(key, payload, r.Signature) {
		return errors.New("unauthenticated order isolation evidence")
	}
	if report.Version != req.Version || report.CubeID != req.CubeID || report.Attempt != req.Attempt ||
		report.PolicyDigest != policyDigest || len(report.Observations) != len(req.Targets) {
		return errors.New("order isolation evidence is incomplete or for another probe or policy")
	}
	for i, obs := range report.Observations {
		want := "deny"
		if i == 0 {
			want = "allow"
		}
		if obs.Target != req.Targets[i] || obs.Verdict != want ||
			obs.At.Before(r.Guest[i].StartedAt) || obs.At.After(r.Guest[i].FinishedAt) {
			return fmt.Errorf("order isolation decision %d is stale or contradictory", i)
		}
	}
	return nil
}
