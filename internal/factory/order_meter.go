package factory

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"time"
)

// OrderUsage contains only the two signed observations. Never recover a
// missing observation by using a worker's estimate or assuming zero spend.
type OrderUsage struct {
	Reservation meterProof `json:"reservation"`
	Completion  meterProof `json:"completion"`
}

type meterRequest struct {
	Version      string    `json:"version"`
	CubeID       string    `json:"cube_id"`
	PolicyDigest string    `json:"policy_digest"`
	TokenDigest  string    `json:"token_digest"`
	ModelDigest  string    `json:"model_digest"`
	LimitMicros  int64     `json:"limit_micros"`
	Deadline     time.Time `json:"deadline"`
	Nonce        string    `json:"nonce"`
	Reservation  string    `json:"reservation"`
}

type meterReport struct {
	Request        meterRequest `json:"request"`
	At             time.Time    `json:"at"`
	ReservedMicros int64        `json:"reserved_micros"`
	SpentMicros    int64        `json:"spent_micros"`
	Cost           string       `json:"cost"`
	Integrity      string       `json:"integrity"`
	Behavior       string       `json:"behavior"`
}

type meterProof struct {
	Report    meterReport `json:"report"`
	Signature []byte      `json:"signature"`
}

// V2 reconciliation lookup. A dropped reply must not require repeating the
// effect: the observer hands back the signed final pair for the original lease
// under a fresh challenge.
const (
	meterLookupVersion = "esf.order-meter.v2"
	meterLookupMode    = "lookup"
	meterLookupDomain  = "esf/order-meter/lookup/v2\x00"
)

type meterLookupRequest struct {
	Version      string    `json:"version"`
	Mode         string    `json:"mode"`
	CubeID       string    `json:"cube_id"`
	PolicyDigest string    `json:"policy_digest"`
	TokenDigest  string    `json:"token_digest"`
	ModelDigest  string    `json:"model_digest"`
	LimitMicros  int64     `json:"limit_micros"`
	Deadline     time.Time `json:"deadline"`
	Nonce        string    `json:"nonce"`
}

type meterLookupReport struct {
	Request meterLookupRequest `json:"request"`
	At      time.Time          `json:"at"`
	Found   bool               `json:"found"`
	Usage   OrderUsage         `json:"usage,omitempty"`
}

type meterLookupProof struct {
	Report    meterLookupReport `json:"report"`
	Signature []byte            `json:"signature"`
}

// Require the same unambiguous representation on the socket and in the
// private record. In particular, a missing spend must never decode as zero.
func (p *meterProof) UnmarshalJSON(raw []byte) error {
	type frame meterProof
	var decoded frame
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return errors.New("malformed work order meter report")
	}
	canonical, err := json.Marshal(decoded)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.New("noncanonical work order meter report")
	}
	*p = meterProof(decoded)
	return nil
}

func (r OrderRuntime) meterRequest(cubeID, token, model string, limit int64) (meterRequest, error) {
	if strings.TrimSpace(cubeID) == "" || len(cubeID) > 256 || strings.TrimSpace(token) == "" || strings.TrimSpace(model) == "" || limit <= 0 ||
		!evidenceDigestShapePattern.MatchString(r.PolicyDigest) || len(r.ObserverKey) != ed25519.PublicKeySize ||
		r.TimeoutSeconds <= 0 || r.TimeoutSeconds > 7200 {
		return meterRequest{}, errors.New("invalid work order metering policy or invocation")
	}
	return meterRequest{
		Version: "esf.order-meter.v1", CubeID: cubeID, PolicyDigest: r.PolicyDigest,
		TokenDigest: digestOfBytes([]byte(token)), ModelDigest: digestOfBytes([]byte(model)), LimitMicros: limit,
	}, nil
}

func meterNonce() string {
	var nonce [16]byte
	rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

func (req *meterRequest) finish(reservation meterProof, nonce string) error {
	payload, err := json.Marshal(reservation)
	if err != nil || nonce == req.Nonce {
		return errors.New("invalid work order meter challenge")
	}
	req.Reservation = digestOfBytes(payload)
	req.Nonce = nonce
	return nil
}

func (p meterProof) verify(key ed25519.PublicKey, req meterRequest, start time.Time, reserved int64) error {
	report := p.Report
	raw, err := json.Marshal(report)
	if err != nil || !ed25519.Verify(key, raw, p.Signature) {
		return errors.New("unauthenticated work order meter report")
	}
	nonce, err := hex.DecodeString(req.Nonce)
	if err != nil || len(nonce) != 16 || hex.EncodeToString(nonce) != req.Nonce || report.Request != req ||
		report.At.Before(start) || report.At.After(time.Now()) || report.At.After(req.Deadline) {
		return errors.New("stale or unrelated work order meter report")
	}
	if req.Reservation == "" {
		if report.Cost != "reserved" || report.ReservedMicros <= 0 || report.ReservedMicros > req.LimitMicros ||
			report.SpentMicros != 0 || report.Integrity != "armed" || report.Behavior != "armed" {
			return errors.New("work order spend or monitoring reservation refused")
		}
		return nil
	}
	if report.Cost != "reconciled" || report.ReservedMicros != reserved || report.SpentMicros < 0 || report.SpentMicros > reserved {
		return errors.New("work order spend unavailable or outside reservation")
	}
	if report.Integrity != "pass" || report.Behavior != "pass" {
		return errors.New("work order integrity or behavior observation failed")
	}
	return nil
}

// VerifyUsage checks the signed pair against the coordinator's own lease and
// policy. The lease owner separately checks that the job is still current.
func (r OrderRuntime) VerifyUsage(usage OrderUsage, cubeID, token, model string, limit int64) error {
	req, err := r.meterRequest(cubeID, token, model, limit)
	if err != nil {
		return err
	}
	first := usage.Reservation.Report
	req.Deadline, req.Nonce = first.Request.Deadline, first.Request.Nonce
	earliest := req.Deadline.Add(-time.Duration(r.TimeoutSeconds) * time.Second)
	if err = usage.Reservation.verify(r.ObserverKey, req, earliest, 0); err != nil {
		return err
	}
	if err = req.finish(usage.Reservation, usage.Completion.Report.Request.Nonce); err != nil {
		return err
	}
	return usage.Completion.verify(r.ObserverKey, req, first.At, first.ReservedMicros)
}

func (r OrderRuntime) meterLookupRequest(cubeID, token, model string, limit int64) (meterLookupRequest, error) {
	if strings.TrimSpace(cubeID) == "" || len(cubeID) > 256 || strings.TrimSpace(token) == "" || strings.TrimSpace(model) == "" || limit <= 0 ||
		!evidenceDigestShapePattern.MatchString(r.PolicyDigest) || len(r.ObserverKey) != ed25519.PublicKeySize ||
		r.TimeoutSeconds <= 0 || r.TimeoutSeconds > 7200 {
		return meterLookupRequest{}, errors.New("invalid work order meter lookup policy or invocation")
	}
	return meterLookupRequest{
		Version: meterLookupVersion, Mode: meterLookupMode, CubeID: cubeID, PolicyDigest: r.PolicyDigest,
		TokenDigest: digestOfBytes([]byte(token)), ModelDigest: digestOfBytes([]byte(model)), LimitMicros: limit,
	}, nil
}

// LookupUsage asks the observer for the signed final measurement of one
// original lease. It is the recovery path for a reply lost after charging.
func (r OrderRuntime) LookupUsage(ctx context.Context, cubeID, token, model string, limit int64) (OrderUsage, error) {
	var usage OrderUsage
	request, err := r.meterLookupRequest(cubeID, token, model, limit)
	if err != nil {
		return usage, err
	}
	if !filepath.IsAbs(r.SocketPath) {
		return usage, errors.New("work order meter lookup requires an observer socket")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(r.TimeoutSeconds)*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	request.Deadline = deadline.UTC()
	request.Nonce = meterNonce()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", r.SocketPath)
	if err != nil {
		return usage, errors.Join(ctx.Err(), errors.New("work order meter lookup unavailable"))
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	start := time.Now()
	if err = json.NewEncoder(conn).Encode(request); err != nil {
		return usage, errors.Join(ctx.Err(), errors.New("work order meter lookup request failed"))
	}
	reader := bufio.NewReaderSize(conn, 16<<10)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > 16<<10 {
		return usage, errors.Join(ctx.Err(), errors.New("missing or oversized work order meter lookup report"))
	}
	var proof meterLookupProof
	if err = json.Unmarshal(line[:len(line)-1], &proof); err != nil {
		return usage, errors.New("malformed work order meter lookup report")
	}
	reportRaw, err := json.Marshal(proof.Report)
	if err != nil || !ed25519.Verify(r.ObserverKey, append([]byte(meterLookupDomain), reportRaw...), proof.Signature) {
		return usage, errors.New("unauthenticated work order meter lookup report")
	}
	report := proof.Report
	if report.Request != request || report.At.Before(start) || report.At.After(time.Now()) || report.At.After(request.Deadline) {
		return usage, errors.New("stale or unrelated work order meter lookup report")
	}
	if !report.Found {
		return usage, errors.New("work order meter has no final measurement for this lease")
	}
	if err = r.VerifyUsage(report.Usage, cubeID, token, model, limit); err != nil {
		return usage, err
	}
	return report.Usage, nil
}

// Meter starts a capped observation window before invoking run. The trusted
// callback must honor cancellation and finish all guest work before returning.
func (r OrderRuntime) Meter(ctx context.Context, cubeID, token, model string, limit int64, run func(context.Context) error) (OrderUsage, error) {
	var usage OrderUsage
	req, err := r.meterRequest(cubeID, token, model, limit)
	if err != nil {
		return usage, err
	}
	if run == nil || !filepath.IsAbs(r.SocketPath) {
		return usage, errors.New("work order metering requires an observer and a workload")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(r.TimeoutSeconds)*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	req.Deadline = deadline.UTC()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", r.SocketPath)
	if err != nil {
		return usage, errors.Join(ctx.Err(), errors.New("work order meter unavailable"))
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	reader := bufio.NewReaderSize(conn, 16<<10)
	exchange := func(out *meterProof, reserved int64) error {
		start := time.Now()
		if err := json.NewEncoder(conn).Encode(req); err != nil {
			return errors.Join(ctx.Err(), errors.New("work order meter request failed"))
		}
		line, err := reader.ReadSlice('\n')
		var proof meterProof
		if err != nil || proof.UnmarshalJSON(line[:len(line)-1]) != nil {
			return errors.Join(ctx.Err(), errors.New("missing or malformed work order meter report"))
		}
		if err = proof.verify(r.ObserverKey, req, start, reserved); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		*out = proof
		return nil
	}
	req.Nonce = meterNonce()
	if err = exchange(&usage.Reservation, 0); err != nil {
		return usage, err
	}
	runErr := run(ctx)
	if err = ctx.Err(); err != nil {
		return usage, err
	}
	// A fresh challenge prevents a pre-signed result from covering this call.
	if err = req.finish(usage.Reservation, meterNonce()); err != nil {
		return usage, err
	}
	if err = exchange(&usage.Completion, usage.Reservation.Report.ReservedMicros); err != nil {
		return usage, err
	}
	if runErr != nil {
		return usage, errors.New("metered work order invocation failed")
	}
	return usage, nil
}
