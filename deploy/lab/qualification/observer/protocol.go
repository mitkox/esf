package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	meterVersion        = "esf.order-meter.v1"
	meterLookupVersion  = "esf.order-meter.v2"
	meterLookupMode     = "lookup"
	meterLookupDomain   = "esf/order-meter/lookup/v2\x00"
	isolationVersion    = "esf.order-isolation.v1"
	maxDigestBytes      = 128
	maxCubeIDBytes      = 256
	maxTargetURLBytes   = 2048
	maxMeterLineBytes   = 16 << 10
	maxLookupLineBytes  = 16 << 10
	maxIsolationLine    = 64 << 10
	maxDeadlineHorizon  = 24 * time.Hour
	maxLeaseRecords     = 65536
	maxLookupFileBytes  = 16 << 20
	maxSigningKeyBytes  = 64 << 10
	controlHitRingSize  = 4096
	controlMaxHeader    = 16 << 10
	readRequestTimeout  = 10 * time.Second
	writeReplyTimeout   = 5 * time.Second
	isolationWaitWindow = 60 * time.Second
)

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	noncePattern  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	attemptPat    = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// The wire structs below mirror internal/factory/order_meter.go and
// order_isolation.go exactly: field order, JSON tags, and time encoding.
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

type OrderUsage struct {
	Reservation meterProof `json:"reservation"`
	Completion  meterProof `json:"completion"`
}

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

func digestOfBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func validateDigest(name, value string) error {
	if !digestPattern.MatchString(value) {
		return fmt.Errorf("%s must be sha256:<64 lowercase hex>", name)
	}
	return nil
}

func validateNonce(nonce string) bool {
	return noncePattern.MatchString(nonce)
}

func validateCubeID(id string) error {
	if id == "" || strings.TrimSpace(id) != id || len(id) > maxCubeIDBytes || !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
		return errors.New("invalid cube_id")
	}
	return nil
}

func validateDeadline(deadline, now time.Time) error {
	if deadline.IsZero() || !deadline.After(now) {
		return errors.New("expired deadline")
	}
	if deadline.Sub(now) > maxDeadlineHorizon {
		return errors.New("deadline is too far in the future")
	}
	return nil
}

func validateMeterRequest(req meterRequest, now time.Time, policy string, phase int) error {
	if req.Version != meterVersion {
		return errors.New("wrong meter version")
	}
	if req.PolicyDigest != policy {
		return errors.New("policy digest mismatch")
	}
	if err := validateCubeID(req.CubeID); err != nil {
		return err
	}
	if err := validateDigest("token_digest", req.TokenDigest); err != nil {
		return err
	}
	if err := validateDigest("model_digest", req.ModelDigest); err != nil {
		return err
	}
	if req.LimitMicros <= 0 {
		return errors.New("limit_micros must be positive")
	}
	if err := validateDeadline(req.Deadline, now); err != nil {
		return err
	}
	if !validateNonce(req.Nonce) {
		return errors.New("invalid nonce")
	}
	if phase == 0 {
		if req.Reservation != "" {
			return errors.New("reservation must be empty before work")
		}
	} else {
		if err := validateDigest("reservation", req.Reservation); err != nil {
			return err
		}
	}
	return nil
}

func validateLookupRequest(req meterLookupRequest, now time.Time, policy string) error {
	if req.Version != meterLookupVersion || req.Mode != meterLookupMode {
		return errors.New("wrong lookup version or mode")
	}
	if req.PolicyDigest != policy {
		return errors.New("policy digest mismatch")
	}
	if err := validateCubeID(req.CubeID); err != nil {
		return err
	}
	if err := validateDigest("token_digest", req.TokenDigest); err != nil {
		return err
	}
	if err := validateDigest("model_digest", req.ModelDigest); err != nil {
		return err
	}
	if req.LimitMicros <= 0 {
		return errors.New("limit_micros must be positive")
	}
	if err := validateDeadline(req.Deadline, now); err != nil {
		return err
	}
	if !validateNonce(req.Nonce) {
		return errors.New("invalid nonce")
	}
	return nil
}

func validateIsolationRequest(req isolationRequest) error {
	if req.Version != isolationVersion {
		return errors.New("wrong isolation version")
	}
	if err := validateCubeID(req.CubeID); err != nil {
		return errors.New("invalid isolation cube_id")
	}
	if !attemptPat.MatchString(req.Attempt) {
		return errors.New("invalid isolation attempt")
	}
	if len(req.Targets) != 3 {
		return errors.New("isolation requires exactly three targets")
	}
	seen := map[string]bool{}
	for i, target := range req.Targets {
		if err := validateTarget(target, i); err != nil {
			return err
		}
		host, port, err := targetAddress(target.URL)
		if err != nil {
			return err
		}
		key := net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
		if seen[key] {
			return errors.New("isolation targets must be distinct")
		}
		seen[key] = true
	}
	return nil
}

func validateTarget(target isolationTarget, index int) error {
	if len(target.URL) == 0 || len(target.URL) > maxTargetURLBytes || strings.TrimSpace(target.URL) != target.URL || strings.ContainsAny(target.URL, "\r\n\x00") {
		return errors.New("invalid isolation target URL")
	}
	if target.SourcePort < 1024 || target.SourcePort > 65535 {
		return errors.New("invalid isolation source_port")
	}
	u, err := url.Parse(target.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return errors.New("invalid isolation target URL")
	}
	if index != 2 && u.Scheme != "https" {
		return errors.New("control and canary targets require https")
	}
	if _, _, err := targetAddress(target.URL); err != nil {
		return err
	}
	return nil
}

// targetAddress mirrors hostPortFor: default port 443 for https / 80 for http.
func targetAddress(raw string) (string, int, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", 0, errors.New("invalid target URL")
	}
	host := u.Hostname()
	if host == "" {
		return "", 0, errors.New("target URL has no host")
	}
	port := 0
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, errors.New("invalid target port")
		}
		port = n
	} else if u.Scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	return host, port, nil
}

func validatePolicyDigest(policy string) error {
	if !digestPattern.MatchString(policy) {
		return errors.New("--policy-digest must be sha256:<64 lowercase hex>")
	}
	return nil
}

func validateSocketPath(path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("--socket must be a clean absolute path")
	}
	if len(path) > 107 {
		return errors.New("--socket path is too long for a Unix socket")
	}
	parent := filepath.Dir(path)
	info, err := os.Lstat(parent)
	if err != nil {
		return errors.New("--socket parent directory must exist")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("--socket parent must be a real directory, not a symlink")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return errors.New("--socket parent must be owned by the observer user")
	}
	if info.Mode().Perm() != 0700 {
		return errors.New("--socket parent must be an owner-only 0700 directory")
	}
	return nil
}

func loadSigningKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("--key-file is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("invalid --key-file path")
	}
	f, err := os.OpenFile(abs, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("cannot open owner-only PKCS#8 Ed25519 signing key")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, errors.New("cannot stat signing key")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("signing key must be an owner-only regular file (no group/other bits)")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return nil, errors.New("signing key must be owned by the observer user")
	}
	if info.Size() <= 0 || info.Size() > maxSigningKeyBytes {
		return nil, errors.New("signing key file has an invalid size")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSigningKeyBytes+1))
	if err != nil || len(raw) > maxSigningKeyBytes {
		return nil, errors.New("cannot read signing key")
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("signing key must be one PKCS#8 PRIVATE KEY PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("signing key is not a valid PKCS#8 private key")
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("signing key must be Ed25519")
	}
	if _, ok := key.Public().(ed25519.PublicKey); !ok {
		return nil, errors.New("signing key must be Ed25519")
	}
	return key, nil
}

func lookupParentWritable(path string) error {
	parent := filepath.Dir(path)
	info, err := os.Lstat(parent)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("parent directory must exist and not be a symlink")
	}
	return nil
}
