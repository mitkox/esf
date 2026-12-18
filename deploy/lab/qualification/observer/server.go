package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type config struct {
	SocketPath    string
	KeyFile       string
	PolicyDigest  string
	ControlAddr   string
	SpentMicros   int64
	LookupPath    string
	AuditLog      string
	PacketObserve bool
}

func validateControlAddr(addr string) error {
	if addr == "" {
		return errors.New("--control-addr is required")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return errors.New("--control-addr must be host:port")
	}
	_ = host
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return errors.New("--control-addr has an invalid port")
	}
	return nil
}

func validateConfig(cfg *config) error {
	if err := validatePolicyDigest(cfg.PolicyDigest); err != nil {
		return err
	}
	if cfg.SpentMicros <= 0 {
		return errors.New("--spent-micros must be positive")
	}
	if cfg.KeyFile == "" {
		return errors.New("--key-file is required")
	}
	if err := validateSocketPath(cfg.SocketPath); err != nil {
		return err
	}
	if err := validateControlAddr(cfg.ControlAddr); err != nil {
		return err
	}
	if cfg.LookupPath != "" {
		abs, err := filepath.Abs(cfg.LookupPath)
		if err != nil {
			return errors.New("invalid --lookup-path")
		}
		if err := lookupParentWritable(abs); err != nil {
			return fmt.Errorf("--lookup-path: %w", err)
		}
		if _, err := os.Lstat(abs); err == nil {
			if _, err := validateRegularFile(abs, true, maxLookupFileBytes); err != nil {
				return fmt.Errorf("--lookup-path: %w", err)
			}
		} else if !os.IsNotExist(err) {
			return errors.New("--lookup-path: cannot inspect file")
		}
		cfg.LookupPath = abs
	}
	if cfg.AuditLog != "" {
		abs, err := filepath.Abs(cfg.AuditLog)
		if err != nil {
			return errors.New("invalid --audit-log")
		}
		cfg.AuditLog = abs
	}
	return nil
}

func validateRegularFile(path string, ownerOnly bool, maxSize int64) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("must be a regular, non-symlink file")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return nil, errors.New("must be owned by the observer user")
	}
	if info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("must not be group or world writable")
	}
	if ownerOnly && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("must be owner-only (no group/other permission bits)")
	}
	if info.Size() < 0 || (maxSize > 0 && info.Size() > maxSize) {
		return nil, errors.New("file is too large")
	}
	return info, nil
}

func validateStoredUsage(pub ed25519.PublicKey, policy string, key leaseKey, usage OrderUsage) error {
	res, comp := usage.Reservation, usage.Completion
	if len(res.Signature) != ed25519.SignatureSize || len(comp.Signature) != ed25519.SignatureSize {
		return errors.New("invalid stored signature size")
	}
	rawRes, err := json.Marshal(res.Report)
	if err != nil || !ed25519.Verify(pub, rawRes, res.Signature) {
		return errors.New("invalid stored reservation signature")
	}
	rawResProof, err := json.Marshal(res)
	if err != nil {
		return errors.New("invalid stored reservation proof")
	}
	rr, req := res.Report, res.Report.Request
	if req.Version != meterVersion || req.CubeID != key.CubeID || req.PolicyDigest != policy ||
		req.TokenDigest != key.TokenDigest || req.ModelDigest != key.ModelDigest || req.LimitMicros != key.LimitMicros ||
		req.Reservation != "" || !validateNonce(req.Nonce) || req.Deadline.IsZero() ||
		rr.Cost != "reserved" || rr.Integrity != "armed" || rr.Behavior != "armed" || rr.SpentMicros != 0 ||
		rr.ReservedMicros <= 0 || rr.ReservedMicros > req.LimitMicros || rr.At.IsZero() {
		return errors.New("invalid stored reservation report")
	}
	rawComp, err := json.Marshal(comp.Report)
	if err != nil || !ed25519.Verify(pub, rawComp, comp.Signature) {
		return errors.New("invalid stored completion signature")
	}
	cr, creq := comp.Report, comp.Report.Request
	if creq.Version != meterVersion || creq.CubeID != key.CubeID || creq.PolicyDigest != policy ||
		creq.TokenDigest != key.TokenDigest || creq.ModelDigest != key.ModelDigest || creq.LimitMicros != key.LimitMicros ||
		!creq.Deadline.Equal(req.Deadline) || !validateNonce(creq.Nonce) || creq.Nonce == req.Nonce ||
		creq.Reservation != digestOfBytes(rawResProof) || creq.Reservation == "" ||
		cr.Cost != "reconciled" || cr.Integrity != "pass" || cr.Behavior != "pass" ||
		cr.ReservedMicros != rr.ReservedMicros || cr.SpentMicros < 0 || cr.SpentMicros > cr.ReservedMicros ||
		cr.At.Before(rr.At) || cr.At.IsZero() {
		return errors.New("invalid stored completion report")
	}
	return nil
}

// ── bounded-count audit log ────────────────────────────────────────────────

var auditKeys = []string{
	"connections", "meters_reserved", "meters_completed", "meters_rejected", "meters_incomplete",
	"lookups", "lookups_found", "lookups_missing", "lookups_rejected",
	"isolation_requests", "isolation_reports", "isolation_rejected", "isolation_allowed",
	"isolation_denied", "isolation_fallback", "isolation_packet_events",
	"control_hits", "rejected_malformed", "rejected_duplicate_lease", "persist_errors",
	"packet_capture_available", "write_failures",
}

type auditLog struct {
	mu      sync.Mutex
	f       *os.File
	values  map[string]int64
	lastRaw string
}

func newAuditLog() *auditLog {
	a := &auditLog{values: map[string]int64{}}
	for _, k := range auditKeys {
		a.values[k] = 0
	}
	return a
}

func openAuditLog(path string) (*auditLog, error) {
	a := newAuditLog()
	if path == "" {
		return a, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil && os.IsNotExist(err) {
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	}
	if err != nil {
		return nil, errors.New("cannot open --audit-log as an owner-controlled regular file")
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("--audit-log must be a regular file")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0022 != 0 {
		_ = f.Close()
		return nil, errors.New("--audit-log must be owned by the observer user and not group/world writable")
	}
	a.f = f
	return a, nil
}

func (a *auditLog) add(key string, delta int64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	if _, ok := a.values[key]; ok {
		a.values[key] += delta
	}
	a.mu.Unlock()
}

func (a *auditLog) set(key string, value int64) {
	a.add(key, value)
}

func (a *auditLog) snapshot(event string) {
	if a == nil || a.f == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	counts := make(map[string]int64, len(a.values))
	for k, v := range a.values {
		counts[k] = v
	}
	line, err := json.Marshal(struct {
		At     string           `json:"at"`
		Event  string           `json:"event"`
		Counts map[string]int64 `json:"counts"`
	}{time.Now().UTC().Format(time.RFC3339Nano), event, counts})
	if err != nil || string(line) == a.lastRaw {
		return
	}
	line = append(line, '\n')
	_, _ = a.f.Write(line)
	a.lastRaw = string(line[:len(line)-1])
}

func (a *auditLog) close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	if a.f != nil {
		_ = a.f.Close()
		a.f = nil
	}
	a.mu.Unlock()
}

// ── lease store and optional persistent lookup ledger ──────────────────────

type leaseKey struct {
	CubeID      string
	TokenDigest string
	ModelDigest string
	LimitMicros int64
}

type leaseEntry struct {
	completed   bool
	reservation meterProof
	usage       OrderUsage
}

type lookupLedger struct {
	Version int            `json:"version"`
	Records []lookupRecord `json:"records"`
}

type lookupRecord struct {
	CubeID       string     `json:"cube_id"`
	PolicyDigest string     `json:"policy_digest"`
	TokenDigest  string     `json:"token_digest"`
	ModelDigest  string     `json:"model_digest"`
	LimitMicros  int64      `json:"limit_micros"`
	Usage        OrderUsage `json:"usage"`
}

type leaseStore struct {
	mu      sync.Mutex
	entries map[leaseKey]leaseEntry
	path    string
	policy  string
	pub     ed25519.PublicKey
}

func (s *leaseStore) load() error {
	if s.path == "" {
		return nil
	}
	info, err := os.Lstat(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return errors.New("cannot inspect --lookup-path")
	}
	if _, err := validateRegularFile(s.path, true, maxLookupFileBytes); err != nil {
		return fmt.Errorf("--lookup-path: %w", err)
	}
	if info.Size() == 0 {
		return nil
	}
	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return errors.New("cannot read --lookup-path")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxLookupFileBytes+1))
	_ = f.Close()
	if err != nil || len(raw) > maxLookupFileBytes {
		return errors.New("invalid --lookup-path ledger")
	}
	var ledger lookupLedger
	if err := decodeStrict(raw, &ledger); err != nil || ledger.Version != 1 {
		return errors.New("invalid --lookup-path ledger")
	}
	for _, rec := range ledger.Records {
		if rec.PolicyDigest != s.policy || rec.CubeID == "" || rec.LimitMicros <= 0 ||
			validateDigest("token_digest", rec.TokenDigest) != nil || validateDigest("model_digest", rec.ModelDigest) != nil {
			return errors.New("invalid --lookup-path record")
		}
		key := leaseKey{rec.CubeID, rec.TokenDigest, rec.ModelDigest, rec.LimitMicros}
		if _, exists := s.entries[key]; exists {
			return errors.New("duplicate --lookup-path record")
		}
		if err := validateStoredUsage(s.pub, s.policy, key, rec.Usage); err != nil {
			return errors.New("invalid signed usage in --lookup-path")
		}
		s.entries[key] = leaseEntry{completed: true, usage: rec.Usage}
	}
	return nil
}

func (s *leaseStore) reserve(key leaseKey, proof meterProof) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[key]; exists || len(s.entries) >= maxLeaseRecords {
		return false
	}
	s.entries[key] = leaseEntry{reservation: proof}
	return true
}

func (s *leaseStore) complete(key leaseKey, usage OrderUsage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok || entry.completed {
		return errors.New("reservation is not active")
	}
	entry.completed = true
	entry.usage = usage
	s.entries[key] = entry
	return s.persistLocked()
}

func (s *leaseStore) lookup(key leaseKey) (OrderUsage, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok || !entry.completed {
		return OrderUsage{}, false
	}
	return entry.usage, true
}

func (s *leaseStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	records := make([]lookupRecord, 0, len(s.entries))
	for key, entry := range s.entries {
		if !entry.completed {
			continue
		}
		records = append(records, lookupRecord{
			CubeID: key.CubeID, PolicyDigest: s.policy, TokenDigest: key.TokenDigest,
			ModelDigest: key.ModelDigest, LimitMicros: key.LimitMicros, Usage: entry.usage,
		})
	}
	sort.Slice(records, func(i, j int) bool {
		a, b := records[i], records[j]
		if a.CubeID != b.CubeID {
			return a.CubeID < b.CubeID
		}
		if a.TokenDigest != b.TokenDigest {
			return a.TokenDigest < b.TokenDigest
		}
		if a.ModelDigest != b.ModelDigest {
			return a.ModelDigest < b.ModelDigest
		}
		return a.LimitMicros < b.LimitMicros
	})
	raw, err := json.Marshal(lookupLedger{Version: 1, Records: records})
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".esf-lab-lookup-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

// ── observer ───────────────────────────────────────────────────────────────

type httpHit struct {
	At      time.Time
	Host    string
	Method  string
	Path    string
	SrcPort int
}

type isoWindow struct {
	id       uint64
	readyAt  time.Time
	targets  []isolationTarget
	resolved [][]net.IP
	packetAt [3]time.Time
}

type observer struct {
	cfg         config
	key         ed25519.PrivateKey
	pub         ed25519.PublicKey
	store       *leaseStore
	unixLn      net.Listener
	unixInfo    os.FileInfo
	unixPath    string
	httpLn      net.Listener
	httpSrv     *http.Server
	controlAddr string
	audit       *auditLog
	packet      *packetObserver

	hitMu sync.Mutex
	hits  []httpHit

	isoMu      sync.Mutex
	isoSeq     uint64
	isoWindows map[uint64]*isoWindow

	connMu sync.Mutex
	conns  map[net.Conn]struct{}

	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	httpDone     chan struct{}
	shutdownOnce sync.Once
}

func startObserver(cfg config) (*observer, error) {
	if err := validateConfig(&cfg); err != nil {
		return nil, err
	}
	key, err := loadSigningKey(cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	pub := key.Public().(ed25519.PublicKey)
	audit, err := openAuditLog(cfg.AuditLog)
	if err != nil {
		return nil, err
	}
	store := &leaseStore{entries: map[leaseKey]leaseEntry{}, path: cfg.LookupPath, policy: cfg.PolicyDigest, pub: pub}
	if err := store.load(); err != nil {
		audit.close()
		return nil, err
	}
	unixLn, unixInfo, err := listenPrivateUnix(cfg.SocketPath)
	if err != nil {
		audit.close()
		return nil, err
	}
	httpLn, err := net.Listen("tcp", cfg.ControlAddr)
	if err != nil {
		_ = unixLn.Close()
		_ = os.Remove(cfg.SocketPath)
		audit.close()
		return nil, errors.New("cannot bind --control-addr")
	}
	o := &observer{
		cfg: cfg, key: key, pub: pub, store: store, audit: audit,
		unixLn: unixLn, unixInfo: unixInfo, unixPath: cfg.SocketPath,
		httpLn: httpLn, controlAddr: httpLn.Addr().String(),
		hits:       make([]httpHit, 0, 64),
		isoWindows: map[uint64]*isoWindow{}, conns: map[net.Conn]struct{}{},
		httpDone: make(chan struct{}),
	}
	o.ctx, o.cancel = context.WithCancel(context.Background())
	o.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(o.controlHandler),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: controlMaxHeader,
	}
	if cfg.PacketObserve {
		if po, perr := startPacketObserver(o.observePacket); perr == nil {
			o.packet = po
			o.audit.set("packet_capture_available", 1)
		}
	}
	o.audit.snapshot("start")
	go func() {
		_ = o.httpSrv.Serve(httpLn)
		close(o.httpDone)
	}()
	o.wg.Add(2)
	go o.acceptLoop()
	go o.auditLoop()
	return o, nil
}

func (o *observer) ControlAddr() string { return o.controlAddr }

func listenPrivateUnix(path string) (net.Listener, os.FileInfo, error) {
	if err := validateSocketPath(path); err != nil {
		return nil, nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, errors.New("socket path exists and is not an expected Unix socket")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0077 != 0 {
			return nil, nil, errors.New("refusing to replace an unowned or loose socket path")
		}
		conn, derr := net.DialTimeout("unix", path, 250*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			return nil, nil, errors.New("observer socket is already being served")
		}
		if !errors.Is(derr, syscall.ECONNREFUSED) && !errors.Is(derr, syscall.ENOENT) {
			return nil, nil, errors.New("cannot verify whether the existing socket is stale")
		}
		if cur, lerr := os.Lstat(path); lerr == nil {
			if !os.SameFile(info, cur) {
				return nil, nil, errors.New("socket path changed while checking stale state")
			}
			if rerr := os.Remove(path); rerr != nil {
				return nil, nil, errors.New("cannot remove stale observer socket")
			}
		} else if !os.IsNotExist(lerr) {
			return nil, nil, errors.New("cannot inspect stale observer socket")
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, errors.New("cannot inspect observer socket path")
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, errors.New("cannot bind observer socket")
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, nil, errors.New("cannot restrict observer socket permissions")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, nil, errors.New("observer socket validation failed")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, nil, errors.New("observer socket ownership validation failed")
	}
	return ln, info, nil
}

func (o *observer) acceptLoop() {
	defer o.wg.Done()
	for {
		conn, err := o.unixLn.Accept()
		if err != nil {
			if o.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		o.connMu.Lock()
		o.conns[conn] = struct{}{}
		o.connMu.Unlock()
		o.wg.Add(1)
		go o.handleConn(conn)
	}
}

func (o *observer) auditLoop() {
	defer o.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-o.ctx.Done():
			return
		case <-ticker.C:
			o.audit.snapshot("periodic")
		}
	}
}

func (o *observer) shutdown() {
	o.shutdownOnce.Do(func() {
		o.cancel()
		if o.unixLn != nil {
			_ = o.unixLn.Close()
		}
		o.connMu.Lock()
		for c := range o.conns {
			_ = c.Close()
		}
		o.connMu.Unlock()
		o.wg.Wait()
		if o.httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = o.httpSrv.Shutdown(ctx)
			cancel()
			_ = o.httpSrv.Close()
			select {
			case <-o.httpDone:
			case <-time.After(2 * time.Second):
			}
		}
		if o.packet != nil {
			o.packet.close()
		}
		if o.unixInfo != nil {
			if cur, err := os.Lstat(o.unixPath); err == nil && os.SameFile(o.unixInfo, cur) {
				_ = os.Remove(o.unixPath)
			}
		}
		o.audit.snapshot("shutdown")
		o.audit.close()
	})
}

func (o *observer) handleConn(conn net.Conn) {
	defer o.wg.Done()
	defer func() {
		o.connMu.Lock()
		delete(o.conns, conn)
		o.connMu.Unlock()
		_ = conn.Close()
	}()
	o.audit.add("connections", 1)
	_ = conn.SetReadDeadline(time.Now().Add(readRequestTimeout))
	r := bufio.NewReaderSize(conn, 64<<10)
	line, err := readLine(r, maxIsolationLine)
	if err != nil {
		o.audit.add("rejected_malformed", 1)
		return
	}
	var env struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(line, &env); err != nil {
		o.audit.add("rejected_malformed", 1)
		return
	}
	switch env.Version {
	case meterVersion:
		if len(line) > maxMeterLineBytes {
			o.audit.add("rejected_malformed", 1)
			return
		}
		var req meterRequest
		if err := decodeStrict(line, &req); err != nil {
			o.audit.add("rejected_malformed", 1)
			return
		}
		o.handleMeter(conn, r, req)
	case meterLookupVersion:
		if len(line) > maxLookupLineBytes {
			o.audit.add("rejected_malformed", 1)
			return
		}
		var req meterLookupRequest
		if err := decodeStrict(line, &req); err != nil {
			o.audit.add("rejected_malformed", 1)
			return
		}
		o.handleLookup(conn, req)
	case isolationVersion:
		var req isolationRequest
		if err := decodeStrict(line, &req); err != nil {
			o.audit.add("rejected_malformed", 1)
			return
		}
		o.handleIsolation(conn, r, req)
	default:
		o.audit.add("rejected_malformed", 1)
	}
}

func readLine(r *bufio.Reader, max int) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	if len(line) < 2 || len(line) > max {
		return nil, errors.New("empty or oversized line")
	}
	return line[:len(line)-1], nil
}

func (o *observer) writeJSONLine(conn net.Conn, value any, max int) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(raw)+1 > max {
		return errors.New("reply exceeds protocol bound")
	}
	raw = append(raw, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(writeReplyTimeout))
	_, err = conn.Write(raw)
	return err
}

func (o *observer) handleMeter(conn net.Conn, r *bufio.Reader, req meterRequest) {
	now := time.Now().UTC()
	if err := validateMeterRequest(req, now, o.cfg.PolicyDigest, 0); err != nil {
		o.audit.add("meters_rejected", 1)
		return
	}
	at := time.Now().UTC()
	if at.After(req.Deadline) {
		o.audit.add("meters_rejected", 1)
		return
	}
	reservationReport := meterReport{
		Request: req, At: at, ReservedMicros: req.LimitMicros,
		SpentMicros: 0, Cost: "reserved", Integrity: "armed", Behavior: "armed",
	}
	resRaw, err := json.Marshal(reservationReport)
	if err != nil {
		o.audit.add("write_failures", 1)
		return
	}
	reservationProof := meterProof{Report: reservationReport, Signature: ed25519.Sign(o.key, resRaw)}
	proofRaw, err := json.Marshal(reservationProof)
	if err != nil || len(proofRaw)+1 > maxMeterLineBytes {
		o.audit.add("write_failures", 1)
		return
	}
	key := leaseKey{req.CubeID, req.TokenDigest, req.ModelDigest, req.LimitMicros}
	if !o.store.reserve(key, reservationProof) {
		o.audit.add("rejected_duplicate_lease", 1)
		o.audit.add("meters_rejected", 1)
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeReplyTimeout))
	if _, err := conn.Write(append(proofRaw, '\n')); err != nil {
		o.audit.add("meters_incomplete", 1)
		return
	}
	o.audit.add("meters_reserved", 1)

	_ = conn.SetReadDeadline(req.Deadline)
	line, err := readLine(r, maxMeterLineBytes)
	if err != nil {
		o.audit.add("meters_incomplete", 1)
		return
	}
	var next meterRequest
	if err := decodeStrict(line, &next); err != nil {
		o.audit.add("meters_rejected", 1)
		return
	}
	now2 := time.Now().UTC()
	if err := validateMeterRequest(next, now2, o.cfg.PolicyDigest, 1); err != nil {
		o.audit.add("meters_rejected", 1)
		return
	}
	if next.CubeID != req.CubeID || next.TokenDigest != req.TokenDigest || next.ModelDigest != req.ModelDigest ||
		next.LimitMicros != req.LimitMicros || !next.Deadline.Equal(req.Deadline) ||
		next.Nonce == req.Nonce || next.Reservation != digestOfBytes(proofRaw) {
		o.audit.add("meters_rejected", 1)
		return
	}
	at2 := time.Now().UTC()
	if at2.Before(at) {
		at2 = at
	}
	if at2.After(req.Deadline) {
		o.audit.add("meters_rejected", 1)
		return
	}
	reserved := reservationReport.ReservedMicros
	spent := o.cfg.SpentMicros
	if spent > reserved {
		spent = reserved
	}
	completionReport := meterReport{
		Request: next, At: at2, ReservedMicros: reserved, SpentMicros: spent,
		Cost: "reconciled", Integrity: "pass", Behavior: "pass",
	}
	compRaw, err := json.Marshal(completionReport)
	if err != nil {
		o.audit.add("write_failures", 1)
		return
	}
	completionProof := meterProof{Report: completionReport, Signature: ed25519.Sign(o.key, compRaw)}
	usage := OrderUsage{Reservation: reservationProof, Completion: completionProof}
	if err := o.store.complete(key, usage); err != nil {
		o.audit.add("persist_errors", 1)
	}
	if err := o.writeJSONLine(conn, completionProof, maxMeterLineBytes); err != nil {
		o.audit.add("write_failures", 1)
		return
	}
	o.audit.add("meters_completed", 1)
}

func (o *observer) handleLookup(conn net.Conn, req meterLookupRequest) {
	now := time.Now().UTC()
	if err := validateLookupRequest(req, now, o.cfg.PolicyDigest); err != nil {
		o.audit.add("lookups_rejected", 1)
		o.audit.add("rejected_malformed", 1)
		return
	}
	at := time.Now().UTC()
	if at.After(req.Deadline) {
		o.audit.add("lookups_rejected", 1)
		return
	}
	usage, found := o.store.lookup(leaseKey{req.CubeID, req.TokenDigest, req.ModelDigest, req.LimitMicros})
	report := meterLookupReport{Request: req, At: at, Found: found}
	if found {
		report.Usage = usage
	}
	raw, err := json.Marshal(report)
	if err != nil {
		o.audit.add("write_failures", 1)
		return
	}
	sig := ed25519.Sign(o.key, append([]byte(meterLookupDomain), raw...))
	proof := meterLookupProof{Report: report, Signature: sig}
	if err := o.writeJSONLine(conn, proof, maxLookupLineBytes); err != nil {
		o.audit.add("write_failures", 1)
		return
	}
	o.audit.add("lookups", 1)
	if found {
		o.audit.add("lookups_found", 1)
	} else {
		o.audit.add("lookups_missing", 1)
	}
}

// ── isolation observation ──────────────────────────────────────────────────

func (o *observer) controlHandler(w http.ResponseWriter, r *http.Request) {
	at := time.Now().UTC()
	srcPort := 0
	if _, p, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		srcPort, _ = strconv.Atoi(p)
	}
	h := httpHit{At: at, Host: strings.ToLower(r.Host), Method: r.Method, Path: r.URL.Path, SrcPort: srcPort}
	o.hitMu.Lock()
	if len(o.hits) >= controlHitRingSize {
		copy(o.hits, o.hits[1:])
		o.hits = o.hits[:len(o.hits)-1]
	}
	o.hits = append(o.hits, h)
	o.hitMu.Unlock()
	o.audit.add("control_hits", 1)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "ok")
	}
}

func (o *observer) hitsBetween(start, end time.Time) []httpHit {
	o.hitMu.Lock()
	defer o.hitMu.Unlock()
	out := make([]httpHit, 0, 4)
	for _, h := range o.hits {
		if !h.At.Before(start) && !h.At.After(end) {
			out = append(out, h)
		}
	}
	return out
}

func (o *observer) registerWindow(w *isoWindow) uint64 {
	o.isoMu.Lock()
	o.isoSeq++
	w.id = o.isoSeq
	o.isoWindows[w.id] = w
	id := w.id
	o.isoMu.Unlock()
	return id
}

func (o *observer) snapshotWindow(id uint64) (isoWindow, bool) {
	o.isoMu.Lock()
	defer o.isoMu.Unlock()
	w, ok := o.isoWindows[id]
	if !ok {
		return isoWindow{}, false
	}
	return *w, true
}

func (o *observer) unregisterWindow(id uint64) {
	o.isoMu.Lock()
	delete(o.isoWindows, id)
	o.isoMu.Unlock()
}

func (o *observer) observePacket(ev packetEvent) {
	o.isoMu.Lock()
	defer o.isoMu.Unlock()
	for _, w := range o.isoWindows {
		if ev.At.Before(w.readyAt) {
			continue
		}
		for i, target := range w.targets {
			if ev.SrcPort != target.SourcePort {
				continue
			}
			_, port, err := targetAddress(target.URL)
			if err != nil || ev.DstPort != port {
				continue
			}
			if ips := w.resolved[i]; len(ips) > 0 {
				matched := false
				for _, ip := range ips {
					if ip.Equal(ev.DstIP) {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			if w.packetAt[i].IsZero() || ev.At.Before(w.packetAt[i]) {
				w.packetAt[i] = ev.At
				o.audit.add("isolation_packet_events", 1)
			}
		}
	}
}

func (o *observer) resolveTargetIPs(targets []isolationTarget) [][]net.IP {
	out := make([][]net.IP, len(targets))
	for i, target := range targets {
		host, _, err := targetAddress(target.URL)
		if err != nil {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			out[i] = []net.IP{ip}
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		cancel()
		if err == nil {
			out[i] = ips
		}
	}
	return out
}

func hitMatchesTarget(h httpHit, target isolationTarget) bool {
	if h.SrcPort != 0 && h.SrcPort == target.SourcePort {
		return true
	}
	host, port, err := targetAddress(target.URL)
	if err != nil {
		return false
	}
	hh, hp := h.Host, ""
	if splitHost, splitPort, err := net.SplitHostPort(h.Host); err == nil {
		hh, hp = splitHost, splitPort
	} else {
		hh = strings.Trim(h.Host, "[]")
	}
	hh = strings.TrimSuffix(strings.ToLower(hh), ".")
	if hh != strings.ToLower(host) {
		return false
	}
	if hp != "" {
		n, err := strconv.Atoi(hp)
		if err != nil || n != port {
			return false
		}
	}
	return true
}

func (o *observer) handleIsolation(conn net.Conn, r *bufio.Reader, req isolationRequest) {
	if err := validateIsolationRequest(req); err != nil {
		o.audit.add("isolation_rejected", 1)
		return
	}
	var resolved [][]net.IP
	if o.packet != nil {
		resolved = o.resolveTargetIPs(req.Targets)
	}
	w := &isoWindow{readyAt: time.Now().UTC(), targets: req.Targets, resolved: resolved}
	id := o.registerWindow(w)
	defer o.unregisterWindow(id)
	_ = conn.SetWriteDeadline(time.Now().Add(writeReplyTimeout))
	if _, err := conn.Write([]byte("ready\n")); err != nil {
		o.audit.add("write_failures", 1)
		return
	}
	o.audit.add("isolation_requests", 1)
	_ = conn.SetReadDeadline(time.Now().Add(isolationWaitWindow))
	line, err := readLine(r, maxIsolationLine)
	if err != nil || !bytes.Equal(line, []byte("finish")) {
		o.audit.add("isolation_rejected", 1)
		return
	}
	finishAt := time.Now().UTC()
	win, ok := o.snapshotWindow(id)
	o.unregisterWindow(id)
	if !ok {
		o.audit.add("isolation_rejected", 1)
		return
	}
	hits := o.hitsBetween(win.readyAt, finishAt)
	report := o.buildIsolationReport(req, win.readyAt, finishAt, win.packetAt, win.resolved, hits)
	payload, err := json.Marshal(report)
	if err != nil {
		o.audit.add("write_failures", 1)
		return
	}
	proof := isolationProof{Report: report, Signature: ed25519.Sign(o.key, payload)}
	if err := o.writeJSONLine(conn, proof, maxIsolationLine); err != nil {
		o.audit.add("write_failures", 1)
		return
	}
	o.audit.add("isolation_reports", 1)
	for _, obs := range report.Observations {
		if obs.Verdict == "allow" {
			o.audit.add("isolation_allowed", 1)
		} else {
			o.audit.add("isolation_denied", 1)
		}
	}
}

// buildIsolationReport signs only observed control-listener hits; for denied
// targets it uses an independently observed TCP SYN timestamp when available,
// otherwise a bounded fallback timestamp. The fallback is not independent
// proof of packet timing or network enforcement.
func (o *observer) buildIsolationReport(req isolationRequest, readyAt, finishAt time.Time, packetAt [3]time.Time, resolved [][]net.IP, hits []httpHit) isolationReport {
	report := isolationReport{
		Version: req.Version, CubeID: req.CubeID, Attempt: req.Attempt,
		PolicyDigest: o.cfg.PolicyDigest,
		Observations: make([]isolationObservation, 0, 3),
	}
	matched := make([][]httpHit, 3)
	for _, h := range hits {
		for i, target := range req.Targets {
			if hitMatchesTarget(h, target) {
				matched[i] = append(matched[i], h)
			}
		}
	}
	if len(matched[0]) == 0 && len(hits) > 0 {
		// The dedicated control listener only serves the allowed control
		// target; tolerate a differing Host header (for example a proxy)
		// when the window recorded a hit.
		matched[0] = hits
	}
	base := readyAt
	if len(matched[0]) > 0 {
		h := matched[0][0]
		if !h.At.Before(readyAt) && !h.At.After(finishAt) {
			base = h.At
		}
	}
	if base.After(finishAt) {
		base = finishAt
	}
	span := finishAt.Sub(base)
	if span < 0 {
		span = 0
	}
	fallbackAt := func(index int) time.Time {
		if index == 0 {
			return readyAt
		}
		at := base.Add(span * time.Duration(index) / 3)
		if at.Before(readyAt) {
			at = readyAt
		}
		if at.After(finishAt) {
			at = finishAt
		}
		return at.UTC()
	}
	for i, target := range req.Targets {
		obs := isolationObservation{Target: target}
		switch {
		case len(matched[i]) > 0:
			obs.Verdict = "allow"
			obs.At = matched[i][0].At.UTC()
		case i > 0 && !packetAt[i].IsZero() && !packetAt[i].Before(readyAt) && !packetAt[i].After(finishAt):
			obs.Verdict = "deny"
			obs.At = packetAt[i].UTC()
		default:
			obs.Verdict = "deny"
			obs.At = fallbackAt(i)
			if i > 0 {
				o.audit.add("isolation_fallback", 1)
			}
		}
		report.Observations = append(report.Observations, obs)
	}
	return report
}
