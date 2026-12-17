package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// KTD2/KTD8 narrow admission socket. Journal-free verification callers need
// single-use first-use rights and signed-usage settlement without receiving
// the journal signing key, a writer desk or any other coordinator authority.
// One bounded request travels over one private local connection; the service
// peer restriction applies before a frame is read and errors carry only a
// stable class.
const (
	V2AdmissionRPCVersion = "esf/order/admission/v2"

	V2AdmissionOpClaim  = "claim"
	V2AdmissionOpBegin  = "begin"
	V2AdmissionOpRecord = "record"
	V2AdmissionOpSettle = "settle"

	v2AdmissionFrameMax    = 256 << 10
	v2AdmissionConnTimeout = 10 * time.Second
	v2AdmissionServeLimit  = 8
)

var errV2AdmissionFrame = errors.New("invalid V2 admission frame")

// V2AdmissionRPCRequest is one bounded request frame. The caller sends a
// single-use request or a signed settlement; never a journal signing key.
type V2AdmissionRPCRequest struct {
	Version    string                    `json:"version"`
	Operation  string                    `json:"operation"`
	Order      string                    `json:"order"`
	Request    *V2FirstUseRequest        `json:"request,omitempty"`
	Settlement *V2AdmissionRPCSettlement `json:"settlement,omitempty"`
}

// V2AdmissionRPCSettlement carries the signed settlement fields whose lease
// token and model bindings are not part of the journal JSON form.
type V2AdmissionRPCSettlement struct {
	EffectID   string               `json:"effect_id"`
	Final      bool                 `json:"final,omitempty"`
	NoStart    bool                 `json:"no_start,omitempty"`
	Evidence   *V2AdmissionEvidence `json:"evidence,omitempty"`
	Usage      *OrderUsage          `json:"usage,omitempty"`
	LeaseToken string               `json:"lease_token,omitempty"`
	Model      string               `json:"model,omitempty"`
	Teardown   *V2ConfirmedTeardown `json:"teardown,omitempty"`
}

// V2AdmissionRPCResponse is one bounded response frame. Error carries only a
// stable refusal class, never private content.
type V2AdmissionRPCResponse struct {
	Version    string              `json:"version"`
	OK         bool                `json:"ok"`
	Error      string              `json:"error,omitempty"`
	Claim      *V2FirstUseClaim    `json:"claim,omitempty"`
	Settlement *V2SettlementResult `json:"settlement,omitempty"`
}

// V2AdmissionCallError reports a classified refusal from the admission socket.
type V2AdmissionCallError struct{ Class string }

func (e *V2AdmissionCallError) Error() string {
	return "V2 admission socket refused the request: " + e.Class
}

func validateV2AdmissionSocket(socket string) error {
	if socket == "" {
		return nil
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return errors.New("V2 admission socket must be an absolute canonical path")
	}
	dir := filepath.Dir(socket)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errors.New("V2 admission socket needs a canonical directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("V2 admission socket needs a private directory")
	}
	if _, err = os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		return errors.New("V2 admission socket path already exists")
	}
	return nil
}

// V2AdmissionServer serves the narrow admission socket beside the coordinator
// writer desk. It rejects a desk without the coordinator key, so the server can
// never book a right without journal authority.
type V2AdmissionServer struct {
	Desk *V2Desk
}

// Serve accepts private local admission connections until the context ends.
func (s *V2AdmissionServer) Serve(ctx context.Context, socket string) error {
	return s.serve(ctx, socket, nil)
}

func (s *V2AdmissionServer) serve(ctx context.Context, socket string, ready func()) error {
	if s == nil || s.Desk == nil || len(s.Desk.journal.key) != ed25519.PrivateKeySize {
		return errors.New("V2 admission socket requires the coordinator writer desk")
	}
	if err := validateV2AdmissionSocket(socket); err != nil {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(socket)
	}()
	if err = os.Chmod(socket, 0600); err != nil {
		return err
	}
	if info, statErr := os.Lstat(socket); statErr != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 {
		return errors.New("V2 admission socket is not private")
	}
	if ready != nil {
		ready()
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	var pending sync.WaitGroup
	limit := make(chan struct{}, v2AdmissionServeLimit)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				pending.Wait()
				return nil
			}
			return err
		}
		select {
		case limit <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		pending.Add(1)
		go func() {
			defer pending.Done()
			defer func() { <-limit }()
			s.handleConn(conn)
		}()
	}
}

func (s *V2AdmissionServer) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(v2AdmissionConnTimeout))
	if err := checkOrderGatewayPeer(conn); err != nil {
		return
	}
	var request V2AdmissionRPCRequest
	if err := readV2AdmissionFrame(conn, &request); err != nil {
		_ = writeV2AdmissionFrame(conn, V2AdmissionRPCResponse{Version: V2AdmissionRPCVersion, Error: "malformed"})
		return
	}
	_ = writeV2AdmissionFrame(conn, s.dispatch(request))
}

func (s *V2AdmissionServer) dispatch(request V2AdmissionRPCRequest) V2AdmissionRPCResponse {
	response := V2AdmissionRPCResponse{Version: V2AdmissionRPCVersion}
	if request.Version != V2AdmissionRPCVersion {
		response.Error = "wrong-version"
		return response
	}
	if !orderName.MatchString(request.Order) {
		response.Error = "malformed"
		return response
	}
	fail := func(err error) V2AdmissionRPCResponse {
		response.Error = v2AdmissionRPCErrorClass(err)
		return response
	}
	switch request.Operation {
	case V2AdmissionOpClaim, V2AdmissionOpBegin, V2AdmissionOpRecord:
		if request.Request == nil || request.Settlement != nil {
			response.Error = "malformed"
			return response
		}
		var (
			claim V2FirstUseClaim
			err   error
		)
		switch request.Operation {
		case V2AdmissionOpClaim:
			claim, err = s.Desk.ClaimFirstUse(request.Order, *request.Request)
		case V2AdmissionOpBegin:
			claim, err = s.Desk.BeginFirstUse(request.Order, *request.Request)
		case V2AdmissionOpRecord:
			claim, err = s.Desk.RecordFirstUse(request.Order, *request.Request)
		}
		if err != nil {
			return fail(err)
		}
		response.OK = true
		response.Claim = &claim
		return response
	case V2AdmissionOpSettle:
		if request.Request != nil || request.Settlement == nil {
			response.Error = "malformed"
			return response
		}
		in := request.Settlement
		if !v2EffectIDShape.MatchString(in.EffectID) {
			response.Error = "malformed"
			return response
		}
		result, err := s.Desk.Settle(V2Settlement{
			Order: request.Order, EffectID: in.EffectID, Final: in.Final, NoStart: in.NoStart,
			Evidence: in.Evidence, Usage: in.Usage, LeaseToken: in.LeaseToken, Model: in.Model, Teardown: in.Teardown,
		})
		if err != nil {
			return fail(err)
		}
		response.OK = true
		response.Settlement = &result
		return response
	default:
		response.Error = "unknown-operation"
		return response
	}
}

// v2AdmissionRPCErrorClass maps a refusal to one stable class without sending
// any private error text or probe result over the socket.
func v2AdmissionRPCErrorClass(err error) string {
	switch {
	case errors.Is(err, ErrV2ActivationRefused):
		return "activation-refused"
	case errors.Is(err, errV2Cutover), errors.Is(err, ErrV2CutoverStale), errors.Is(err, ErrV2CutoverAccount):
		return "cutover"
	case errors.Is(err, errV2Budget):
		return "budget"
	case errors.Is(err, errV2Account):
		return "account"
	case errors.Is(err, errV2Conflict):
		return "conflict"
	case errors.Is(err, errV2Stale):
		return "stale"
	case errors.Is(err, errV2UnknownEffect):
		return "unknown-effect"
	case errors.Is(err, os.ErrNotExist):
		return "not-found"
	default:
		return "refused"
	}
}

func writeV2AdmissionFrame(w io.Writer, value any) error {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > v2AdmissionFrameMax {
		return errV2AdmissionFrame
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(raw)))
	if _, err = w.Write(head[:]); err != nil {
		return err
	}
	if _, err = w.Write(raw); err != nil {
		return err
	}
	return nil
}

func readV2AdmissionFrame(r io.Reader, value any) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || size > v2AdmissionFrameMax {
		return errV2AdmissionFrame
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	if err := decodeOrder(raw, value); err != nil {
		return errV2AdmissionFrame
	}
	return nil
}

// startV2AdmissionSocket starts the narrow admission server beside the
// coordinator worker. The returned stop function cancels the listener and
// waits for it to remove the socket.
func startV2AdmissionSocket(ctx context.Context, cfg Config, desk *V2Desk) (func(), error) {
	if cfg.Orders.V2AdmissionSocket == "" {
		return func() {}, nil
	}
	if err := validateV2AdmissionSocket(cfg.Orders.V2AdmissionSocket); err != nil {
		return nil, err
	}
	server := &V2AdmissionServer{Desk: desk}
	serverCtx, cancel := context.WithCancel(ctx)
	ready := make(chan struct{})
	done := make(chan error, 1)
	var readyOnce sync.Once
	go func() {
		done <- server.serve(serverCtx, cfg.Orders.V2AdmissionSocket, func() {
			readyOnce.Do(func() { close(ready) })
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		if err == nil {
			return nil, errors.New("V2 admission socket stopped before serving")
		}
		return nil, err
	case <-ctx.Done():
		cancel()
		<-done
		return nil, errors.New("V2 admission socket was cancelled before serving")
	}
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			<-done
		})
	}
	return stop, nil
}

// V2AdmissionClient is the journal-free client for the narrow coordinator
// admission socket. It holds no signing key and opens no journal desk; every
// call dials the private socket for one bounded request/response exchange.
type V2AdmissionClient struct {
	socket string
}

// NewV2AdmissionClient validates the private socket path. An absent or
// non-canonical path fails closed instead of falling back to a local desk.
func NewV2AdmissionClient(socket string) (*V2AdmissionClient, error) {
	if strings.TrimSpace(socket) == "" {
		return nil, errors.New("V2 admission socket is not configured")
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, errors.New("V2 admission socket must be an absolute canonical path")
	}
	return &V2AdmissionClient{socket: socket}, nil
}

// OpenV2AdmissionClient builds the client from the operator configuration.
// A missing orders.v2_admission_socket is an error; callers fail closed rather
// than creating or settling without the coordinator boundary.
func OpenV2AdmissionClient(cfg Config) (*V2AdmissionClient, error) {
	return NewV2AdmissionClient(cfg.Orders.V2AdmissionSocket)
}

func (c *V2AdmissionClient) call(ctx context.Context, request V2AdmissionRPCRequest) (V2AdmissionRPCResponse, error) {
	var response V2AdmissionRPCResponse
	if c == nil || strings.TrimSpace(c.socket) == "" {
		return response, errors.New("V2 admission socket is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	request.Version = V2AdmissionRPCVersion
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, v2AdmissionConnTimeout)
		defer cancel()
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", c.socket)
	if err != nil {
		return response, errors.Join(ctx.Err(), fmt.Errorf("V2 admission socket unavailable: %w", err))
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(v2AdmissionConnTimeout))
	if err = writeV2AdmissionFrame(conn, request); err != nil {
		return response, err
	}
	if err = readV2AdmissionFrame(conn, &response); err != nil {
		return response, err
	}
	if response.Version != V2AdmissionRPCVersion {
		return response, errors.New("V2 admission socket response version mismatch")
	}
	if !response.OK {
		class := response.Error
		if class == "" {
			class = "refused"
		}
		return response, &V2AdmissionCallError{Class: class}
	}
	return response, nil
}

// ClaimFirstUse claims one single-use right through the coordinator.
func (c *V2AdmissionClient) ClaimFirstUse(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	response, err := c.call(ctx, V2AdmissionRPCRequest{
		Operation: V2AdmissionOpClaim, Order: order, Request: &request,
	})
	if err != nil {
		return claim, err
	}
	if response.Claim == nil {
		return claim, errors.New("V2 admission socket returned no first-use claim")
	}
	return *response.Claim, nil
}

// BeginFirstUse commits the boundary immediately before the provider or
// observer call through the coordinator.
func (c *V2AdmissionClient) BeginFirstUse(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	response, err := c.call(ctx, V2AdmissionRPCRequest{
		Operation: V2AdmissionOpBegin, Order: order, Request: &request,
	})
	if err != nil {
		return claim, err
	}
	if response.Claim == nil {
		return claim, errors.New("V2 admission socket returned no first-use claim")
	}
	return *response.Claim, nil
}

// RecordFirstUse binds the created guest identity through the coordinator.
func (c *V2AdmissionClient) RecordFirstUse(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	response, err := c.call(ctx, V2AdmissionRPCRequest{
		Operation: V2AdmissionOpRecord, Order: order, Request: &request,
	})
	if err != nil {
		return claim, err
	}
	if response.Claim == nil {
		return claim, errors.New("V2 admission socket returned no first-use claim")
	}
	return *response.Claim, nil
}

// ClaimMetering claims the metering right for one funded effect.
func (c *V2AdmissionClient) ClaimMetering(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	request.Kind = V2ClaimMetering
	return c.ClaimFirstUse(ctx, order, request)
}

// BeginMetering commits the metering boundary for one funded effect.
func (c *V2AdmissionClient) BeginMetering(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	request.Kind = V2ClaimMetering
	return c.BeginFirstUse(ctx, order, request)
}

// Settle records signed measurement, no-start or cleanup evidence through the
// coordinator ledger. Signed usage is the only input that books spend.
func (c *V2AdmissionClient) Settle(ctx context.Context, settlement V2Settlement) (V2SettlementResult, error) {
	var result V2SettlementResult
	response, err := c.call(ctx, V2AdmissionRPCRequest{
		Operation: V2AdmissionOpSettle, Order: settlement.Order,
		Settlement: &V2AdmissionRPCSettlement{
			EffectID: settlement.EffectID, Final: settlement.Final, NoStart: settlement.NoStart,
			Evidence: settlement.Evidence, Usage: settlement.Usage,
			LeaseToken: settlement.LeaseToken, Model: settlement.Model, Teardown: settlement.Teardown,
		},
	})
	if err != nil {
		return result, err
	}
	if response.Settlement == nil {
		return result, errors.New("V2 admission socket returned no settlement result")
	}
	return *response.Settlement, nil
}

// SettleMeterUsage records one observer-signed final measurement through the
// coordinator ledger.
func (c *V2AdmissionClient) SettleMeterUsage(ctx context.Context, order, effectID, leaseToken, model string, usage OrderUsage) (V2SettlementResult, error) {
	return c.Settle(ctx, V2Settlement{
		Order: order, EffectID: effectID, Final: true, Usage: &usage, LeaseToken: leaseToken, Model: model,
	})
}
