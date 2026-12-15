package factory

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const meterToken = "private-lease-token"
const meterModel = "private-model-name"

func TestOrderMeter(t *testing.T) {
	for _, fault := range []string{
		"none", "zero charge", "failed callback", "absent", "bad reservation signature",
		"unarmed integrity", "unarmed behavior", "uncapped", "no reservation", "excess reservation",
		"stale reservation", "wrong cube", "wrong policy", "wrong token", "wrong model",
		"wrong nonce", "wrong binding", "wrong deadline", "changed amount", "early completion",
		"bad completion signature", "missing report", "overspend", "negative", "unreconciled",
		"missing spend", "duplicate", "oversized", "integrity failure", "behavior failure",
		"cancel before reservation", "cancel during work", "cancel after work",
	} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			runtime := meterObserver(t, fault, cancel)
			started := false
			usage, err := runtime.Meter(ctx, "trusted-cube", meterToken, meterModel, 50, func(work context.Context) error {
				started = true
				if work.Err() != nil {
					t.Error("work started after cancellation")
				}
				if fault == "failed callback" {
					return errors.New("private-prompt-marker")
				}
				if fault == "cancel during work" {
					cancel()
				}
				return nil
			})
			if err != nil && strings.Contains(err.Error(), "private-") {
				t.Fatal("private material in error")
			}
			switch fault {
			case "none", "zero charge", "failed callback":
				if !started || (err != nil) != (fault == "failed callback") {
					t.Fatalf("started=%v error=%v", started, err)
				}
				want := int64(17)
				if fault == "zero charge" {
					want = 0
				}
				if usage.Completion.Report.SpentMicros != want {
					t.Fatal("wrong observed spend")
				}
				verify := runtime.VerifyUsage
				raw, err := json.Marshal(usage)
				var restored OrderUsage
				if err != nil || bytes.Contains(raw, []byte("private-")) || json.Unmarshal(raw, &restored) != nil {
					t.Fatal("unsafe or malformed stored usage")
				}
				if err := verify(restored, "trusted-cube", meterToken, meterModel, 50); err != nil {
					t.Fatal(err)
				}
				if verify(restored, "other", meterToken, meterModel, 50) == nil ||
					verify(restored, "trusted-cube", "other", meterModel, 50) == nil ||
					verify(restored, "trusted-cube", meterToken, "other", 50) == nil ||
					verify(restored, "trusted-cube", meterToken, meterModel, 51) == nil {
					t.Fatal("coordinator accepted usage from a different invocation")
				}
				if fault == "zero charge" {
					// A stored report that loses an explicit zero still decodes
					// to a zero value with a permissive JSON decoder.
					omitted := bytes.ReplaceAll(raw, []byte(`"spent_micros":0,`), nil)
					var incomplete OrderUsage
					if json.Unmarshal(omitted, &incomplete) == nil && verify(incomplete, "trusted-cube", meterToken, meterModel, 50) == nil {
						t.Fatal("coordinator accepted omitted spend")
					}
				}
				restored.Completion.Report.SpentMicros++
				if verify(restored, "trusted-cube", meterToken, meterModel, 50) == nil {
					t.Fatal("coordinator accepted edited spend")
				}
			case "absent", "bad reservation signature", "unarmed integrity", "unarmed behavior", "uncapped", "no reservation", "excess reservation", "stale reservation", "wrong cube", "wrong policy", "wrong token", "wrong model", "cancel before reservation":
				if err == nil || started {
					t.Fatalf("reservation admitted, started=%v error=%v", started, err)
				}
			default:
				if err == nil || !started {
					t.Fatalf("invalid completion, started=%v error=%v", started, err)
				}
				if runtime.VerifyUsage(usage, "trusted-cube", meterToken, meterModel, 50) == nil {
					t.Fatal("incomplete evidence accepted")
				}
			}
			if strings.HasPrefix(fault, "cancel") && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost cancellation: %v", err)
			}
		})
	}
}

func TestOrderMeterTimeout(t *testing.T) {
	runtime := meterObserver(t, "timeout", func() {})
	runtime.TimeoutSeconds = 1
	_, err := runtime.Meter(t.Context(), "trusted-cube", meterToken, meterModel, 50, func(context.Context) error { t.Fatal("started without reservation"); return nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wanted deadline on unresponsive observer: %v", err)
	}
}

func meterObserver(t *testing.T, fault string, cancel func()) OrderRuntime {
	t.Helper()
	dir, err := os.MkdirTemp("", "esf-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runtime := OrderRuntime{SocketPath: filepath.Join(dir, "meter.sock"), ObserverKey: pub, PolicyDigest: "sha256:" + strings.Repeat("a", 64), TimeoutSeconds: 5}
	if fault == "absent" {
		return runtime
	}
	listener, err := net.Listen("unix", runtime.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { _ = listener.Close(); <-done })
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		in := bufio.NewReader(conn)
		var reservation []byte
		var nonce string
		for phase := 0; phase < 2; phase++ {
			line, err := in.ReadBytes('\n')
			if err != nil {
				return
			}
			var req meterRequest
			if json.Unmarshal(line, &req) != nil || bytes.Contains(line, []byte("private-")) ||
				req.Version != "esf.order-meter.v1" || req.CubeID != "trusted-cube" || req.PolicyDigest != runtime.PolicyDigest ||
				req.TokenDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(meterToken))) ||
				req.ModelDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(meterModel))) ||
				req.LimitMicros != 50 || len(req.Nonce) != 32 || req.Nonce == nonce || !req.Deadline.After(time.Now()) {
				t.Error("unbound or unsafe meter request")
				return
			}
			if (phase == 0 && req.Reservation != "") || (phase == 1 && req.Reservation != fmt.Sprintf("sha256:%x", sha256.Sum256(reservation))) {
				t.Error("reservation digest mismatch")
				return
			}
			if (phase == 0 && (fault == "cancel before reservation" || fault == "timeout")) || (phase == 1 && fault == "cancel after work") {
				cancel()
				_, _ = in.ReadByte()
				return
			}
			report := meterReport{Request: req, At: time.Now().UTC(), ReservedMicros: 40, Cost: "reserved", Integrity: "armed", Behavior: "armed"}
			if phase == 0 {
				nonce = req.Nonce
				switch fault {
				case "uncapped":
					report.Cost = "estimated"
				case "unarmed integrity":
					report.Integrity = ""
				case "unarmed behavior":
					report.Behavior = "disabled"
				case "no reservation":
					report.ReservedMicros = 0
				case "excess reservation":
					report.ReservedMicros = 51
				case "stale reservation":
					report.At = report.At.Add(-time.Hour)
				case "wrong cube":
					report.Request.CubeID = "different"
				case "wrong policy":
					report.Request.PolicyDigest = "different"
				case "wrong token":
					report.Request.TokenDigest = "different"
				case "wrong model":
					report.Request.ModelDigest = "different"
				}
			} else {
				report.Cost, report.Integrity, report.Behavior, report.SpentMicros = "reconciled", "pass", "pass", 17
				switch fault {
				case "missing report":
					return
				case "zero charge":
					report.SpentMicros = 0
				case "overspend":
					report.SpentMicros = 41
				case "negative":
					report.SpentMicros = -1
				case "changed amount":
					report.ReservedMicros = 45
				case "unreconciled":
					report.Cost = "estimated"
				case "integrity failure":
					report.Integrity = "missing"
				case "behavior failure":
					report.Behavior = "failed"
				case "wrong nonce":
					report.Request.Nonce = nonce
				case "wrong binding":
					report.Request.Reservation = ""
				case "wrong deadline":
					report.Request.Deadline = report.Request.Deadline.Add(time.Minute)
				case "early completion":
					report.At = report.At.Add(-time.Hour)
				case "oversized":
					_, _ = fmt.Fprintln(conn, strings.Repeat("x", 70000))
					return
				}
			}
			payload, _ := json.Marshal(report)
			if phase == 1 {
				switch fault {
				case "missing spend":
					payload = bytes.Replace(payload, []byte(`"spent_micros":17,`), nil, 1)
				case "duplicate":
					payload = bytes.Replace(payload, []byte(`"spent_micros":17`), []byte(`"spent_micros":18,"spent_micros":17`), 1)
				}
			}
			sig := ed25519.Sign(key, payload)
			if (phase == 0 && fault == "bad reservation signature") || (phase == 1 && fault == "bad completion signature") {
				sig[0] ^= 1
			}
			proof, _ := json.Marshal(struct {
				Report    json.RawMessage `json:"report"`
				Signature []byte          `json:"signature"`
			}{payload, sig})
			if phase == 0 {
				reservation = proof
			}
			if _, err := fmt.Fprintln(conn, string(proof)); err != nil {
				return
			}
		}
	}()
	return runtime
}

func TestOrderMeterV2Lookup(t *testing.T) {
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runtime := OrderRuntime{
		SocketPath: filepath.Join(dir, "meter.sock"), ObserverKey: pub,
		PolicyDigest: "sha256:" + strings.Repeat("a", 64), TimeoutSeconds: 5, Model: meterModel,
	}
	listener, err := net.Listen("unix", runtime.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { _ = listener.Close(); <-done })
	sign := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Error(err)
			return nil
		}
		return ed25519.Sign(key, raw)
	}
	go func() {
		defer close(done)
		// Connection one meters the work and loses the completion reply after
		// the charge has been recorded.
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		in := bufio.NewReader(conn)
		line, err := in.ReadBytes('\n')
		if err != nil {
			return
		}
		var first meterRequest
		if json.Unmarshal(line, &first) != nil {
			t.Error("malformed meter request")
			conn.Close()
			return
		}
		report := meterReport{Request: first, At: time.Now().UTC(), ReservedMicros: 40, Cost: "reserved", Integrity: "armed", Behavior: "armed"}
		reservation := meterProof{Report: report, Signature: sign(report)}
		reservationRaw, _ := json.Marshal(reservation)
		if _, err = fmt.Fprintln(conn, string(reservationRaw)); err != nil {
			conn.Close()
			return
		}
		line, err = in.ReadBytes('\n')
		if err != nil {
			conn.Close()
			return
		}
		var second meterRequest
		if json.Unmarshal(line, &second) != nil || second.Reservation != digestOfBytes(reservationRaw) {
			t.Error("completion request did not bind the reservation")
			conn.Close()
			return
		}
		completion := meterReport{Request: second, At: time.Now().UTC(), ReservedMicros: 40, SpentMicros: 17, Cost: "reconciled", Integrity: "pass", Behavior: "pass"}
		usage := OrderUsage{Reservation: reservation, Completion: meterProof{Report: completion, Signature: sign(completion)}}
		conn.Close()

		// Connection two returns the stored final pair under a fresh challenge.
		conn, err = listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		in = bufio.NewReader(conn)
		line, err = in.ReadBytes('\n')
		if err != nil {
			return
		}
		var lookup meterLookupRequest
		if json.Unmarshal(line, &lookup) != nil || lookup.Version != meterLookupVersion || lookup.Mode != meterLookupMode ||
			lookup.CubeID != "trusted-cube" || lookup.PolicyDigest != runtime.PolicyDigest ||
			lookup.TokenDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(meterToken))) ||
			lookup.ModelDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(meterModel))) ||
			lookup.LimitMicros != 50 || len(lookup.Nonce) != 32 || !lookup.Deadline.After(time.Now()) {
			t.Error("unbound meter lookup request")
			return
		}
		reply := meterLookupReport{Request: lookup, At: time.Now().UTC(), Found: true, Usage: usage}
		raw, _ := json.Marshal(reply)
		proof := meterLookupProof{Report: reply, Signature: ed25519.Sign(key, append([]byte(meterLookupDomain), raw...))}
		encoded, _ := json.Marshal(proof)
		_, _ = fmt.Fprintln(conn, string(encoded))
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	usage, err := runtime.Meter(ctx, "trusted-cube", meterToken, meterModel, 50, func(context.Context) error { return nil })
	if err == nil {
		t.Fatalf("a dropped completion reply was accepted: %+v", usage)
	}
	recovered, err := runtime.LookupUsage(ctx, "trusted-cube", meterToken, meterModel, 50)
	if err != nil {
		t.Fatalf("authoritative lookup by original lease: %v", err)
	}
	if recovered.Completion.Report.SpentMicros != 17 || recovered.Reservation.Report.ReservedMicros != 40 {
		t.Fatalf("lookup did not recover the signed final pair: %+v", recovered)
	}
	if err = runtime.VerifyUsage(recovered, "trusted-cube", meterToken, meterModel, 50); err != nil {
		t.Fatalf("recovered pair does not verify: %v", err)
	}
}
