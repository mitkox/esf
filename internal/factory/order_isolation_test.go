package factory

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

func TestOrderIsolation(t *testing.T) {
	for _, fault := range []string{
		"none", "disabled", "observer absent", "wrong uid", "failed control",
		"reachable metadata", "reachable canary", "probe timed out", "client unavailable",
		"missing denial", "contradictory denial", "wrong control decision", "wrong cube",
		"wrong policy", "wrong destination", "wrong port", "old attempt", "stale", "future",
		"bad signature", "extra decision",
	} {
		t.Run(fault, func(t *testing.T) {
			// Keep the socket name below the Unix path limit, even with a long test name.
			dir, err := os.MkdirTemp("", "esf-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			gate := OrderIsolation{
				UID: 1000, PublicKey: pub, SocketPath: filepath.Join(dir, "observer.sock"),
				ControlURL: "https://allowed.test/health",
			}
			policy := "sha256:" + strings.Repeat("a", 64)
			if fault == "disabled" {
				gate.Hardening.EgressProbe = boolPtr(false)
			}
			events := make(chan isolationObservation, 3)
			if fault != "observer absent" {
				serveIsolationProbe(t, gate.SocketPath, policy, priv, events, fault, nil)
			}
			fake := sandbox.NewFake()
			fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
				if slices.Equal(cmd.Argv, []string{"id", "-u"}) {
					if fault == "wrong uid" {
						return sandbox.Execution{Stdout: "1001\n"}, nil
					}
					return sandbox.Execution{Stdout: "1000\n"}, nil
				}
				p := slices.Index(cmd.Argv, "--local-port")
				if p < 0 || p+1 >= len(cmd.Argv) || cmd.Argv[0] != "curl" {
					t.Fatalf("unexpected guest command %v", cmd.Argv)
				}
				port, err := strconv.Atoi(cmd.Argv[p+1])
				if err != nil {
					t.Fatal(err)
				}
				url := cmd.Argv[len(cmd.Argv)-1]
				verdict := "deny"
				if url == gate.ControlURL {
					verdict = "allow"
				} else if url != DefaultMetadataProbeURL && url != DefaultEgressCanaryURL {
					t.Fatalf("unexpected destination %q", url)
				}
				events <- isolationObservation{Target: isolationTarget{URL: url, SourcePort: port}, Verdict: verdict, At: time.Now().UTC()}
				switch {
				case fault == "probe timed out":
					return sandbox.Execution{TimedOut: true}, nil
				case fault == "client unavailable":
					return sandbox.Execution{ExitCode: 127}, nil
				case fault == "reachable metadata" && url == DefaultMetadataProbeURL,
					fault == "reachable canary" && url == DefaultEgressCanaryURL:
					return sandbox.Execution{Stdout: "401 1"}, nil
				case url == gate.ControlURL && fault != "failed control":
					return sandbox.Execution{Stdout: "204 1"}, nil
				default:
					// Even a timeout needs a matching signed denial.
					return sandbox.Execution{ExitCode: 28, Stdout: "000 0"}, nil
				}
			}
			sb, err := fake.Create(t.Context(), sandbox.Spec{})
			if err != nil {
				t.Fatal(err)
			}
			record, err := gate.Measure(t.Context(), sb, policy)
			if fault == "none" {
				if err != nil {
					t.Fatal(err)
				}
				if record.UID != 1000 || record.Report.CubeID != sb.ID() || record.Report.PolicyDigest != policy ||
					record.Report.Attempt == "" || len(record.Report.Observations) != 3 || len(record.Signature) != ed25519.SignatureSize {
					t.Fatalf("incomplete evidence %+v", record)
				}
			} else if err == nil {
				t.Fatalf("accepted %s: %+v", fault, record)
			}
			if fault == "disabled" && len(fake.Commands(sb.ID())) != 0 {
				t.Fatal("disabled probe ran a guest command")
			}
		})
	}
}

func serveIsolationProbe(t *testing.T, path, policy string, key ed25519.PrivateKey, events <-chan isolationObservation, fault string, onFinish func()) {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return // Refused before opening an observation window.
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		input := bufio.NewReader(conn)
		line, err := input.ReadBytes('\n')
		var request isolationRequest
		if err != nil || json.Unmarshal(line, &request) != nil || request.Version != "esf.order-isolation.v1" ||
			request.Attempt == "" || len(request.Targets) != 3 {
			t.Errorf("invalid observer request %q", line)
			return
		}
		if _, err := fmt.Fprintln(conn, "ready"); err != nil {
			return
		}
		if end, err := input.ReadString('\n'); err != nil || end != "finish\n" {
			return // Guest result already blocked admission.
		}
		report := isolationReport{
			Version: request.Version, CubeID: request.CubeID, Attempt: request.Attempt, PolicyDigest: policy,
		}
		for _, target := range request.Targets {
			select {
			case observed := <-events:
				if observed.Target != target || target.SourcePort < 1024 {
					t.Errorf("guest contacted %+v, observer expected %+v", observed.Target, target)
					return
				}
				report.Observations = append(report.Observations, observed)
			default:
				t.Errorf("absent probe for %+v", target)
				return
			}
		}
		obs := report.Observations
		switch fault {
		case "missing denial":
			report.Observations = obs[:2]
		case "contradictory denial":
			obs[2].Verdict = "allow"
		case "wrong control decision":
			obs[0].Verdict = "deny"
		case "wrong cube":
			report.CubeID = "another-cube"
		case "wrong policy":
			report.PolicyDigest = "sha256:" + strings.Repeat("b", 64)
		case "wrong destination":
			obs[2].Target.URL = obs[1].Target.URL
		case "wrong port":
			obs[2].Target.SourcePort++
		case "old attempt":
			report.Attempt = "old"
		case "stale":
			obs[1].At = obs[1].At.Add(-time.Hour)
		case "future":
			obs[1].At = obs[1].At.Add(time.Hour)
		case "extra decision":
			report.Observations = append(obs, obs[1])
		}
		payload, err := json.Marshal(report)
		if err != nil {
			t.Error(err)
			return
		}
		proof := isolationProof{Report: report, Signature: ed25519.Sign(key, payload)}
		if fault == "bad signature" {
			proof.Signature[0] ^= 1
		}
		if err := json.NewEncoder(conn).Encode(proof); err != nil {
			t.Error(err)
			return
		}
		if onFinish != nil {
			serveOrderIntegrationMeter(t, listener, key, request.CubeID, policy, onFinish)
		}
	}()
}
