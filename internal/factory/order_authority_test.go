package factory

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/spec"
	"github.com/mitkox/esf/internal/tomlx"
)

func TestOrderAuthorityRiskFloor(t *testing.T) {
	for _, tc := range []struct {
		work         string
		max          RiskTier
		start, final int
		valid        bool
	}{
		{"undeclared", RiskTierHigh, 2, 2, false},
		{"release", RiskTierHumanApproval, 2, 2, false},
		{"release", RiskTierHigh, 1, 2, false},
		{"release", RiskTierHigh, 2, 1, false},
		{"release", RiskTierHigh, 2, 2, true},
	} {
		d, key, _ := grantFixture(t)
		s, seq := orderReviewState(t, d)
		d.policy.WorkType, d.policy.MaxRisk = tc.work, tc.max
		d.policy.Approvals.Start["owner"], d.policy.Approvals.Final["review"] = tc.start, tc.final
		s.Policy = digestOf(d.policy)
		if err := d.freeze(&s); (err == nil) != tc.valid {
			t.Errorf("freeze %+v returned %v", tc, err)
		}
		if tc.valid {
			if err := d.journal.append(s.ID, seq, "high-risk", s); err != nil {
				t.Fatal(err)
			}
			if stage, err := orderReviewVote(t, d, key, "r1", "owner", "authorize", OrderAnswer{}); err != nil || stage != "SpecReview" {
				t.Fatal(stage, err)
			}
			s, _ = orderReviewState(t, d)
			if err := d.begin(&s); err == nil || s.Stage == "Running" {
				t.Fatal("one vote started work requiring two")
			}
		}
	}
}

func TestOrderAuthorityPhaseFunding(t *testing.T) {
	d, _, _ := grantFixture(t)
	s, _ := orderReviewState(t, d)
	for _, budget := range []int64{1, 2, 3} {
		d.policy.Limits.VerificationMicros = budget
		if err := d.freeze(&s); (err == nil) != (budget == 3) {
			t.Errorf("verification budget %d returned %v", budget, err)
		}
		if budget == 3 {
			for _, phase := range []string{"builder", "target", "verifier"} {
				if d.limitFor(phase) != 1 {
					t.Errorf("verification budget omitted %s", phase)
				}
			}
		}
	}
}

func TestOrderAuthorityLifetime(t *testing.T) {
	d, key, a := grantFixture(t)
	s, seq := orderReviewState(t, d)
	p := riskTestPolicy()
	p.ApprovalLifetime = tomlx.FromStd(time.Minute)
	d.cfg.Policies["standard"] = p
	if err := d.freeze(&s); err != nil {
		t.Fatal(err)
	}
	if err := d.journal.append(s.ID, seq, "short-validity", s); err != nil {
		t.Fatal(err)
	}
	authorizeFixture(t, d, key, a)
	s, _ = orderReviewState(t, d)
	if !s.Expires.Equal(s.Grant[0].Event.ConfirmedAt.Add(time.Minute)) {
		t.Errorf("execution exceeds the first approval deadline: %v", s.Expires)
	}
	s.Stage, s.Review.Votes = "SpecReview", s.Grant
	at := time.Now().UTC().Add(-2 * time.Minute)
	c, err := chat.NewOrderChallenge(s.Grant[0].Event.Challenge.Binding, at, chat.DefaultCardExpiry, d.journal.key)
	if err != nil {
		t.Fatal(err)
	}
	s.Review.Votes[0].Event = confirmOrderAt(t, c, "authorize", key, at)
	if err := chat.VerifyOrderEvent(s.Review.Votes[0].Event, c, d.journal.pub, d.policy.Approvals.GatewayKey, time.Now(), chat.DefaultReplayWindow); err != nil {
		t.Fatalf("the invitation must remain valid while the vote expires: %v", err)
	}
	if ok, _ := d.quorum(t.Context(), a, &s, d.policy.Approvals.Start); ok {
		t.Error("expired vote contributed to quorum")
	}
}

func TestOrderAuthorityDraftOwner(t *testing.T) {
	d, _, a := grantFixture(t)
	s, seq := orderReviewState(t, d)
	s.resetDraft()
	d.policy.Approvals.People["owner"] = OrderPerson{Teams: "team-owner", GitHub: "operator", Roles: []string{"owner"}}
	s.Policy = digestOf(d.policy)
	s.Draft.Questions = []spec.Question{{ID: "scope", Description: "Which key?", Sources: []string{"product/unique"}, Choices: []string{"A", "B"}}}
	if err := d.journal.append(s.ID, seq, "owner-question", s); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ user, question, choice string }{
		{"r1", "scope", "A"}, {"owner", "", "A"}, {"owner", "other", "A"}, {"owner", "scope", "missing"},
	} {
		if _, err := d.Issue(t.Context(), a, s.ID, tc.user, "owner", OrderAnswer{Question: tc.question, Choice: tc.choice}); err == nil {
			t.Errorf("issued unusable challenge %+v", tc)
		}
	}
}

func TestOrderAuthorityMissingGateway(t *testing.T) {
	d, _, a := grantFixture(t)
	// A bare repository authority does not supply proof gateway access.
	if _, err := d.Issue(t.Context(), struct{ OrderAuthority }{a}, "meter", "r1", "owner", OrderAnswer{}); err == nil {
		t.Fatal("issued a challenge while the proof gateway was unavailable")
	}
}

func TestOrderAuthorityLostProof(t *testing.T) {
	d, key, a := grantFixture(t)
	if stage, err := orderReviewVote(t, d, key, "r1", "owner", "authorize", OrderAnswer{}); err != nil || stage != "SpecReview" {
		t.Fatal(stage, err)
	}
	c, err := d.Issue(t.Context(), a, "meter", "r2", "owner", OrderAnswer{})
	if err != nil {
		t.Fatal(err)
	}
	a.revokeProof = "r1"
	res := OrderResponse{Event: confirmOrder(t, c, "authorize", key)}
	if _, err := d.Decide(t.Context(), a, "meter", res); err == nil {
		t.Fatal("prior vote counted after revocation")
	}
	if s, _ := orderReviewState(t, d); s.Stage != "SpecReview" || len(s.Grant) != 0 {
		t.Fatal("execution authorized without proof access")
	}
	a.revokeProof = ""
	if stage, err := d.Decide(t.Context(), a, "meter", res); err != nil || stage != "Running" {
		t.Fatal(stage, err)
	}
	if err := testPackage(t, d, false); err != nil {
		t.Fatal(err)
	}
	c, err = d.Issue(t.Context(), a, "meter", "r1", "review", OrderAnswer{})
	if err != nil {
		t.Fatal(err)
	}
	a.revokeProof = "r1"
	if _, err = d.Decide(t.Context(), a, "meter", OrderResponse{Event: confirmOrder(t, c, "attest", key)}); err == nil {
		t.Fatal("counted an attestation without proof access")
	}
}

func TestOrderAuthorityGateway(t *testing.T) {
	d, key, a := grantFixture(t)
	authorizeFixture(t, d, key, a)
	if err := testPackage(t, d, false); err != nil {
		t.Fatal(err)
	}
	s, _ := orderReviewState(t, d)
	view, err := d.View(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	artifacts := map[string]string{}
	for _, file := range view.Artifacts {
		artifacts[file["name"].(string)] = file["digest"].(string)
	}
	dir, err := os.MkdirTemp("", "proof-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	d.policy.Approvals.ProofSocket = filepath.Join(dir, "read.sock")
	// This fixture exercises the legacy Teams-gateway deployment whose proof
	// service signed acknowledgements with the read key. That fallback is only
	// allowed when the policy explicitly selects legacy-read.
	d.policy.Approvals.ProofKeyMode = ProofKeyModeLegacyRead
	server, err := net.ListenUnix("unix", &net.UnixAddr{Name: d.policy.Approvals.ProofSocket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	transport := struct{ OrderAuthority }{a}
	var prior []byte
	for _, mode := range []string{"allow", "replay", "wrong-subject", "wrong-role", "wrong-person", "wrong-project", "missing-file", "wrong-key", "denied", "cancel"} {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			_, err := d.proofAccess(ctx, transport, s, "r1", "review")
			done <- err
		}()
		conn, err := server.AcceptUnix()
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		var req orderProofRequest
		if err != nil || json.Unmarshal(line, &req) != nil || req.Version != "esf.order-proof.v1" || len(req.Nonce) != 32 || req.Subject != s.Candidate.Digest ||
			req.User != "r1" || req.Role != "review" || req.Teams != "a" || req.GitHub != "first" || req.Project != s.Project || req.Order != s.ID ||
			req.Evidence["proof-once.bin"] != digestOfBytes([]byte(`{"Actual":"one","ID":"once","Unit":"row"}`)) || !maps.Equal(req.Evidence, artifacts) {
			cancel()
			conn.Close()
			t.Fatalf("invalid proof request: %s", line)
		}
		signer := d.journal.key
		switch mode {
		case "wrong-subject":
			req.Subject = s.Scope.Digest
		case "wrong-role":
			req.Role = "owner"
		case "wrong-person":
			req.User = "r2"
		case "wrong-project":
			req.Project = "other"
		case "missing-file":
			delete(req.Evidence, "proof-once.bin")
		case "wrong-key":
			signer = key
		case "cancel":
			cancel()
		}
		sig := ed25519.Sign(signer, append([]byte("esf.order-proof.allow.v1\n"), orderJSON(req)...))
		switch mode {
		case "replay":
			sig = prior
		case "allow":
			prior = sig
		case "denied":
			sig = []byte("denied")
		}
		if mode != "cancel" {
			_, _ = conn.Write(sig)
			_ = conn.CloseWrite()
		}
		err = <-done
		cancel()
		conn.Close()
		if (err == nil) != (mode == "allow") {
			t.Errorf("%s returned %v", mode, err)
		}
	}
}

// ── V2 decision authority (U7) ──────────────────────────────────────────────

func TestV2AuthorityRechecksRegistryRiskAndProof(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	route := f.scopeRoute(t, "route-scope")
	proposal, err := f.desk.ProposalStatus(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	reviewer := v2RouteAssignment(t, route, "reviewer")
	subject := route.SubjectDigest
	// The recorded requester and every linked or sponsor alias are refused.
	for _, person := range []string{"alice", "alias", "sponsor"} {
		if _, err := f.desk.v2Authority(t.Context(), f.access, f.order, proposal.Frozen, proposal.Envelope, person, "reviewer", subject); !errors.Is(err, errV2DecisionIneligible) {
			t.Errorf("requester or sponsor alias %q was eligible: %v", person, err)
		}
	}
	// A person registered for another role is refused.
	if _, err := f.desk.v2Authority(t.Context(), f.access, f.order, proposal.Frozen, proposal.Envelope, "bob", "reviewer", subject); !errors.Is(err, errV2DecisionIneligible) {
		t.Errorf("unassigned role was eligible: %v", err)
	}
	// Current repository permission and proof access are rechecked.
	if _, err := f.desk.v2Authority(t.Context(), f.access, f.order, proposal.Frozen, proposal.Envelope, reviewer.Owner, "reviewer", subject); err != nil {
		t.Fatal(err)
	}
	f.access.revoke = "first"
	if _, err := f.desk.v2Authority(t.Context(), f.access, f.order, proposal.Frozen, proposal.Envelope, reviewer.Owner, "reviewer", subject); !errors.Is(err, errV2DecisionIneligible) {
		t.Errorf("lost repository permission stayed eligible: %v", err)
	}
	f.access.revoke = ""
	f.access.revokeProof = "rev1"
	if _, err := f.desk.v2Authority(t.Context(), f.access, f.order, proposal.Frozen, proposal.Envelope, reviewer.Owner, "reviewer", subject); err == nil {
		t.Error("lost proof access stayed eligible")
	}
	f.access.revokeProof = ""
	f.access.readErr = true
	if _, err := f.desk.v2Authority(t.Context(), f.access, f.order, proposal.Frozen, proposal.Envelope, reviewer.Owner, "reviewer", subject); !errors.Is(err, errV2DecisionUnavailable) {
		t.Errorf("unavailable permission service did not deny: %v", err)
	}
	f.access.readErr = false
	// A work type above the operator ceiling denies every decision.
	release := riskTestPolicy()
	release.WorkTypes["feature"] = WorkTypeRisk{Tier: "high"}
	f.desk.cfg.Policies["standard"] = release
	if _, err := f.desk.v2Authority(t.Context(), f.access, f.order, proposal.Frozen, proposal.Envelope, reviewer.Owner, "reviewer", subject); err == nil {
		t.Fatal("a risk tier above the operator ceiling stayed eligible")
	}
	f.desk.cfg.Policies = riskTestConfig().Policies
	// Too few distinct seats cannot meet the provisional approval minimum.
	empty := proposal.Frozen
	empty.Roles = map[string][]string{}
	if _, err := f.desk.v2ApprovalFloor(empty); err == nil {
		t.Fatal("a scope without seats passed the risk floor")
	}
}

// ── U3: dedicated proof key and read-only proof verification ───────────────

// startTestProofServer serves one canonical proof request per connection and
// returns the exact bytes reply produces. It never inspects keys beyond the
// callback so tests can exercise allow, wrong-key and corrupt responses.
func startTestProofServer(t *testing.T, reply func(orderProofRequest) []byte) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "proof-client-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "proof.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			go func(conn *net.UnixConn) {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					return
				}
				var req orderProofRequest
				if json.Unmarshal(line[:len(line)-1], &req) != nil {
					return
				}
				if response := reply(req); len(response) > 0 {
					_, _ = conn.Write(response)
				}
			}(conn)
		}
	}()
	return socket
}

func signedProofReply(key ed25519.PrivateKey) func(orderProofRequest) []byte {
	return func(req orderProofRequest) []byte {
		body := orderJSON(req)
		return ed25519.Sign(key, append([]byte(OrderProofAllowDomain), body...))
	}
}

func TestOrderAuthorityDedicatedProofKey(t *testing.T) {
	proofPub, proofPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d, _, a := grantFixture(t)
	s, _ := orderReviewState(t, d)
	transport := struct{ OrderAuthority }{a}
	readKey := d.journal.key

	// Refusals happen before any socket connection is attempted.
	for _, tc := range []struct {
		name    string
		mutate  func()
		wantErr string
	}{
		{"unset mode", func() { d.policy.Approvals.ProofKey = nil; d.policy.Approvals.ProofKeyMode = "" }, "explicitly dedicated"},
		{"invalid mode", func() { d.policy.Approvals.ProofKey = nil; d.policy.Approvals.ProofKeyMode = "read" }, "explicitly dedicated"},
		{"dedicated without key", func() { d.policy.Approvals.ProofKey = nil; d.policy.Approvals.ProofKeyMode = ProofKeyModeDedicated }, "dedicated proof key is missing"},
		{"dedicated reuses read key", func() {
			d.policy.Approvals.ProofKey = append([]byte(nil), d.policy.ReadPublicKey...)
			d.policy.Approvals.ProofKeyMode = ProofKeyModeDedicated
		}, "must differ from the read key"},
		{"legacy pins proof key", func() {
			d.policy.Approvals.ProofKey = proofPub
			d.policy.Approvals.ProofKeyMode = ProofKeyModeLegacyRead
		}, "must not pin a dedicated proof key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d.policy.Approvals.ProofSocket = filepath.Join(t.TempDir(), "missing.sock")
			tc.mutate()
			_, err := d.proofAccess(t.Context(), transport, s, "r1", "review")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("proofAccess = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
	// Dedicated mode verifies only the proof key. Corrupt, short and empty
	// replies fail closed as well.
	d.policy.Approvals.ProofKey = proofPub
	d.policy.Approvals.ProofKeyMode = ProofKeyModeDedicated
	for _, tc := range []struct {
		name  string
		reply func(orderProofRequest) []byte
		allow bool
	}{
		{"proof key", signedProofReply(proofPriv), true},
		{"read key", signedProofReply(readKey), false},
		{"short response", func(orderProofRequest) []byte { return make([]byte, 16) }, false},
		{"zero signature", func(orderProofRequest) []byte { return make([]byte, ed25519.SignatureSize) }, false},
		{"empty response", func(orderProofRequest) []byte { return nil }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d.policy.Approvals.ProofSocket = startTestProofServer(t, tc.reply)
			proof, err := d.proofAccess(t.Context(), transport, s, "r1", "review")
			if (err == nil) != tc.allow || (tc.allow && proof == "") {
				t.Fatalf("proofAccess = %q, %v; allow=%v", proof, err, tc.allow)
			}
		})
	}
	// The legacy marker keeps the old read-key verification path explicit.
	d.policy.Approvals.ProofKey = nil
	d.policy.Approvals.ProofKeyMode = ProofKeyModeLegacyRead
	d.policy.Approvals.ProofSocket = startTestProofServer(t, signedProofReply(readKey))
	if _, err := d.proofAccess(t.Context(), transport, s, "r1", "review"); err != nil {
		t.Fatalf("explicit legacy-read proof access: %v", err)
	}
}

func TestV2ProofAccessUsesCentralProofKey(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	readPub, readPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	proofPub, proofPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.desk.policy.ReadPublicKey = readPub
	route := f.scopeRoute(t, "route-proof-key")
	proposal, err := f.desk.ProposalStatus(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	reviewer := v2RouteAssignment(t, route, "reviewer")
	transport := struct{ OrderAuthority }{f.access}
	call := func(t *testing.T) (string, error) {
		t.Helper()
		return f.desk.v2ProofAccess(t.Context(), transport, order, reviewer.Owner, reviewer.Role, route.SubjectDigest, proposal.Frozen)
	}
	// Dedicated mode accepts the proof key and rejects the read key.
	f.desk.policy.Approvals.ProofKey = proofPub
	f.desk.policy.Approvals.ProofKeyMode = ProofKeyModeDedicated
	f.desk.policy.Approvals.ProofSocket = startTestProofServer(t, signedProofReply(proofPriv))
	if proof, err := call(t); err != nil || proof == "" {
		t.Fatalf("dedicated v2ProofAccess = %q, %v", proof, err)
	}
	f.desk.policy.Approvals.ProofSocket = startTestProofServer(t, signedProofReply(readPriv))
	if _, err := call(t); err == nil {
		t.Fatal("V2 proof access accepted a read-key acknowledgement in dedicated mode")
	}
	// Dedicated without a proof key, unset and invalid modes refuse before dialing.
	for _, tc := range []struct {
		name   string
		mutate func()
		want   string
	}{
		{"dedicated without key", func() {
			f.desk.policy.Approvals.ProofKey = nil
			f.desk.policy.Approvals.ProofKeyMode = ProofKeyModeDedicated
		}, "dedicated proof key is missing"},
		{"unset", func() { f.desk.policy.Approvals.ProofKey = nil; f.desk.policy.Approvals.ProofKeyMode = "" }, "explicitly dedicated"},
		{"invalid", func() { f.desk.policy.Approvals.ProofKey = nil; f.desk.policy.Approvals.ProofKeyMode = "nope" }, "explicitly dedicated"},
		{"dedicated reuse", func() {
			f.desk.policy.Approvals.ProofKey = append([]byte(nil), readPub...)
			f.desk.policy.Approvals.ProofKeyMode = ProofKeyModeDedicated
		}, "must differ from the read key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.desk.policy.Approvals.ProofSocket = filepath.Join(t.TempDir(), "missing.sock")
			tc.mutate()
			if _, err := call(t); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("v2ProofAccess = %v, want error containing %q", err, tc.want)
			}
		})
	}
	// Explicit legacy-read mode falls back to the read key.
	f.desk.policy.Approvals.ProofKey = nil
	f.desk.policy.Approvals.ProofKeyMode = ProofKeyModeLegacyRead
	f.desk.policy.Approvals.ProofSocket = startTestProofServer(t, signedProofReply(readPriv))
	if proof, err := call(t); err != nil || proof == "" {
		t.Fatalf("legacy-read v2ProofAccess = %q, %v", proof, err)
	}
}

func TestV2CheckProofAccessRechecksCurrentState(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	proofPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.desk.policy.Approvals.ProofKey = proofPub
	f.desk.policy.Approvals.ProofKeyMode = ProofKeyModeDedicated
	route := f.scopeRoute(t, "route-check-proof")
	proposal, err := f.desk.ProposalStatus(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	request, ok, err := order.Request()
	if err != nil || !ok {
		t.Fatalf("fixture request = %v %v", ok, err)
	}
	reviewer := v2RouteAssignment(t, route, "reviewer")
	person := f.desk.policy.Approvals.People[reviewer.Owner]
	base := V2ProofCheck{
		Project: f.desk.Project(), Order: f.order.ID, Subject: route.SubjectDigest,
		User: reviewer.Owner, Role: reviewer.Role, Tenant: f.desk.policy.Approvals.Tenant,
		Teams: person.Teams, GitHub: person.GitHub,
		Evidence: map[string]string{"request.json": digestOf(request), "scope.json": proposal.Frozen.Digest},
	}
	if err := f.desk.CheckV2ProofAccess(base); err != nil {
		t.Fatalf("valid proof check: %v", err)
	}
	subjects, err := f.desk.V2ProofSubjects(f.order.ID)
	if err != nil || !slices.Equal([]string{route.SubjectDigest}, subjects) {
		t.Fatalf("V2ProofSubjects = %v, %v; want [%s]", subjects, err, route.SubjectDigest)
	}
	otherDigest := "sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct {
		name   string
		mutate func(*V2ProofCheck)
	}{
		{"wrong project", func(c *V2ProofCheck) { c.Project = "other" }},
		{"wrong order", func(c *V2ProofCheck) { c.Order = "other-order" }},
		{"wrong subject", func(c *V2ProofCheck) { c.Subject = proposal.Frozen.Digest }},
		{"missing evidence", func(c *V2ProofCheck) { delete(c.Evidence, "request.json") }},
		{"extra evidence", func(c *V2ProofCheck) { c.Evidence["extra.json"] = otherDigest }},
		{"wrong request digest", func(c *V2ProofCheck) { c.Evidence["request.json"] = otherDigest }},
		{"wrong scope digest", func(c *V2ProofCheck) { c.Evidence["scope.json"] = otherDigest }},
		{"unknown person", func(c *V2ProofCheck) { c.User = "unknown" }},
		{"wrong role", func(c *V2ProofCheck) { c.Role = "owner" }},
		{"wrong tenant", func(c *V2ProofCheck) { c.Tenant = "22222222-1234-4321-8123-123456789012" }},
		{"wrong teams", func(c *V2ProofCheck) { c.Teams = "someone-else" }},
		{"wrong github", func(c *V2ProofCheck) { c.GitHub = "someone-else" }},
		{"empty evidence", func(c *V2ProofCheck) { c.Evidence = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := base
			check.Evidence = maps.Clone(base.Evidence)
			tc.mutate(&check)
			if err := f.desk.CheckV2ProofAccess(check); err == nil {
				t.Fatalf("invalid proof check was accepted")
			}
		})
	}
	// A revoked role or unlinked identity fails on the next access check.
	original := f.desk.policy.Approvals.People[reviewer.Owner]
	revoked := original
	revoked.Roles = []string{"requester"}
	f.desk.policy.Approvals.People[reviewer.Owner] = revoked
	if err := f.desk.CheckV2ProofAccess(base); err == nil {
		t.Fatal("revoked role kept proof access")
	}
	unlinked := original
	unlinked.GitHub = ""
	f.desk.policy.Approvals.People[reviewer.Owner] = unlinked
	if err := f.desk.CheckV2ProofAccess(base); err == nil {
		t.Fatal("unlinked person kept proof access")
	}
	f.desk.policy.Approvals.People[reviewer.Owner] = original
	// A held order cannot use the scope subject.
	holdEvent := f.event(t, "hold", "hold-proof")
	if _, err := f.desk.Update(f.order.ID, holdEvent, func(o *V2Order) (string, error) {
		o.Hold = "operator hold"
		return "held", nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.desk.CheckV2ProofAccess(base); err == nil {
		t.Fatal("held order kept scope proof access")
	}
	// Candidate evidence must match the current candidate digest exactly.
	holdClear := f.event(t, "resume", "resume-proof")
	if _, err := f.desk.Update(f.order.ID, holdClear, func(o *V2Order) (string, error) {
		o.Hold = ""
		return "resumed", nil
	}); err != nil {
		t.Fatal(err)
	}
	candidatePub := "sha256:" + strings.Repeat("c", 64)
	candidateEvent := f.event(t, "candidate", "candidate-proof")
	if _, err := f.desk.Update(f.order.ID, candidateEvent, func(o *V2Order) (string, error) {
		o.Generation = 1
		if err := o.PutUnit(v2UnitCandidate, V2CandidateRef{Digest: candidatePub, Generation: 1}); err != nil {
			return "", err
		}
		return "candidate", nil
	}); err != nil {
		t.Fatal(err)
	}
	subjects, err = f.desk.V2ProofSubjects(f.order.ID)
	if err != nil || len(subjects) != 1 {
		t.Fatalf("V2ProofSubjects with candidate = %v, %v", subjects, err)
	}
	current := base
	current.Subject = subjects[0]
	current.Evidence = map[string]string{"request.json": digestOf(request), "scope.json": proposal.Frozen.Digest}
	if err := f.desk.CheckV2ProofAccess(current); err == nil {
		t.Fatal("proof check accepted a missing current candidate digest")
	}
	current.Evidence["candidate.json"] = otherDigest
	if err := f.desk.CheckV2ProofAccess(current); err == nil {
		t.Fatal("proof check accepted a mismatched candidate digest")
	}
	current.Evidence["candidate.json"] = candidatePub
	if err := f.desk.CheckV2ProofAccess(current); err != nil {
		t.Fatalf("proof check rejected current candidate evidence: %v", err)
	}
}

func TestV2ProofSubjectsCheckpointAndPackage(t *testing.T) {
	// Checkpoint decisions recompute the subject from the current sample.
	cf := v2DecisionFixtureFor(t)
	scopeRoute := cf.scopeRoute(t, "route-checkpoint-proof-scope")
	cf.authorizeScope(t, scopeRoute)
	cf.startRunning(t)
	checkpointRoute, err := cf.checkpointRoute(t, "route-checkpoint-proof", "1")
	if err != nil {
		t.Fatalf("checkpoint route: %v", err)
	}
	subjects, err := cf.desk.V2ProofSubjects(cf.order.ID)
	if err != nil || !slices.Contains(subjects, checkpointRoute.SubjectDigest) {
		t.Fatalf("checkpoint proof subjects = %v, %v; want %s", subjects, err, checkpointRoute.SubjectDigest)
	}
	checkpointAssignment := v2RouteAssignment(t, checkpointRoute, "operator")
	order, _, err := cf.desk.Load(cf.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := cf.desk.ProposalStatus(cf.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	request, ok, err := order.Request()
	if err != nil || !ok {
		t.Fatalf("checkpoint order request = %v, %v", ok, err)
	}
	evidence := map[string]string{
		"request.json": digestOf(request),
		"scope.json":   proposal.Frozen.Digest,
	}
	if candidate, current, candidateErr := order.CurrentCandidate(); candidateErr != nil {
		t.Fatal(candidateErr)
	} else if current {
		evidence["candidate.json"] = candidate.Digest
	}
	person := cf.desk.policy.Approvals.People[checkpointAssignment.Owner]
	checkpointCheck := V2ProofCheck{
		Project: cf.desk.Project(), Order: cf.order.ID, Subject: checkpointRoute.SubjectDigest,
		User: checkpointAssignment.Owner, Role: checkpointAssignment.Role,
		Tenant: cf.desk.policy.Approvals.Tenant, Teams: person.Teams, GitHub: person.GitHub,
		Evidence: evidence,
	}
	if err := cf.desk.CheckV2ProofAccess(checkpointCheck); err != nil {
		t.Fatalf("checkpoint proof check: %v", err)
	}
	// A held order keeps an open checkpoint subject answerable.
	holdEvent := cf.event(t, "hold", "hold-checkpoint-proof")
	if _, err := cf.desk.Update(cf.order.ID, holdEvent, func(o *V2Order) (string, error) {
		o.Hold = "operator hold"
		return "held", nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := cf.desk.CheckV2ProofAccess(checkpointCheck); err != nil {
		t.Fatalf("held order denied an open checkpoint subject: %v", err)
	}

	// Package review decisions recompute the subject from the sealed candidate.
	pf := newV2CloseFixture(t, 1, nil)
	packageRoute := pf.route("route-package-proof")
	subjects, err = pf.desk.V2ProofSubjects(pf.orderID)
	if err != nil || !slices.Contains(subjects, packageRoute.SubjectDigest) {
		t.Fatalf("package proof subjects = %v, %v; want %s", subjects, err, packageRoute.SubjectDigest)
	}
	order, _, err = pf.desk.Load(pf.orderID)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err = pf.desk.ProposalStatus(pf.orderID)
	if err != nil {
		t.Fatal(err)
	}
	request, ok, err = order.Request()
	if err != nil || !ok {
		t.Fatalf("package order request = %v, %v", ok, err)
	}
	candidate, current, err := order.CurrentCandidate()
	if err != nil || !current {
		t.Fatalf("package order candidate = %v, %v, %v", current, err, candidate.Digest)
	}
	packageAssignment := packageRoute.Assignments[0]
	packagePerson := pf.desk.policy.Approvals.People[packageAssignment.Owner]
	packageCheck := V2ProofCheck{
		Project: pf.desk.Project(), Order: pf.orderID, Subject: packageRoute.SubjectDigest,
		User: packageAssignment.Owner, Role: packageAssignment.Role,
		Tenant: pf.desk.policy.Approvals.Tenant, Teams: packagePerson.Teams, GitHub: packagePerson.GitHub,
		Evidence: map[string]string{
			"request.json":   digestOf(request),
			"scope.json":     proposal.Frozen.Digest,
			"candidate.json": candidate.Digest,
		},
	}
	if err := pf.desk.CheckV2ProofAccess(packageCheck); err != nil {
		t.Fatalf("package proof check: %v", err)
	}
	// A held order denies the package subject.
	holdEvent = pf.event("hold", "hold-package-proof")
	if _, err := pf.desk.Update(pf.orderID, holdEvent, func(o *V2Order) (string, error) {
		o.Hold = "operator hold"
		return "held", nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := pf.desk.CheckV2ProofAccess(packageCheck); err == nil {
		t.Fatal("held order kept package proof access")
	}
}
