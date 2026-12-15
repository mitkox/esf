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
