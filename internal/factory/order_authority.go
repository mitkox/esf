package factory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
)

// Approval policy applies before dispatch as well as after inspecting the
// combined change. A low-risk work type never waives the order's own roles.
func (d *OrderDesk) approvalFloor(risk RiskPolicySnapshot) (int, error) {
	p := d.policy
	decision := risk.Provisional(p.WorkType, p.Project, p.Environment)
	if decision.FailClosed || !p.MaxRisk.Valid() || decision.Tier.Rank() > p.MaxRisk.Rank() {
		return 0, errors.New("work type or environment exceeds the approved risk policy")
	}
	required := max(1, decision.RequiredApprovals)
	for _, roles := range []map[string]int{p.Approvals.Start, p.Approvals.Final} {
		seats := 0
		for _, n := range roles {
			seats += n
		}
		if seats < required {
			return 0, errors.New("review roles do not meet the provisional approval minimum")
		}
	}
	return required, nil
}

func (v OrderVote) current(now time.Time, lifetime time.Duration) bool {
	return now.Before(v.Event.Challenge.ExpiresAt) && now.Before(v.Event.ConfirmedAt.Add(lifetime))
}

func (d *OrderDesk) ownsQuestion(s WorkOrder, user, question string) bool {
	if s.Stage != "Draft" || user == "" {
		return false
	}
	for _, q := range s.Draft.Questions {
		if question != "" && q.ID != question || s.Choices[q.ID] != "" {
			continue
		}
		for _, src := range q.Sources {
			team, _, _ := strings.Cut(src, "/")
			if s.Inputs[team].Owner == user {
				return true
			}
		}
	}
	return false
}

func (d *OrderDesk) resolution(s WorkOrder, user string, answer OrderAnswer) (string, error) {
	if answer.Question != "" && d.ownsQuestion(s, user, answer.Question) {
		for _, q := range s.Draft.Questions {
			if q.ID == answer.Question && slices.Contains(q.Choices, answer.Choice) {
				return digestOf(q), nil
			}
		}
	}
	return "", errors.New("an unresolved question needs a listed choice from an affected owner")
}

// The proof gateway must check the detail view and every attachment. Only
// identifiers and content digests leave the coordinator.
type orderProofRequest struct {
	Version  string            `json:"version"`
	Nonce    string            `json:"nonce"`
	Deadline time.Time         `json:"deadline"`
	Project  string            `json:"project"`
	Order    string            `json:"order"`
	Subject  string            `json:"subject"`
	User     string            `json:"user"`
	Role     string            `json:"role"`
	Tenant   string            `json:"tenant"`
	Teams    string            `json:"teams"`
	GitHub   string            `json:"github"`
	Evidence map[string]string `json:"evidence"`
}

type orderProofAuthority interface {
	confirmProof(context.Context, orderProofRequest) (string, error)
}

type orderProofGateway struct {
	socket string
	key    ed25519.PublicKey
}

// Use a single fresh connection for each request. The only affirmative
// response is a 64-byte signature over the exact request with a distinct
// domain. No response is usable as a private console read credential.
func (g orderProofGateway) confirmProof(ctx context.Context, req orderProofRequest) (string, error) {
	denied := errors.New("current work order evidence access not established")
	if !filepath.IsAbs(g.socket) || len(g.key) != ed25519.PublicKeySize {
		return "", denied
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", g.socket)
	if err != nil {
		return "", denied
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	body := orderJSON(req)
	if _, err := conn.Write(append(body, '\n')); err != nil {
		return "", denied
	}
	var sig [ed25519.SignatureSize]byte
	if _, err = io.ReadFull(conn, sig[:]); err != nil || ctx.Err() != nil || !time.Now().Before(req.Deadline) ||
		!ed25519.Verify(g.key, append([]byte("esf.order-proof.allow.v1\n"), body...), sig[:]) {
		return "", denied
	}
	return digestOfBytes(sig[:]), nil
}

func (d *OrderDesk) proofAccess(ctx context.Context, a OrderAuthority, s WorkOrder, user, role string) (string, error) {
	attachments := map[string]string{"sources.json": digestOf(s.Inputs)}
	if !s.Scope.IsZero() {
		attachments["scope.json"] = digestOf(s.Scope)
	}
	if !s.Candidate.IsZero() {
		var candidate evidence.OrderCandidate
		if err := evidence.VerifyOrderSeal(s.Candidate, "candidate", d.verification(s).PublicKeys, &candidate); err != nil {
			return "", err
		}
		attachments["candidate.json"] = digestOf(s.Candidate)
		for name, digest := range candidate.Manifest {
			if _, duplicate := attachments[name]; duplicate {
				return "", errors.New("conflicting order proof name")
			}
			attachments[name] = digest
		}
	}
	gateway, ok := a.(orderProofAuthority)
	if !ok {
		gateway = orderProofGateway{d.policy.Approvals.ProofSocket, d.ReadKey()}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var nonce [16]byte
	rand.Read(nonce[:])
	person := d.policy.Approvals.People[user]
	return gateway.confirmProof(ctx, orderProofRequest{
		Version: "esf.order-proof.v1", Nonce: hex.EncodeToString(nonce[:]), Deadline: deadline.UTC(),
		Project: s.Project, Order: s.ID, Subject: orderSubject(s), User: user, Role: role,
		Tenant: d.policy.Approvals.Tenant, Teams: person.Teams, GitHub: person.GitHub, Evidence: attachments,
	})
}

// trialReviewer resolves one live trial assignment against the operator's
// person registry. A trial observer holds the dedicated trial role or the
// assigned role; an unregistered, unlinked or revoked person cannot launch or
// keep satisfying a trial, and the next launch or acceptance check denies
// without a restart.
func (d *V2Desk) trialReviewer(assignment evidence.OrderV2TrialAssignment) (OrderPerson, error) {
	if d == nil || assignment.Reviewer == "" || assignment.Role == "" {
		return OrderPerson{}, errors.New("trial assignment is missing its reviewer or role")
	}
	person, ok := d.policy.Approvals.People[assignment.Reviewer]
	if !ok || person.GitHub == "" || person.Teams == "" {
		return OrderPerson{}, errors.New("trial reviewer is not a currently linked person: " + assignment.Reviewer)
	}
	if !slices.Contains(person.Roles, V2RoleTrial) && !slices.Contains(person.Roles, assignment.Role) {
		return OrderPerson{}, errors.New("trial reviewer no longer holds the trial role: " + assignment.Reviewer)
	}
	return person, nil
}
