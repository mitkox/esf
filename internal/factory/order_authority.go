package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/mitkox/esf/internal/spec"
)

const (
	// ProofKeyModeDedicated verifies proof acknowledgements with the dedicated
	// Approvals.ProofKey.
	ProofKeyModeDedicated = "dedicated"
	// ProofKeyModeLegacyRead is the explicit compatibility marker for old
	// Teams-gateway deployments whose proof service signed with the read key.
	ProofKeyModeLegacyRead = "legacy-read"

	// OrderProofVersion and OrderProofAllowDomain are the exact proof wire
	// contract shared by the coordinator client and proof service.
	OrderProofVersion     = "esf.order-proof.v1"
	OrderProofAllowDomain = "esf.order-proof.allow.v1\n"
)

// proofKeyForMode resolves the proof verification key for an explicit mode.
// It never falls back unless the policy explicitly selects legacy-read.
func (a OrderApprovals) proofKeyForMode(readKey []byte) (ed25519.PublicKey, error) {
	switch a.ProofKeyMode {
	case ProofKeyModeDedicated:
		if len(a.ProofKey) == 0 {
			return nil, errors.New("dedicated proof key is missing")
		}
		if len(a.ProofKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("dedicated proof key has length %d, want %d", len(a.ProofKey), ed25519.PublicKeySize)
		}
		if len(readKey) == ed25519.PublicKeySize && bytes.Equal(a.ProofKey, readKey) {
			return nil, errors.New("dedicated proof key must differ from the read key")
		}
		return ed25519.PublicKey(slices.Clone(a.ProofKey)), nil
	case ProofKeyModeLegacyRead:
		if len(a.ProofKey) != 0 {
			return nil, errors.New("legacy-read proof mode must not pin a dedicated proof key")
		}
		if len(readKey) != ed25519.PublicKeySize {
			return nil, errors.New("legacy-read proof mode needs a valid read public key")
		}
		return ed25519.PublicKey(slices.Clone(readKey)), nil
	default:
		return nil, errors.New("proof key mode must be dedicated or legacy-read")
	}
}

// ProofVerificationKey resolves the proof acknowledgement verification key
// from the policy's explicit ProofKeyMode. Both V1 and V2 coordinator clients
// call it so the two paths cannot drift. An unset or invalid mode fails closed.
func (a OrderApprovals) ProofVerificationKey(readKey []byte) (ed25519.PublicKey, error) {
	if a.ProofKeyMode != ProofKeyModeDedicated && a.ProofKeyMode != ProofKeyModeLegacyRead {
		return nil, errors.New("proof key mode must be explicitly dedicated or legacy-read")
	}
	return a.proofKeyForMode(readKey)
}

// validateExplicitProofPolicy rejects malformed proof settings as soon as a
// policy is decoded. A completely unset proof configuration stays loadable for
// old deployments, but proof access itself refuses it until the operator
// selects dedicated or legacy-read explicitly.
func (a OrderApprovals) validateExplicitProofPolicy(readKey []byte) error {
	switch a.ProofKeyMode {
	case "":
		if len(a.ProofKey) != 0 {
			return errors.New("proof key requires the dedicated proof key mode")
		}
		return nil
	case ProofKeyModeDedicated:
		_, err := a.proofKeyForMode(readKey)
		return err
	case ProofKeyModeLegacyRead:
		if len(a.ProofKey) != 0 {
			return errors.New("legacy-read proof mode must not pin a dedicated proof key")
		}
		return nil
	default:
		return errors.New("proof key mode must be dedicated or legacy-read")
	}
}

// ValidateDedicatedProofPolicy verifies a policy for the local proof service:
// it must explicitly select the dedicated mode with a proof key distinct from
// the read key. New and lab V2 configurations must satisfy this.
func (p OrderPolicy) ValidateDedicatedProofPolicy() error {
	if p.Approvals.ProofKeyMode != ProofKeyModeDedicated {
		return errors.New("proof service requires proof key mode dedicated")
	}
	_, err := p.Approvals.proofKeyForMode(p.ReadPublicKey)
	return err
}

// proofGateway builds the socket proof client with the policy-selected key.
func (a OrderApprovals) proofGateway(readKey []byte) (orderProofGateway, error) {
	key, err := a.ProofVerificationKey(readKey)
	if err != nil {
		return orderProofGateway{}, err
	}
	return orderProofGateway{socket: a.ProofSocket, key: key}, nil
}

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
		!ed25519.Verify(g.key, append([]byte(OrderProofAllowDomain), body...), sig[:]) {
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
		resolved, err := d.policy.Approvals.proofGateway(d.ReadKey())
		if err != nil {
			return "", err
		}
		gateway = resolved
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var nonce [16]byte
	rand.Read(nonce[:])
	person := d.policy.Approvals.People[user]
	return gateway.confirmProof(ctx, orderProofRequest{
		Version: OrderProofVersion, Nonce: hex.EncodeToString(nonce[:]), Deadline: deadline.UTC(),
		Project: s.Project, Order: s.ID, Subject: orderSubject(s), User: user, Role: role,
		Tenant: d.policy.Approvals.Tenant, Teams: person.Teams, GitHub: person.GitHub, Evidence: attachments,
	})
}

// V2ProofReaderConfig configures the read-only V2 journal reader used by the
// local proof service. It carries no journal signing key and can mount the
// journal and audit roots read-only.
type V2ProofReaderConfig struct {
	Project       string
	PolicyFile    string
	PublicKeyFile string
	JournalRoot   string
	AuditRoot     string
	// ProfileFile is the V2 operator profile the proof service must load to
	// rebuild the scope-bound decision subject. Legacy proof readers leave it
	// empty.
	ProfileFile string
}

// OpenV2ProofDesk opens the V2 journal read-only for proof verification. It
// never loads a journal signing key and never creates or writes any path.
func OpenV2ProofDesk(cfg V2ProofReaderConfig) (*V2Desk, error) {
	if !orderName.MatchString(cfg.Project) {
		return nil, errors.New("proof service needs a valid project")
	}
	raw, err := secretfile.Read(cfg.PolicyFile, 2<<20)
	if err != nil {
		return nil, fmt.Errorf("proof service policy: %w", err)
	}
	var policy OrderPolicy
	if err = decodeOrder(raw, &policy); err != nil {
		return nil, fmt.Errorf("order policy: %w", err)
	}
	if policy.Project != cfg.Project || !orderName.MatchString(policy.Project) {
		return nil, errors.New("proof service policy names another project")
	}
	keys, err := evidence.LoadPublicKeys(cfg.PublicKeyFile)
	if err != nil || len(keys) != 1 {
		return nil, errors.New("proof service needs exactly one trusted order public key")
	}
	for _, dir := range []string{cfg.JournalRoot, cfg.AuditRoot} {
		if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
			return nil, errors.New("proof service journal roots must be absolute canonical paths")
		}
		real, err := filepath.EvalSymlinks(dir)
		st, statErr := os.Stat(dir)
		if err != nil || real != dir || statErr != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
			return nil, errors.New("proof service journal roots must be private canonical directories")
		}
	}
	if cfg.JournalRoot == cfg.AuditRoot {
		return nil, errors.New("proof service journal and audit roots must differ")
	}
	desk := &V2Desk{
		journal: v2Journal{root: cfg.JournalRoot, audit: cfg.AuditRoot, pub: keys[0]},
		policy:  policy,
		cfg:     Config{},
		now:     time.Now,
	}
	if profileFile := strings.TrimSpace(cfg.ProfileFile); profileFile != "" {
		if !filepath.IsAbs(profileFile) || filepath.Clean(profileFile) != profileFile {
			return nil, errors.New("proof service profile must be an absolute canonical path")
		}
		profile, err := LoadOrderV2Profile(profileFile)
		if err != nil {
			return nil, fmt.Errorf("proof service profile: %w", err)
		}
		proofCfg := Config{}
		proofCfg.Orders.V2ProfileFile = profileFile
		journalRoot := filepath.Clean(cfg.JournalRoot)
		ordersRoot := filepath.Dir(filepath.Dir(journalRoot))
		if filepath.Base(journalRoot) != "journal" || filepath.Base(ordersRoot) != "v2" ||
			filepath.Base(filepath.Dir(journalRoot)) != policy.Project {
			return nil, errors.New("proof service journal root is not a V2 project journal")
		}
		proofCfg.Orders.Root = filepath.Dir(ordersRoot)
		auditRoot := filepath.Clean(cfg.AuditRoot)
		if filepath.Base(auditRoot) != policy.Project || filepath.Base(filepath.Dir(auditRoot)) != "v2" {
			return nil, errors.New("proof service audit root is not a V2 project audit directory")
		}
		proofCfg.Orders.AuditRoot = filepath.Dir(filepath.Dir(auditRoot))
		proofCfg.Orders.Repositories = make([]string, 0, len(policy.Repositories))
		for _, repo := range policy.Repositories {
			proofCfg.Orders.Repositories = append(proofCfg.Orders.Repositories, repo.Source)
			if dir, ok := strings.CutPrefix(repo.Source, "local:"); ok {
				proofCfg.Repositories.LocalPaths = append(proofCfg.Repositories.LocalPaths, dir)
			}
		}
		proofCfg.ForgeConnector.GitHub = forge.DefaultGitHubConfig()
		if err = profile.ValidateAgainstPolicy(policy, proofCfg); err != nil {
			return nil, fmt.Errorf("proof service profile: %w", err)
		}
		desk.cfg = proofCfg
		desk.profile = &profile
	}
	return desk, nil
}

// V2ProofCheck is one proof-service request after canonical decoding, version,
// nonce and deadline validation. CheckV2ProofAccess independently rechecks the
// read-only journal, current subject, evidence digests, person, role and
// policy.
type V2ProofCheck struct {
	Project, Order, Subject, User, Role, Tenant, Teams, GitHub string
	Evidence                                                   map[string]string
}

// CheckV2ProofAccess verifies one proof request against current read-only
// state. It denies unknown, stale, revoked, held or mismatched access and
// never mutates the journal.
func (d *V2Desk) CheckV2ProofAccess(check V2ProofCheck) error {
	denied := errors.New("current proof access is not established")
	if d == nil || !orderName.MatchString(check.Project) || check.Project != d.policy.Project ||
		!orderName.MatchString(check.Order) || !evidenceDigestShapePattern.MatchString(check.Subject) ||
		check.User == "" || len(check.User) > 256 || check.Role == "" || len(check.Role) > 128 ||
		len(check.Evidence) == 0 || len(check.Evidence) > 64 {
		return denied
	}
	order, _, err := d.v2ViewLoad(check.Order)
	if err != nil || order.Project != check.Project || v2ClosedStage(order.Stage) {
		return denied
	}
	var proposal V2ProposalState
	if err = order.Unit(v2ProposalUnit, &proposal); err != nil {
		return denied
	}
	frozen, env := proposal.Frozen, proposal.Envelope
	if frozen.Digest == "" || !frozen.Sealed() || env.Digest == "" || !env.Sealed() ||
		frozen.Project != check.Project || env.Project != check.Project {
		return denied
	}
	person, ok := d.policy.Approvals.People[check.User]
	if !ok || person.Teams == "" || person.GitHub == "" ||
		strings.TrimSpace(person.Teams) != person.Teams || strings.TrimSpace(person.GitHub) != person.GitHub ||
		check.Tenant != d.policy.Approvals.Tenant || check.Teams != person.Teams || check.GitHub != person.GitHub ||
		!slices.Contains(person.Roles, check.Role) || !v2RoleHolder(env, check.User, check.Role) {
		return denied
	}
	if humans, humansErr := d.v2Reviewers(order); humansErr != nil || humans[check.User] == "" {
		return denied
	}
	request, ok, err := order.Request()
	if err != nil || !ok {
		return denied
	}
	expected := map[string]string{
		"request.json": digestOf(request),
		"scope.json":   frozen.Digest,
	}
	candidate, current, err := order.CurrentCandidate()
	if err != nil {
		return denied
	}
	if current {
		expected["candidate.json"] = candidate.Digest
	}
	if len(check.Evidence) != len(expected) || !maps.Equal(check.Evidence, expected) {
		return denied
	}
	var state V2DecisionState
	if err = order.Unit(v2DecisionUnit, &state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return denied
	}
	if len(state.Handled) > 0 || state.Schema != "" {
		if err = state.valid(); err != nil {
			return denied
		}
	}
	state.init()
	subjects, err := d.proofSubjects(order, proposal, state, order.Hold != "")
	if err != nil || !subjects[check.Subject] {
		return denied
	}
	return nil
}

// V2ProofSubjects returns the read-only decision subjects the current journal
// state permits proof access for. It is a read-only inspection helper used by
// proof-service tests and operators; it never writes the journal.
func (d *V2Desk) V2ProofSubjects(orderID string) ([]string, error) {
	if d == nil || !orderName.MatchString(orderID) {
		return nil, errors.New("invalid V2 proof order")
	}
	order, _, err := d.v2ViewLoad(orderID)
	if err != nil {
		return nil, err
	}
	if v2ClosedStage(order.Stage) {
		return nil, errors.New("V2 order is closed")
	}
	var proposal V2ProposalState
	if err = order.Unit(v2ProposalUnit, &proposal); err != nil {
		return nil, err
	}
	frozen, env := proposal.Frozen, proposal.Envelope
	if frozen.Digest == "" || !frozen.Sealed() || env.Digest == "" || !env.Sealed() {
		return nil, errors.New("V2 order has no sealed proposal or envelope")
	}
	var state V2DecisionState
	if err = order.Unit(v2DecisionUnit, &state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(state.Handled) > 0 || state.Schema != "" {
		if err = state.valid(); err != nil {
			return nil, err
		}
	}
	state.init()
	subjects, err := d.proofSubjects(order, proposal, state, order.Hold != "")
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(subjects)), nil
}

// proofSubjects re-derives every decision subject the current sealed proposal
// and journal state permits. Routing checks eligibility before a presentation
// is persisted, so scope/package/checkpoint/dispute subjects are recomputed
// read-only; still-open subjects are accepted only while their sealed packet
// still binds the current proposal, generation and policy digest.
func (d *V2Desk) proofSubjects(order V2Order, proposal V2ProposalState, state V2DecisionState, held bool) (map[string]bool, error) {
	frozen, env := proposal.Frozen, proposal.Envelope
	if frozen.Digest == "" || !frozen.Sealed() || env.Digest == "" || !env.Sealed() {
		return nil, errors.New("V2 order has no sealed proposal or envelope")
	}
	subjects := map[string]bool{}
	if !held {
		switch order.Stage {
		case V2StageScopeReview:
			granted := false
			for _, grant := range state.Grants {
				if grant.ScopeDigest == frozen.Digest {
					granted = true
					break
				}
			}
			if !granted {
				scopeRevision := state.v2PredictScopeRevision(frozen.Digest)
				packet, err := d.v2BuildPresentation(order, proposal, chat.V2DecisionScope, "", scopeRevision, func(p *V2DecisionPresentation) string {
					return v2PresentationSubject(chat.V2DecisionScope, order, frozen, scopeRevision, p)
				}, nil, nil, nil)
				if err != nil {
					return nil, err
				}
				subjects[packet.SubjectDigest] = true
			}
		case V2StageVerified, V2StageTrial, V2StageReview:
			candidate, record, _, candidateErr := d.v2PackageCandidate(order)
			if candidateErr == nil {
				scopeRevision := state.v2PredictScopeRevision(frozen.Digest)
				packet, err := d.v2BuildPresentation(order, proposal, chat.V2DecisionPackage, "", scopeRevision, func(p *V2DecisionPresentation) string {
					if p.Detail == nil {
						p.Detail = map[string]string{}
					}
					p.Detail["candidate"] = candidate.Digest
					p.Detail["candidate_generation"] = fmt.Sprint(candidate.Generation)
					p.Detail["scope_seal"] = record.ScopeDigest
					return v2PackageSubject(order, frozen, candidate, scopeRevision, p)
				}, nil, nil, nil)
				if err != nil {
					return nil, err
				}
				subjects[packet.SubjectDigest] = true
			}
		}
	}
	if order.Stage == V2StageRunning || order.Stage == V2StageHeld {
		scopeRevision := state.v2PredictScopeRevision(frozen.Digest)
		execution, err := v2ExecutionState(&order)
		if err != nil {
			return nil, err
		}
		for _, id := range slices.Sorted(maps.Keys(execution.Samples)) {
			sample := execution.Samples[id]
			if sample.Retired != "" {
				continue
			}
			if err := sample.valid(); err != nil {
				return nil, err
			}
			var specCheckpoint *spec.V2Checkpoint
			for i := range frozen.Checkpoints {
				if frozen.Checkpoints[i].ID == sample.Checkpoint {
					specCheckpoint = &frozen.Checkpoints[i]
					break
				}
			}
			if specCheckpoint == nil {
				continue
			}
			blocked := false
			for _, correction := range state.Corrections {
				if correction.Checkpoint == sample.Checkpoint && correction.Sample == sample.Sample && correction.Pending {
					blocked = true
					break
				}
			}
			if blocked {
				continue
			}
			role := v2OwnerRole(env, frozen, specCheckpoint.Owner)
			if role == "" {
				continue
			}
			manual := v2ManualJudgments(frozen, role)
			subject := sample.subject()
			packet, err := d.v2BuildPresentation(order, proposal, chat.V2DecisionCheckpoint, role, scopeRevision, func(p *V2DecisionPresentation) string {
				return v2PresentationSubject(chat.V2DecisionCheckpoint, order, frozen, scopeRevision, p)
			}, &subject, nil, manual)
			if err != nil {
				return nil, err
			}
			subjects[packet.SubjectDigest] = true
		}
		impact, err := v2ImpactStateFor(&order)
		if err != nil {
			return nil, err
		}
		for _, id := range slices.Sorted(maps.Keys(impact.Reports)) {
			record := impact.Reports[id]
			if record.Class != V2FeedbackCompetingInterpretation || record.Resolved != "" || record.Dispute.Question == "" {
				continue
			}
			if err := record.Dispute.validate(); err != nil {
				return nil, err
			}
			role := ""
			if record.Dispute.Team != "" {
				if team, ok := d.policy.Teams[record.Dispute.Team]; ok && team.Owner != "" {
					role = v2OwnerRole(env, frozen, team.Owner)
				}
			} else if person, ok := env.People[record.Owner]; ok && len(person.Roles) > 0 {
				roles := slices.Clone(person.Roles)
				slices.Sort(roles)
				role = roles[0]
			}
			if role == "" {
				continue
			}
			dispute := record.Dispute
			packet, err := d.v2BuildPresentation(order, proposal, chat.V2DecisionDispute, role, scopeRevision, func(p *V2DecisionPresentation) string {
				return v2PresentationSubject(chat.V2DecisionDispute, order, frozen, scopeRevision, p)
			}, nil, &dispute, nil)
			if err != nil {
				return nil, err
			}
			subjects[packet.SubjectDigest] = true
		}
	}
	policyDigest := digestOf(d.policy)
	scopeRevision := state.v2PredictScopeRevision(frozen.Digest)
	for subject, open := range state.Opens {
		packet, ok := state.Presentations[subject]
		if !ok || !v2PresentationSealed(packet) || open.SubjectDigest != subject ||
			packet.SubjectDigest != subject || packet.ScopeRevision != scopeRevision ||
			packet.Purpose != open.Purpose || packet.ScopeDigest != frozen.Digest ||
			packet.Generation != order.Generation || packet.PolicyDigest != policyDigest ||
			packet.Order != order.ID || packet.Project != order.Project {
			continue
		}
		if held && (open.Purpose == chat.V2DecisionPackage || open.Purpose == chat.V2DecisionScope) {
			continue
		}
		switch open.Purpose {
		case chat.V2DecisionPackage:
			candidate, _, _, candidateErr := d.v2PackageCandidate(order)
			if candidateErr != nil || candidate.Generation != packet.Generation {
				continue
			}
		case chat.V2DecisionScope:
			granted := false
			for _, grant := range state.Grants {
				if grant.ScopeDigest == frozen.Digest {
					granted = true
					break
				}
			}
			if granted {
				continue
			}
		}
		subjects[subject] = true
	}
	return subjects, nil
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
