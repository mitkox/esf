package factory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/mitkox/esf/internal/spec"
)

// OrderPolicy is supplied by the operator, never by an author or planner.
type OrderPolicy struct {
	Repositories                      map[string]OrderRepository
	Approvals                         OrderApprovals
	Limits                            OrderLimits
	Options                           map[string]string
	ReadPublicKey                     []byte
	MaxRisk                           RiskTier
	RiskPolicy, WorkType, Environment string
	Supersessions                     map[string]map[string][]evidence.OrderSupersession
	PlanningMicros                    int64
	MaxPlans                          int
	Catalog                           spec.Catalog
	ContextBytes                      int
	Runtime                           OrderRuntime
	Project                           string
	Teams                             map[string]forge.TeamPolicy
	AllowedClassifications            map[string][]string
	// V2IntakeKeys pins one Ed25519 gateway key per signed purpose for the
	// private V2 intake socket. Public keys only; the gateway's private keys
	// stay outside ESF.
	V2IntakeKeys map[string][]byte `json:"v2_intake_keys,omitempty"`
}
type WorkOrder struct {
	Scope, Candidate, Receipt  evidence.OrderSeal
	Run                        orderRun
	Plans                      int
	PlanningToken              string
	RiskDigest                 string
	History                    []evidence.OrderSeal
	Audit, Grant               []OrderVote
	Expires                    time.Time
	Review                     ReviewWindow
	Feedback                   []OrderFeedback
	Prior                      []evidence.OrderSeal
	Hold                       string
	Repairs, Attempts          int
	Spent                      int64
	Draft                      spec.Draft
	ContextDigest              string
	Choices                    map[string]string
	ChoiceDigests              map[string]string
	ReturnedChecks             map[string]returnedCheck
	ID, Project, Stage, Policy string
	Revision, Generation       uint64
	Inputs                     map[string]forge.TeamInput
	Updated                    time.Time
}
type OrderDesk struct {
	attempt *orderAttempt
	journal orderJournal
	policy  OrderPolicy
	cfg     Config
}

func decodeOrder(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing data")
	}
	// Policy decoding is strict: an explicitly configured proof key mode must
	// be internally consistent immediately, while an unset legacy policy is
	// refused later when proof access is actually requested.
	if policy, ok := dst.(*OrderPolicy); ok {
		if err := policy.Approvals.validateExplicitProofPolicy(policy.ReadPublicKey); err != nil {
			return fmt.Errorf("proof policy: %w", err)
		}
	}
	return nil
}

// OpenOrderDesk keeps the public verification path independent of signing credentials.
func OpenOrderDesk(cfg Config, writer bool) (*OrderDesk, error) {
	o := cfg.Orders
	if err := cfg.validateOrders(); err != nil {
		return nil, err
	}
	if o.Mode != "protected" && o.Mode != "shadow" {
		return nil, errors.New("work orders disabled")
	}
	raw, err := secretfile.Read(o.PolicyFile, 2<<20)
	if err != nil {
		return nil, err
	}
	var policy OrderPolicy
	if err = decodeOrder(raw, &policy); err != nil {
		return nil, fmt.Errorf("order policy: %w", err)
	}
	if !orderName.MatchString(policy.Project) || len(policy.Teams) == 0 {
		return nil, errors.New("missing project or planning team registry")
	}
	keys, err := evidence.LoadPublicKeys(o.PublicKey)
	if err != nil || len(keys) != 1 {
		return nil, errors.New("need exactly one trusted order public key")
	}
	for _, dir := range []string{o.Root, o.AuditRoot} {
		real, err := filepath.EvalSymlinks(dir)
		st, statErr := os.Stat(dir)
		if err != nil || real != dir || statErr != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
			return nil, errors.New("work order storage requires private canonical directories")
		}
	}
	j := orderJournal{root: filepath.Join(o.Root, policy.Project, "journal"), audit: filepath.Join(o.AuditRoot, policy.Project), pub: keys[0]}
	if writer {
		j.key, err = evidence.LoadSigningKey(o.KeyFile)
		if err != nil {
			return nil, err
		}
		for _, dir := range []string{j.root, j.audit} {
			if err = os.MkdirAll(dir, 0700); err != nil {
				return nil, err
			}
		}
	}
	return &OrderDesk{journal: j, policy: policy, cfg: cfg}, nil
}

type ImportReport struct {
	Order, Team, Stage string
	Revision           uint64
	Missing, Stale     []string
	AgeSeconds         map[string]int64
	Previous, Current  string
}

func (d *OrderDesk) Import(id string, data []byte) (ImportReport, error) {
	var r ImportReport
	var state WorkOrder
	seq, err := d.journal.load(id, &state)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return r, err
	}
	if seq == 0 {
		state = WorkOrder{ID: id, Project: d.policy.Project, Inputs: make(map[string]forge.TeamInput)}
	}
	if state.Project != d.policy.Project || state.ID != id || oneOf(state.Stage, "Attested", "Rejected", "Cancelled") {
		return r, errors.New("order is closed or belongs to another project")
	}
	now := time.Now().UTC()
	input, err := forge.ImportTeam(data, id, d.policy.Project, d.policy.Teams, state.Inputs, now)
	if err != nil {
		return r, err
	}
	r.Order, r.Team, r.Stage, r.Revision = id, input.Team, state.Stage, state.Revision
	r.Current = digestOf(input)
	if old, ok := state.Inputs[input.Team]; ok {
		r.Previous = digestOf(old)
	}
	r.AgeSeconds = map[string]int64{}
	if oneOf(state.Stage, "Held", "Running", "Planning") && r.Current != r.Previous {
		return r, errors.New("stop and reconcile before changing active inputs")
	}
	state.Inputs[input.Team] = input
	for team, policy := range d.policy.Teams {
		snapshot, ok := state.Inputs[team]
		if !ok {
			r.Missing = append(r.Missing, team+" ("+policy.Owner+")")
			continue
		}
		r.AgeSeconds[team] = int64(now.Sub(snapshot.SignedAt).Seconds())
		if !snapshot.Fresh(policy, now) {
			r.Stale = append(r.Stale, team)
		}
	}
	slices.Sort(r.Stale)
	slices.Sort(r.Missing)
	if r.Current == r.Previous {
		return r, nil
	}
	state.Revision++
	state.Plans = 0
	state.resetDraft()
	state.Policy = d.policyDigest(id)
	state.Updated = now
	r.Stage, r.Revision = state.Stage, state.Revision
	return r, d.journal.append(id, seq, "import:"+r.Current, state)
}

func (d *OrderDesk) policyDigest(id string) string {
	p := d.policy
	p.Supersessions = nil
	if selected := d.policy.Supersessions[id]; len(selected) > 0 {
		p.Supersessions = map[string]map[string][]evidence.OrderSupersession{id: selected}
	}
	return digestOf(p)
}

// V2FeedbackContributions returns the recorded contributions a feedback claim
// names, with their recorded author and revision. U9 classification reads only
// these attributed records: a team statement never acquires an invented
// individual author, and an unknown or oversized record never justifies work.
func (o V2Order) V2FeedbackContributions(ids []string) ([]V2Contribution, error) {
	if len(ids) == 0 || len(ids) > 16 {
		return nil, errors.New("V2 feedback needs one to sixteen contributions")
	}
	seen := map[string]bool{}
	out := make([]V2Contribution, 0, len(ids))
	for _, id := range ids {
		if !orderName.MatchString(id) || seen[id] {
			return nil, errors.New("invalid or repeated V2 feedback contribution")
		}
		seen[id] = true
		contribution, ok := o.Contribution(id)
		if !ok {
			return nil, errors.New("V2 feedback names an unknown contribution")
		}
		if strings.TrimSpace(contribution.Author) == "" || strings.TrimSpace(contribution.Text) == "" {
			return nil, errors.New("V2 feedback contribution has no attributed author")
		}
		if len(contribution.Text) > 1<<20 {
			return nil, errors.New("V2 feedback contribution is oversized")
		}
		out = append(out, contribution)
	}
	return out, nil
}
