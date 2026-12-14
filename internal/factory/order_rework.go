package factory

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/mitkox/esf/internal/spec"
)

type orderObligation struct {
	ID, Check, Item, ManualRole, Rubric string
}

func (s WorkOrder) previousReceipt() string {
	if n := len(s.History); n > 0 {
		return s.History[n-1].Digest
	}
	return ""
}

// v2CorrectionObligations is the order's complete active correction chain. U9
// files it in the decision unit so every replacement packet carries the
// obligation even when no reviewer formally returned a package. The latest
// signed correction for one obligation ID wins; an authorized supersession
// removes that ID from every later candidate.
func v2CorrectionObligations(state V2ImpactState) []V2Correction {
	superseded := map[string]bool{}
	for _, event := range state.Supersessions {
		superseded[event.Correction] = true
	}
	latest := map[string]V2Correction{}
	var ids []string
	for _, correction := range state.Corrections {
		if _, ok := latest[correction.ID]; !ok {
			ids = append(ids, correction.ID)
		}
		latest[correction.ID] = correction
	}
	var active []V2Correction
	for _, id := range ids {
		if superseded[id] {
			continue
		}
		active = append(active, latest[id])
	}
	slices.SortFunc(active, func(a, b V2Correction) int { return strings.Compare(a.ID, b.ID) })
	return active
}

func feedbackCondition(f OrderFeedback) evidence.OrderCondition {
	return evidence.OrderCondition{ID: f.ID, Manual: f.ManualRole != "", Details: orderJSON(f)}
}
func (d *OrderDesk) supersessions(s WorkOrder) []evidence.OrderSupersession {
	var out []evidence.OrderSupersession
	for _, seal := range s.History {
		out = append(out, d.policy.Supersessions[s.ID][seal.Digest]...)
	}
	return out
}
func (d *OrderDesk) validateSupersessions(s WorkOrder) error {
	seen := map[string]bool{}
	matched := 0
	for _, seal := range s.History {
		selected, ok := d.policy.Supersessions[s.ID][seal.Digest]
		if !ok {
			continue
		}
		matched++
		var r evidence.OrderReceipt
		if evidence.VerifyOrderSeal(seal, "receipt", d.verification(s).PublicKeys, &r) != nil || r.OrderID != s.ID || r.Revision >= s.Revision || r.Decision != "return" || len(selected) == 0 {
			return errors.New("invalid supersession lineage")
		}
		for _, x := range selected {
			if seen[x.ID] || strings.TrimSpace(x.Reason) == "" || d.policy.Approvals.Start[x.Authority] < 1 || !slices.ContainsFunc(r.Returns, func(v evidence.OrderCondition) bool { return v.ID == x.ID }) {
				return errors.New("invalid supersession authority or return")
			}
			seen[x.ID] = true
		}
	}
	if matched != len(d.policy.Supersessions[s.ID]) {
		return errors.New("unknown supersession receipt")
	}
	return nil
}
func (d *OrderDesk) superseded(s WorkOrder, id string) bool {
	return slices.ContainsFunc(d.supersessions(s), func(v evidence.OrderSupersession) bool { return v.ID == id })
}

func (d *OrderDesk) obligations(s WorkOrder) []orderObligation {
	var list []orderObligation
	for _, c := range s.Draft.Criteria {
		check := d.policy.Catalog.Checks[c.Check]
		list = append(list, orderObligation{ID: c.ID, Check: c.Check, ManualRole: check.ManualRole, Rubric: check.Rubric})
	}
	for _, f := range s.Feedback {
		if !d.superseded(s, f.ID) {
			list = append(list, orderObligation{f.ID, f.Check, f.Item, f.ManualRole, f.Rubric})
		}
	}
	return list
}

func (d *OrderDesk) covered(s WorkOrder, f OrderFeedback) bool {
	if !slices.ContainsFunc(s.Draft.Graph, func(t spec.Task) bool { return t.ID == f.Item && slices.Contains(t.Criteria, f.Criterion) }) {
		return false
	}
	if f.ManualRole != "" {
		for _, c := range d.policy.Catalog.Checks {
			if c.ReturnFor == f.Criterion && c.ManualRole == f.ManualRole && c.Rubric == f.Rubric && d.validateCheck(c) == nil && f.Option == "" && f.Check == "" {
				return true
			}
		}
		return false
	}
	c, ok := d.policy.Catalog.Checks[f.Check]
	return ok && c.ReturnFor == f.Criterion && c.ManualRole == "" && c.Expected != "" && c.Unit != "" && d.validateCheck(c) == nil && f.Option != "" && d.policy.Options[f.Option] == f.Check
}

func (d *OrderDesk) disposition(s *WorkOrder, votes []OrderVote, decision string) error {
	receipt := evidence.OrderReceipt{OrderID: s.ID, Revision: s.Revision, Generation: s.Generation, CandidateDigest: s.Candidate.Digest,
		PreviousReceipt: s.previousReceipt(), Decision: decision, Details: orderJSON(votes), Answers: map[string]bool{}}
	renew := false
	required := map[string]string{}
	for _, o := range d.obligations(*s) {
		required[o.ID] = o.ManualRole
	}
	for _, vote := range votes {
		for id, ok := range vote.Content.Answers {
			if required[id] != vote.Event.Challenge.Binding.Role || (!ok && decision == "attest") {
				return errors.New("unmatched human judgment")
			}
			receipt.Answers[id] = ok
		}
		for _, f := range vote.Content.Feedback {
			if _, exists := required[f.ID]; decision != "return" || exists || !orderName.MatchString(f.ID) || strings.TrimSpace(f.Text) == "" || slices.ContainsFunc(s.Feedback, func(old OrderFeedback) bool { return old.ID == f.ID }) {
				return errors.New("unidentified, repeated or unexpected feedback")
			}
			if !d.covered(*s, f) {
				renew = true
			}
			for _, prior := range s.Feedback {
				if !d.superseded(*s, prior.ID) && prior.Criterion == f.Criterion && f.Option != "" && prior.Option != "" && prior.Option != f.Option {
					renew = true
				}
			}
			s.Feedback = append(s.Feedback, f)
			required[f.ID] = f.ManualRole
			receipt.Returns = append(receipt.Returns, feedbackCondition(f))
		}
	}
	if decision == "return" && len(receipt.Returns) == 0 {
		return errors.New("a return requires explicit conditions")
	}
	seal, err := evidence.SealOrder("receipt", receipt, d.journal.key)
	if err != nil {
		return err
	}
	s.Receipt = seal
	b, err := d.bundle(*s)
	if err != nil {
		return err
	}
	verdict, err := evidence.VerifyOrder(b, d.verification(*s))
	if err != nil {
		return err
	}
	if decision == "attest" && !verdict.Attested {
		return errors.New("attestation incomplete")
	}
	switch decision {
	case "attest":
		s.Stage = "Attested"
	case "reject":
		s.Stage = "Rejected"
	case "return":
		s.History = append(s.History, seal)
		s.Prior = append(s.Prior, s.Candidate)
		s.Candidate = evidence.OrderSeal{}
		s.Receipt = evidence.OrderSeal{}
		if renew || s.Repairs >= d.policy.Limits.Repairs {
			s.Revision++
			s.resetDraft()
		} else {
			items := map[string]bool{}
			for _, vote := range votes {
				for _, f := range vote.Content.Feedback {
					items[f.Item] = true
				}
			}
			s.repair(items)
			s.Stage = "Running"
		}
	}
	return nil
}

func (d *OrderDesk) verification(s WorkOrder) evidence.OrderVerifyOptions {
	return evidence.OrderVerifyOptions{PublicKeys: []ed25519.PublicKey{d.journal.pub}, PreviousReceipt: s.previousReceipt()}
}

func (d *OrderDesk) verifyCandidate(s WorkOrder) error {
	b, err := d.bundle(s)
	if err != nil {
		return err
	}
	return d.checkBundle(s, b)
}
func (d *OrderDesk) checkBundle(s WorkOrder, b evidence.OrderBundle) error {
	v, err := evidence.VerifyOrder(b, d.verification(s))
	if err != nil {
		return err
	}
	if !v.MachineReady || !v.Trusted || !v.Complete || !v.Integrity {
		return errors.New("incomplete or untrusted candidate")
	}
	return nil
}

func (d *OrderDesk) blob(s WorkOrder, digest string) ([]byte, error) {
	if !evidenceDigestShapePattern.MatchString(digest) || !orderName.MatchString(s.ID) {
		return nil, errors.New("invalid attachment reference")
	}
	path := filepath.Join(d.cfg.Orders.Root, s.Project, "blobs", s.ID, strings.TrimPrefix(digest, "sha256:"))
	data, err := secretfile.Read(path, 128<<20)
	if err != nil || digestOfBytes(data) != digest {
		return nil, errors.New("missing or altered attachment")
	}
	return data, nil
}
func (d *OrderDesk) storeBlob(id string, data []byte) (string, error) {
	dir, err := d.privateDir(id, "blobs")
	if err != nil {
		return "", err
	}
	if len(data) == 0 || len(data) > 128<<20 {
		return "", errors.New("empty or oversized order attachment")
	}
	hash := digestOfBytes(data)
	return hash, orderPublish(dir, strings.TrimPrefix(hash, "sha256:"), data)
}

func (d *OrderDesk) bundle(s WorkOrder) (evidence.OrderBundle, error) {
	b := evidence.OrderBundle{Scope: s.Scope, Candidate: s.Candidate, Receipt: s.Receipt, History: s.History, Attachments: map[string][]byte{}}
	var c evidence.OrderCandidate
	err := evidence.VerifyOrderSeal(s.Candidate, "candidate", d.verification(s).PublicKeys, &c)
	if err != nil {
		return b, err
	}
	if c.Generation != s.Generation || c.ScopeDigest != s.Scope.Digest {
		return b, errors.New("candidate from a different generation")
	}
	size := 0
	for name, hash := range c.Manifest {
		data, err := d.blob(s, hash)
		if err != nil {
			return b, fmt.Errorf("%s: %w", name, err)
		}
		size += len(data)
		if size > orderExportBytes {
			return b, errors.New("evidence export exceeds the order limit")
		}
		b.Attachments[name] = data
	}
	return b, nil
}
func (d *OrderDesk) Export(id string) (evidence.OrderBundle, error) {
	var s WorkOrder
	if _, err := d.journal.load(id, &s); err != nil {
		return evidence.OrderBundle{}, err
	}
	return d.bundle(s)
}
