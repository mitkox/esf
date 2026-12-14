package factory

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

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

// ── V2 offline export (U13/KTD2/KTD9) ──────────────────────────────────────

// V2EvidenceTrust carries the verifier's independently trusted facts. The
// exporting party supplies none of them: public keys, the trusted time, the
// revocation list and the external active head come from the verifier.
type V2EvidenceTrust struct {
	PublicKeys       []ed25519.PublicKey
	Revoked          map[string]bool
	AsOf             time.Time
	ActiveCandidate  string
	ActiveGeneration uint64
}

// VerifyV2OrderEvidence re-derives every V2 binding offline. A nil error
// records intact evidence; Current or Historical says whether the independent
// head still names this candidate, and an unanchored decision is refused.
func VerifyV2OrderEvidence(bundle evidence.OrderV2Bundle, trust V2EvidenceTrust) (evidence.OrderV2Verdict, error) {
	return evidence.VerifyOrderV2(bundle, evidence.OrderV2VerifyOptions{
		PublicKeys: trust.PublicKeys, Revoked: trust.Revoked, AsOf: trust.AsOf,
		ActiveCandidate: trust.ActiveCandidate, ActiveGeneration: trust.ActiveGeneration,
	})
}

// v2PackageBundle rebuilds the exact signed export for one recorded candidate.
// Anchor names the order head whose checkpoint the verifier should trust; an
// empty value uses the candidate's own checkpoint. Attachments are rehashed
// from the private blob store; a missing or altered byte never becomes
// evidence.
func (d *V2Desk) v2PackageBundle(closure v2ClosureState, record V2CandidateEvidence, withDecision bool, anchor string) (evidence.OrderV2Bundle, error) {
	var bundle evidence.OrderV2Bundle
	_, candidate, scopeSeal, candidateSeal, err := d.v2PackageDocs(record)
	if err != nil {
		return bundle, err
	}
	bundle = evidence.OrderV2Bundle{
		Scope: scopeSeal, Candidate: candidateSeal, Attachments: map[string][]byte{},
	}
	if bundle.History, err = d.v2PackageHistory(closure, record); err != nil {
		return bundle, err
	}
	for name, digest := range candidate.Manifest {
		data, blobErr := d.Blob(digest)
		if blobErr != nil || digestOfBytes(data) != digest {
			return bundle, fmt.Errorf("%w: attachment %q is missing or altered", errV2PackageEvidence, name)
		}
		bundle.Attachments[name] = data
	}
	for _, blob := range record.Trials {
		seal, loadErr := d.v2ClosureLoadSeal(blob)
		if loadErr != nil {
			return bundle, loadErr
		}
		var trial evidence.OrderV2Trial
		if verifyErr := d.v2ClosureSeal(seal, evidence.OrderKindTrialV2, &trial); verifyErr != nil {
			return bundle, verifyErr
		}
		if trial.CandidateDigest != record.Candidate || trial.Generation != record.Generation {
			return bundle, errors.New("stored trial receipt names another candidate")
		}
		bundle.Trials = append(bundle.Trials, seal)
	}
	if !withDecision || record.Disposition == "" {
		return bundle, nil
	}
	if bundle.Disposition, err = d.v2ClosureLoadSeal(record.Disposition); err != nil {
		return bundle, err
	}
	var disposition evidence.OrderV2Disposition
	if err = d.v2ClosureSeal(bundle.Disposition, evidence.OrderKindDispositionV2, &disposition); err != nil {
		return bundle, err
	}
	if disposition.CandidateDigest != record.Candidate || disposition.Generation != record.Generation || disposition.Outcome != record.Outcome {
		return bundle, errors.New("stored disposition does not identify its candidate")
	}
	anchorDigest := anchor
	if anchorDigest == "" {
		anchorDigest = record.Candidate
	}
	if anchorRecord, ok := closure.Candidates[anchorDigest]; ok && anchorRecord.Checkpoint != "" {
		if bundle.Checkpoint, err = d.v2ClosureLoadSeal(anchorRecord.Checkpoint); err != nil {
			return bundle, err
		}
	}
	return bundle, nil
}

// V2ExportEvidence exports one candidate and every signed record it needs,
// addressed by digest. An empty digest exports the current candidate, or the
// most recently recorded one after the active candidate has cleared. It
// enforces no reader identity: the console or CLI must authorize the download
// against the projection before calling it.
func (d *V2Desk) V2ExportEvidence(id, candidateDigest string) (evidence.OrderV2Bundle, error) {
	var bundle evidence.OrderV2Bundle
	order, _, err := d.Load(id)
	if err != nil {
		return bundle, err
	}
	closure, err := v2ClosureStateFor(&order)
	if err != nil {
		return bundle, err
	}
	record, found := closure.Candidates[candidateDigest]
	if candidateDigest == "" {
		found = false
		if current, ok, currentErr := order.CurrentCandidate(); currentErr == nil && ok {
			record, found = closure.Candidates[current.Digest]
		}
		if !found && len(closure.Sequence) > 0 {
			record, found = closure.Candidates[closure.Sequence[len(closure.Sequence)-1]]
		}
		if !found {
			return bundle, errors.New("the order has no recorded candidate evidence")
		}
	}
	if !found {
		return bundle, errors.New("unknown V2 candidate evidence digest")
	}
	anchor := record.Candidate
	if current, ok, currentErr := order.CurrentCandidate(); currentErr == nil && ok {
		anchor = current.Digest
	}
	return d.v2PackageBundle(closure, record, true, anchor)
}

// V2ActiveHead returns the independently readable head the offline verifier
// should trust for this order.
func (d *V2Desk) V2ActiveHead(id string) (string, uint64, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return "", 0, err
	}
	if candidate, ok, err := order.CurrentCandidate(); err == nil && ok {
		return candidate.Digest, candidate.Generation, nil
	}
	return "", 0, nil
}
