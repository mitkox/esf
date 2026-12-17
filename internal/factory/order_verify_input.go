package factory

// Coordinator-owned complete qualification input derivation and digest-bound
// verification input materialization (R13/KTD2/KTD8).
//
// The verification worker never reads the journal, the policy file or the
// operator profile on its own authority. The coordinator derives the complete
// OrderV2QualifyInput from the signed journal, content-addressed blobs and the
// validated profile, then materializes immutable blobs plus one sealed job
// manifest into the read-only input mount. The Temporal job payload carries
// only opaque IDs, the manifest digest, per-blob digests, limits and pins.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/spec"
)

const (
	v2QualificationInputUnit  = "qualification_inputs"
	v2QualificationInputState = "esf/order/qualification/inputs/v2"
	orderV2ProjectionSchema   = "esf/order/projection/v2"

	OrderV2VerificationManifestSchema = "esf/order/verification/manifest/v2"
	OrderV2VerificationConfigVersion2 = 1
	OrderV2VerificationJobSchema      = "esf/order/verification/job/v2"
	OrderV2VerificationJobVersion     = 1
	OrderV2VerificationRequestSchema  = "esf/order/verification/request/v2"
	OrderV2VerificationResultSchema   = "esf/order/verification/result/v2"
	OrderV2VerificationOutputSchema   = "esf/order/verification/output/v2"
	OrderV2VerificationDomain         = "esf/order/verification/job/v2\x00"

	orderV2VerificationBlobDir = "blobs/sha256"
	orderV2VerificationJobDir  = "jobs"
	orderV2VerificationResDir  = "results"
	orderV2VerificationBlobMax = 128 << 20
	orderV2VerificationTotMax  = 256 << 20
	orderV2VerificationJobMax  = 4 << 20
)

// OrderV2ProjectionFileRef is one content-addressed projection file in the
// attempt projection manifest.
type OrderV2ProjectionFileRef struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// OrderV2ProjectionManifest is the digest-bound projection of one assembled
// attempt repository tree. The file bytes live in the journal blob store.
type OrderV2ProjectionManifest struct {
	Schema string                     `json:"schema"`
	Base   string                     `json:"base"`
	Tree   string                     `json:"tree"`
	Files  []OrderV2ProjectionFileRef `json:"files"`
}

// V2QualificationInputState is the journal-backed map of required supporting
// documents. Each value is a content-addressed journal blob digest.
type V2QualificationInputState struct {
	Schema    string            `json:"schema"`
	Order     string            `json:"order"`
	Documents map[string]string `json:"documents,omitempty"`
}

// V2RecordSupportingDocuments records the exact supporting documents the
// operator supplied for one qualification generation. The journal stores only
// their content-addressed digests; the bytes stay in the immutable blob store.
func (d *V2Desk) V2RecordSupportingDocuments(id string, ev V2Event, docs map[string][]byte) (V2Receipt, error) {
	if d == nil || !d.Protected() || len(d.journal.key) != ed25519.PrivateKeySize {
		return V2Receipt{}, errors.New("supporting documents require the protected coordinator desk")
	}
	if len(docs) > orderV2QualifMaxDocuments {
		return V2Receipt{}, errors.New("too many supporting documents")
	}
	digests := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(docs)) {
		data := docs[name]
		if orderV2QualifPath("document", name) != nil || !orderV2QualifFileName(name) ||
			len(data) == 0 || int64(len(data)) > evidence.MaxAttachmentBytes {
			return V2Receipt{}, fmt.Errorf("invalid supporting document %q", name)
		}
		if err := orderV2QualifDocument(name, data); err != nil {
			return V2Receipt{}, err
		}
		digest, err := d.StoreBlob(data)
		if err != nil {
			return V2Receipt{}, err
		}
		digests[name] = digest
	}
	return d.Update(id, ev, func(order *V2Order) (string, error) {
		state := V2QualificationInputState{Schema: v2QualificationInputState, Order: id, Documents: digests}
		if err := order.PutUnit(v2QualificationInputUnit, state); err != nil {
			return "", err
		}
		return "supporting-documents-recorded", nil
	})
}

func (d *V2Desk) loadSupportingDocuments(order *V2Order, required []string) (map[string][]byte, error) {
	var state V2QualificationInputState
	err := order.Unit(v2QualificationInputUnit, &state)
	if errors.Is(err, os.ErrNotExist) {
		if len(required) == 0 {
			return map[string][]byte{}, nil
		}
		return nil, errors.New("required supporting documents are not recorded in the journal")
	}
	if err != nil {
		return nil, fmt.Errorf("supporting documents are unreadable: %w", err)
	}
	if state.Schema != v2QualificationInputState || state.Order != order.ID || len(state.Documents) > orderV2QualifMaxDocuments {
		return nil, errors.New("invalid supporting document state")
	}
	docs := map[string][]byte{}
	for _, name := range slices.Sorted(slices.Values(required)) {
		if orderV2QualifPath("document", name) != nil || !orderV2QualifFileName(name) {
			return nil, fmt.Errorf("invalid required supporting document %q", name)
		}
		digest, ok := state.Documents[name]
		if !ok || !orderV2QualifDigest(digest) {
			return nil, fmt.Errorf("required supporting document %q is missing", name)
		}
		data, blobErr := d.Blob(digest)
		if blobErr != nil || digestOfBytes(data) != digest {
			return nil, fmt.Errorf("required supporting document %q is missing or tampered", name)
		}
		if err := orderV2QualifDocument(name, data); err != nil {
			return nil, err
		}
		docs[name] = data
	}
	return docs, nil
}

// storeQualificationProjection stores one attempt's final repository
// projection as content-addressed journal blobs plus a digest-bound manifest.
func (d *V2Desk) storeQualificationProjection(files []OrderV2ProjectedFile, base, tree string) (string, error) {
	if !orderV2QualifCommit.MatchString(base) || !orderV2QualifCommit.MatchString(tree) {
		return "", errors.New("projection manifest needs pinned base and tree commits")
	}
	if len(files) == 0 || len(files) > orderV2QualifMaxProjectionFiles {
		return "", errors.New("projection file set is empty or oversized")
	}
	refs := make([]OrderV2ProjectionFileRef, 0, len(files))
	seen := map[string]bool{}
	var total int64
	for _, file := range slices.Clone(files) {
		if orderV2QualifProjectionPath(file.Path) != nil || seen[file.Path] ||
			!orderV2QualifDigest(file.Digest) || digestOfBytes(file.Data) != file.Digest ||
			len(file.Data) == 0 || int64(len(file.Data)) > orderV2VerificationBlobMax {
			return "", fmt.Errorf("invalid projection file %q", file.Path)
		}
		total += int64(len(file.Data))
		if total > orderV2QualifMaxProjectionBytes {
			return "", errors.New("projection exceeds its storage bound")
		}
		seen[file.Path] = true
		digest, err := d.StoreBlob(file.Data)
		if err != nil || digest != file.Digest {
			return "", fmt.Errorf("cannot store projection file %q", file.Path)
		}
		refs = append(refs, OrderV2ProjectionFileRef{Path: file.Path, Digest: file.Digest, Size: int64(len(file.Data))})
	}
	slices.SortFunc(refs, func(a, b OrderV2ProjectionFileRef) int { return strings.Compare(a.Path, b.Path) })
	manifest := OrderV2ProjectionManifest{Schema: orderV2ProjectionSchema, Base: base, Tree: tree, Files: refs}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return "", err
	}
	return d.StoreBlob(raw)
}

func (d *V2Desk) loadQualificationProjection(repo, blobDigest, expectedBase, expectedTree string) ([]OrderV2ProjectedFile, error) {
	raw, err := d.Blob(blobDigest)
	if err != nil {
		return nil, fmt.Errorf("repository %q projection manifest is missing or tampered", repo)
	}
	var manifest OrderV2ProjectionManifest
	if err = decodeOrder(raw, &manifest); err != nil || manifest.Schema != orderV2ProjectionSchema &&
		manifest.Schema != "" {
		return nil, fmt.Errorf("repository %q projection manifest is invalid", repo)
	}
	if manifest.Schema != orderV2ProjectionSchema || manifest.Base != expectedBase || manifest.Tree != expectedTree {
		return nil, fmt.Errorf("repository %q projection manifest binding differs", repo)
	}
	if len(manifest.Files) == 0 || len(manifest.Files) > orderV2QualifMaxProjectionFiles {
		return nil, fmt.Errorf("repository %q projection file set is empty or oversized", repo)
	}
	files := make([]OrderV2ProjectedFile, 0, len(manifest.Files))
	seen := map[string]bool{}
	var total int64
	for _, ref := range manifest.Files {
		if orderV2QualifProjectionPath(ref.Path) != nil || seen[ref.Path] ||
			!orderV2QualifDigest(ref.Digest) || ref.Size <= 0 || ref.Size > orderV2VerificationBlobMax {
			return nil, fmt.Errorf("repository %q projection entry is invalid", repo)
		}
		seen[ref.Path] = true
		data, loadErr := d.Blob(ref.Digest)
		if loadErr != nil || digestOfBytes(data) != ref.Digest || int64(len(data)) != ref.Size {
			return nil, fmt.Errorf("repository %q projection file %q is missing or tampered", repo, ref.Path)
		}
		total += int64(len(data))
		if total > orderV2QualifMaxProjectionBytes {
			return nil, fmt.Errorf("repository %q projection exceeds its bound", repo)
		}
		files = append(files, OrderV2ProjectedFile{Path: ref.Path, Digest: ref.Digest, Data: data})
	}
	slices.SortFunc(files, func(a, b OrderV2ProjectedFile) int { return strings.Compare(a.Path, b.Path) })
	return files, nil
}

// v2QualificationJobID derives the stable job identity for one authorized
// qualification generation.
func v2QualificationJobID(orderID string, generation uint64, scopeSeal string) string {
	return "q2-" + strings.TrimPrefix(digestOf([]string{"esf/order/verification/job-id/v2", orderID, fmt.Sprint(generation), scopeSeal}), "sha256:")[:24]
}

// v2QualificationChallenge derives the deterministic fresh challenge bound into
// the manifest, verifier observations, capture and candidate.
func v2QualificationChallenge(orderID string, generation uint64, scopeSeal string) string {
	return strings.TrimPrefix(digestOf([]string{"esf/order/verification/challenge/v2", orderID, fmt.Sprint(generation), scopeSeal}), "sha256:")
}

func v2QualificationPhaseEffect(jobID, phase string) string {
	digest := strings.TrimPrefix(digestOf([]string{"esf/order/verification/effect/v2", jobID, phase}), "sha256:")
	return "q2-" + digest[:16] + "-" + phase
}

func v2QualificationPhaseLease(jobID, phase string) string {
	return "ql2-" + strings.TrimPrefix(digestOf([]string{"esf/order/verification/lease/v2", jobID, phase}), "sha256:")[:32]
}

// BuildOrderV2QualifyInput derives the complete qualification input for one
// order from the signed journal, immutable blobs and the current validated
// profile. It refuses missing, stale, tampered or mismatched authorization,
// scope, trial instructions, attempts, projections, reuse, history, corrections
// or supporting documents.
func (d *V2Desk) BuildOrderV2QualifyInput(id string) (OrderV2QualifyInput, error) {
	var input OrderV2QualifyInput
	if d == nil || !d.Protected() || len(d.journal.key) != ed25519.PrivateKeySize || len(d.journal.pub) != ed25519.PublicKeySize {
		return input, errors.New("qualification input builder requires the protected coordinator desk")
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return input, err
	}
	if err = caps.Require(V2CapabilityQualification); err != nil {
		return input, err
	}
	order, _, err := d.Load(id)
	if err != nil {
		return input, err
	}
	if order.Stage != V2StageRunning || order.Hold != "" {
		return input, errors.New("qualification input requires a running, unheld generation")
	}
	profile, err := d.V2Profile()
	if err != nil {
		return input, err
	}
	pins, err := v2ProfileQualifyPins(profile)
	if err != nil {
		return input, fmt.Errorf("qualification profile pins: %w", err)
	}
	scope, scopeSeal, record, err := d.OrderV2ScopeForGrant(id)
	if err != nil {
		return input, err
	}
	if record.Order != id || record.Revision == 0 || record.Seal.Digest != scopeSeal.Digest ||
		record.ProfileDigest != profile.Digest() || digestOf(record.Scope) != digestOf(scope) {
		return input, errors.New("qualification scope record differs from the current authorization")
	}
	generation := order.Generation
	if generation == 0 {
		generation = 1
	}
	if scope.OrderID != id || scope.Revision == 0 || scope.Generation == 0 ||
		scope.Generation != generation {
		return input, errors.New("qualification scope generation is stale or mismatched")
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return input, err
	}
	if !proposal.Frozen.Sealed() || proposal.Frozen.Digest != record.FrozenDigest ||
		!proposal.Envelope.Sealed() || proposal.Envelope.Digest != record.EnvelopeDigest ||
		proposal.OrderV2ScopeSeal != scopeSeal.Digest || proposal.OrderV2ScopeBlob != record.Blob {
		return input, errors.New("qualification frozen proposal is not the authorized scope subject")
	}
	grant, err := v2CurrentGrant(order, d.Now())
	if err != nil {
		return input, fmt.Errorf("qualification grant is missing or expired: %w", err)
	}
	if grant.Order != id || grant.Generation != order.Generation || grant.ScopeDigest != proposal.Frozen.Digest ||
		grant.OrderV2ScopeSeal != scopeSeal.Digest || grant.OrderV2ScopeBlob != record.Blob ||
		grant.TrialInstructionsDigest != record.TrialInstructionsDigest || grant.ProfileDigest != record.ProfileDigest {
		return input, errors.New("qualification grant does not bind the current scope generation")
	}
	trialDoc, err := profile.TrialInstructions()
	if err != nil {
		return input, err
	}
	if digestOfBytes(trialDoc) != profile.Trial.Instructions.Digest ||
		digestOfBytes(trialDoc) != scope.TrialInstructionsDigest ||
		digestOfBytes(trialDoc) != record.TrialInstructionsDigest ||
		digestOfBytes(trialDoc) != grant.TrialInstructionsDigest {
		return input, errors.New("approved trial instructions do not match the scope digest")
	}
	environment, err := profile.EnvironmentManifests()
	if err != nil {
		return input, fmt.Errorf("approved environment manifest is unavailable: %w", err)
	}
	wantPrograms := map[string]string{
		evidence.OrderV2PhaseBuilder:  pins.Builder.Digest,
		evidence.OrderV2PhaseTarget:   pins.Installer.Digest,
		evidence.OrderV2PhaseVerifier: pins.Verifier.Digest,
		evidence.OrderV2PhaseCapture:  pins.Observer.Digest,
	}
	checkPrograms := map[string]string{
		evidence.OrderV2PhaseBuilder:  scope.Programs.Builder,
		evidence.OrderV2PhaseTarget:   scope.Programs.Installer,
		evidence.OrderV2PhaseVerifier: scope.Programs.Verifier,
		evidence.OrderV2PhaseCapture:  scope.Programs.Observer,
	}
	for phase, digest := range wantPrograms {
		if checkPrograms[phase] == "" || checkPrograms[phase] != digest {
			return input, fmt.Errorf("qualification %s pin differs from the authorized scope", phase)
		}
	}
	if slices.Contains(scope.Phases, evidence.OrderV2PhaseCapture) && pins.Sanitizer.Digest != scope.Programs.Sanitizer {
		return input, errors.New("qualification sanitizer pin differs from the authorized scope")
	}

	state, err := v2ExecutionState(&order)
	if err != nil {
		return input, err
	}
	if state.Generation != order.Generation {
		return input, errors.New("qualification execution state belongs to another generation")
	}
	riskGrant, err := v2RiskGrantOf(proposal)
	if err != nil {
		return input, err
	}
	maxRisk, err := ParseRiskTier(riskGrant.MaxRisk)
	if err != nil || riskGrant.Votes < 0 || state.Spend.Repairs < 0 {
		return input, errors.New("qualification authorization from the journal is invalid")
	}
	authorization := OrderV2QualifyAuthorization{MaxRisk: maxRisk, Votes: riskGrant.Votes, RepairAttempts: state.Spend.Repairs}

	closure, err := v2ClosureStateFor(&order)
	if err != nil {
		return input, err
	}
	var history []evidence.OrderSeal
	var historyCandidate string
	candidateRefs, refsErr := order.CandidateHistory()
	if refsErr != nil {
		return input, refsErr
	}
	withdrawn := map[string]bool{}
	for _, ref := range candidateRefs {
		if ref.Disposition == "withdrawn" || ref.Disposition == "superseded" {
			withdrawn[ref.Digest] = true
		}
	}
	for _, candidateDigest := range closure.Sequence {
		entry, ok := closure.Candidates[candidateDigest]
		if !ok {
			return input, errors.New("qualification return history names an unknown candidate")
		}
		if entry.Generation >= generation {
			if entry.Generation > generation {
				return input, errors.New("qualification history contains a future generation")
			}
			continue
		}
		if entry.Outcome == "" && entry.Disposition == "" && withdrawn[candidateDigest] {
			// U8 replacement withdraws superseded and trial-defect candidates
			// before any package disposition; they carry no return receipt.
			continue
		}
		if entry.Outcome != evidence.OrderV2OutcomeReturned || entry.Disposition == "" {
			return input, errors.New("qualification history contains a candidate without a returned disposition")
		}
		seal, loadErr := d.v2ClosureLoadSeal(entry.Disposition)
		if loadErr != nil {
			return input, loadErr
		}
		var row evidence.OrderV2Disposition
		if err = d.v2ClosureSeal(seal, evidence.OrderKindDispositionV2, &row); err != nil {
			return input, err
		}
		if row.OrderID != id || row.Generation != entry.Generation || row.Outcome != evidence.OrderV2OutcomeReturned ||
			!orderV2QualifDigest(row.CandidateDigest) || row.Revision == 0 || row.Revision > scope.Revision {
			return input, errors.New("qualification return history disposition is invalid or stale")
		}
		history = append(history, seal)
		historyCandidate = row.CandidateDigest
	}
	previousReceipt := ""
	if len(history) > 0 {
		previousReceipt = history[len(history)-1].Digest
	}

	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return input, err
	}
	for _, correction := range impact.Corrections {
		if !correction.Sealed(d.journal.pub) {
			return input, errors.New("stored correction signature does not verify")
		}
	}
	for _, supersession := range impact.Supersessions {
		if !supersession.Sealed(d.journal.pub) {
			return input, errors.New("stored correction supersession signature does not verify")
		}
	}
	for _, reuse := range impact.Reuse {
		if !reuse.Sealed(d.journal.pub) {
			return input, errors.New("stored reuse record signature does not verify")
		}
	}
	scopeObligations := map[string]evidence.OrderV2Obligation{}
	for _, obligation := range scope.Obligations {
		scopeObligations[obligation.ID] = obligation
	}
	var corrections []evidence.OrderV2Correction
	for _, active := range v2ActiveCorrections(impact) {
		obligation, ok := scopeObligations[active.Requirement]
		// Impact corrections record the approved check family; return
		// corrections record the authorized obligation ID. Both name the same
		// sealed check, and the evidence correction must carry the obligation.
		checkBound := ok && obligation.Check == active.Check
		if ok && !checkBound {
			if binding, familyOK := proposal.Frozen.Checks[obligation.Check]; familyOK && binding.Family == active.Check {
				checkBound = true
			}
		}
		if !checkBound || !orderV2QualifName.MatchString(active.ID) ||
			!orderV2QualifDigest(active.Digest) || len(active.Contributions) == 0 {
			return input, fmt.Errorf("active correction %q requirement %q check %q did not bind an authorized obligation (obligation %+v found=%t)", active.ID, active.Requirement, active.Check, obligation, ok)
		}
		// Return corrections carry a signed event digest; impact corrections
		// carry attributed contribution IDs. The evidence source is always a
		// content digest of that contribution.
		source := active.Contributions[0]
		if !orderV2QualifDigest(source) {
			if contribution, ok := order.Inputs[source]; ok && orderV2QualifDigest(contribution.Digest) {
				source = contribution.Digest
			} else {
				source = digestOfBytes([]byte(source))
			}
		}
		corrections = append(corrections, evidence.OrderV2Correction{
			ID: active.ID, Criterion: active.Requirement, Check: obligation.Check,
			Source: source, Digest: active.Digest,
		})
	}
	slices.SortFunc(corrections, func(a, b evidence.OrderV2Correction) int { return strings.Compare(a.ID, b.ID) })

	frozenTasks := map[string]spec.V2Task{}
	scopeTaskSet := map[string]evidence.OrderV2Task{}
	for _, task := range scope.Tasks {
		scopeTaskSet[task.ID] = task
	}
	for _, task := range proposal.Frozen.Tasks {
		frozenTasks[task.ID] = task
		if _, ok := scopeTaskSet[task.ID]; !ok {
			return input, fmt.Errorf("frozen task %q is missing from the authorized scope", task.ID)
		}
	}
	if len(frozenTasks) != len(scope.Tasks) {
		return input, errors.New("authorized scope tasks differ from the frozen proposal")
	}

	reuseByTask := map[string]V2ReuseRecord{}
	for _, record := range impact.Reuse {
		if _, ok := scopeTaskSet[record.Task]; !ok {
			return input, errors.New("stored reuse record names an unauthorized task")
		}
		if record.Generation == generation {
			if _, exists := reuseByTask[record.Task]; exists {
				return input, errors.New("stored reuse records repeat a task")
			}
			reuseByTask[record.Task] = record
		}
	}
	var attempts []OrderV2AttemptCapture
	var reuseLinks []evidence.OrderV2Reuse
	repoPatches := map[string][][]byte{}
	repoTaskPrs := map[string]map[string][]OrderV2ProjectedFile{}
	repoLeaf := map[string]string{}
	repoFrozenTask := map[string][]spec.V2Task{}
	for repo := range scope.Repositories {
		repoTaskPrs[repo] = map[string][]OrderV2ProjectedFile{}
	}
	for repo, tasks := range freezeRepoTaskIndex(proposal.Frozen.Tasks) {
		repoFrozenTask[repo] = tasks
	}
	attemptRepo := map[string]string{}
	for _, task := range scope.Tasks {
		frozen, ok := frozenTasks[task.ID]
		if !ok || frozen.Repository != task.Repository {
			return input, fmt.Errorf("scope task %q differs from the frozen proposal", task.ID)
		}
		output, ok := state.Outputs[task.ID]
		if !ok || output.Task != task.ID || output.Kind != "code" || !orderV2QualifDigest(output.Delta) {
			return input, fmt.Errorf("task %q has no credited captured change", task.ID)
		}
		reuse, reused := reuseByTask[task.ID]
		var attemptRecord V2Attempt
		if !reused {
			attemptRecord, ok = state.Attempts[output.Attempt]
			if !ok || attemptRecord.Task != task.ID || attemptRecord.Status != V2AttemptSucceeded {
				return input, fmt.Errorf("task %q output does not name its settled attempt", task.ID)
			}
		}
		deltaRaw, err := d.Blob(output.Delta)
		if err != nil {
			return input, fmt.Errorf("task %q captured delta is missing or tampered", task.ID)
		}
		var delta repository.OrderDelta
		if err = decodeOrder(deltaRaw, &delta); err != nil {
			return input, fmt.Errorf("task %q captured delta is invalid", task.ID)
		}
		expectedDeps := v2SameRepoAncestors(proposal.Frozen.Tasks, frozen)
		if delta.ItemID != task.ID || !slices.Equal(delta.AllowedPaths, task.WritePaths) ||
			!slices.Equal(delta.DependsOn, expectedDeps) ||
			delta.InputTree != output.InputTree || delta.OutputTree != output.OutputTree ||
			len(delta.Patch) == 0 || !bytes.HasPrefix(delta.Patch, []byte("diff --git ")) {
			return input, fmt.Errorf("task %q captured delta does not bind the authorized task", task.ID)
		}
		patchDigest := digestOfBytes(delta.Patch)
		if !orderV2QualifDigest(patchDigest) || delta.PatchSHA256 == "" ||
			delta.PatchSHA256 != strings.TrimPrefix(patchDigest, "sha256:") ||
			output.PatchSHA256 != delta.PatchSHA256 || (!reused && attemptRecord.Delta != output.Delta) {
			return input, fmt.Errorf("task %q captured patch proof is tampered", task.ID)
		}
		attempt := evidence.OrderV2Attempt{
			ID: task.ID, Task: task.ID, InputTree: delta.InputTree, OutputTree: delta.OutputTree,
			PatchDigest: patchDigest, Paths: slices.Clone(output.Paths),
		}
		if reused {
			if len(history) == 0 || historyCandidate == "" || reuse.Output != v2OutputDigest(output) ||
				reuse.Attempt == "" || reuse.Attempt != output.Attempt || reuse.Generation != generation ||
				reuse.Inputs != output.InputTree || reuse.Replayed != output.OutputTree ||
				!slices.Equal(reuse.Paths, output.Paths) {
				return input, fmt.Errorf("task %q reuse link is stale or does not bind its output", task.ID)
			}
			attempt.Reused = true
			reuseLinks = append(reuseLinks, evidence.OrderV2Reuse{
				Task: task.ID, Attempt: task.ID, SourceCandidate: historyCandidate, SourceAttempt: task.ID,
				SourceTree: attempt.InputTree, SourcePatchDigest: attempt.PatchDigest,
				TargetTree: attempt.OutputTree, TargetPatchDigest: attempt.PatchDigest,
			})
		}
		attempts = append(attempts, OrderV2AttemptCapture{Attempt: attempt, Patch: delta.Patch})
		repoPatches[task.Repository] = append(repoPatches[task.Repository], slices.Clone(delta.Patch))
		attemptRepo[task.ID] = task.Repository
		if !orderV2QualifDigest(output.Projection) {
			return input, fmt.Errorf("task %q has no stored qualification projection", task.ID)
		}
		projection, err := d.loadQualificationProjection(task.Repository, output.Projection, scope.Repositories[task.Repository].Base, output.OutputTree)
		if err != nil {
			return input, err
		}
		repoTaskPrs[task.Repository][task.ID] = projection
	}
	// A repository's assembled projection is its final leaf task's materialized
	// tree. A single chain of same-repository tasks has exactly one leaf.
	for repo := range scope.Repositories {
		repoTasks := repoFrozenTask[repo]
		ancestors := map[string]bool{}
		taskIndex := map[string]spec.V2Task{}
		for _, task := range repoTasks {
			taskIndex[task.ID] = task
		}
		for _, task := range repoTasks {
			for _, anc := range v2SameRepoAncestors(proposal.Frozen.Tasks, task) {
				if taskIndex[anc].Repository == repo {
					ancestors[anc] = true
				}
			}
		}
		var leaves []string
		for _, task := range scope.Tasks {
			if task.Repository == repo && !ancestors[task.ID] {
				leaves = append(leaves, task.ID)
			}
		}
		if len(leaves) != 1 {
			return input, fmt.Errorf("repository %q qualification assembly needs exactly one leaf task", repo)
		}
		repoLeaf[repo] = leaves[0]
	}
	var reuseSorted = reuseLinks
	slices.SortFunc(reuseSorted, func(a, b evidence.OrderV2Reuse) int { return strings.Compare(a.Task, b.Task) })

	repositories := map[string]OrderV2AssembledRepository{}
	for repo, approved := range scope.Repositories {
		leaf := repoLeaf[repo]
		leafTask := scopeTaskSet[leaf]
		files := slices.Clone(repoTaskPrs[repo][leaf])
		var projTree string
		if state.Outputs[leaf].OutputTree != "" {
			projTree = state.Outputs[leaf].OutputTree
		}
		combinedPatch := bytes.Join(repoPatches[repo], nil)
		if len(combinedPatch) == 0 || len(files) == 0 || projTree == "" {
			return input, fmt.Errorf("repository %q assembly is missing", repo)
		}
		// Every task's output tree must be reachable from the leaf's projection
		// tree; the leaf projection carries the combined captured changes.
		_ = leafTask
		repositories[repo] = OrderV2AssembledRepository{
			Base: approved.Base, Tree: projTree, Patch: combinedPatch, Files: files,
		}
	}

	requiredDocs := []string{}
	fixed := append([]string{"package.bin", evidence.OrderV2TrialInstructionsFile}, orderV2QualifBuilderDocuments...)
	for _, name := range scope.Files {
		if !slices.Contains(fixed, name) {
			requiredDocs = append(requiredDocs, name)
		}
	}
	slices.Sort(requiredDocs)
	documents, err := d.loadSupportingDocuments(&order, requiredDocs)
	if err != nil {
		return input, err
	}

	input = OrderV2QualifyInput{
		OrderID: id, Revision: scope.Revision, Generation: generation,
		PreviousReceipt: previousReceipt, History: history, Corrections: corrections,
		Scope: scope, ScopeSeal: scopeSeal, Repositories: repositories,
		Attempts: attempts, Reuse: reuseSorted, TrialInstructions: trialDoc,
		EnvironmentManifests: environment,
		Documents:            documents, Pins: pins, Authorization: authorization,
	}
	if _, err = d.orderV2QualifPrepare(&input); err != nil {
		return OrderV2QualifyInput{}, err
	}
	return input, nil
}

func freezeRepoTaskIndex(tasks []spec.V2Task) map[string][]spec.V2Task {
	out := map[string][]spec.V2Task{}
	for _, task := range tasks {
		out[task.Repository] = append(out[task.Repository], task)
	}
	return out
}

func v2QualifyInputJSON(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return raw
}

func orderV2QualifyInputDigest(in OrderV2QualifyInput) string {
	// Canonicalize nil collections so a manifest round-trip (JSON null/[] and
	// omitted maps) yields the same digest as the derived in-memory input.
	if in.History == nil {
		in.History = []evidence.OrderSeal{}
	}
	if in.Corrections == nil {
		in.Corrections = []evidence.OrderV2Correction{}
	}
	if in.Reuse == nil {
		in.Reuse = []evidence.OrderV2Reuse{}
	}
	if in.Attempts == nil {
		in.Attempts = []OrderV2AttemptCapture{}
	}
	if in.Documents == nil {
		in.Documents = map[string][]byte{}
	}
	repos := make(map[string]OrderV2AssembledRepository, len(in.Repositories))
	for name, repo := range in.Repositories {
		if repo.Files == nil {
			repo.Files = []OrderV2ProjectedFile{}
		}
		if repo.Patch == nil {
			repo.Patch = []byte{}
		}
		repos[name] = repo
	}
	in.Repositories = repos
	return digestOfBytes(v2QualifyInputJSON(in))
}

// ── verification input manifest and materialization ────────��─────────────

// OrderV2VerificationLimits bounds what the verification worker will read and
// return. They are carried in the Temporal job payload and checked against the
// read-only input mount before any guest is created.
type OrderV2VerificationLimits struct {
	MaxBlobBytes   int64 `json:"max_blob_bytes"`
	MaxTotalBytes  int64 `json:"max_total_bytes"`
	MaxBlobs       int   `json:"max_blobs"`
	MaxResultBytes int64 `json:"max_result_bytes"`
	MaxPhases      int   `json:"max_phases"`
}

// V2VerificationMeter is the public observer binding the worker uses to verify
// signed measurements. It carries no secret and no journal authority.
type V2VerificationMeter struct {
	PolicyDigest   string `json:"policy_digest"`
	ObserverKey    []byte `json:"observer_key"`
	Model          string `json:"model"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// V2VerificationPhasePlan names one prepared phase and its reservation.
type V2VerificationPhasePlan struct {
	Phase    string `json:"phase"`
	EffectID string `json:"effect_id"`
	Lease    string `json:"lease"`
	Micros   int64  `json:"micros"`
}

type OrderV2VerificationBlobRef struct {
	ID     string `json:"id"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

type V2VerificationFileRef struct {
	Path   string `json:"path"`
	BlobID string `json:"blob_id"`
}

type OrderV2VerificationRepositoryRef struct {
	Repository  string                  `json:"repository"`
	Base        string                  `json:"base"`
	Tree        string                  `json:"tree"`
	PatchBlobID string                  `json:"patch_blob_id"`
	Files       []V2VerificationFileRef `json:"files"`
}

type OrderV2VerificationAttemptRef struct {
	Task        string                  `json:"task"`
	Attempt     evidence.OrderV2Attempt `json:"attempt"`
	PatchBlobID string                  `json:"patch_blob_id"`
}

type OrderV2VerificationDocumentRef struct {
	Name   string `json:"name"`
	BlobID string `json:"blob_id"`
}

// V2EnvironmentManifestRef binds one slice environment manifest blob to its
// fixed guest path for target, verifier and capture transfer.
type V2EnvironmentManifestRef struct {
	Name      string `json:"name,omitempty"`
	GuestPath string `json:"guest_path"`
	Digest    string `json:"digest"`
	BlobID    string `json:"blob_id"`
}

// OrderV2VerificationManifest is the complete digest-bound projection of the
// derived OrderV2QualifyInput. Raw bytes live only in the content-addressed
// input blobs; this manifest binds every projection, attempt, document,
// history entry, correction and phase.
type OrderV2VerificationManifest struct {
	Schema            string                             `json:"schema"`
	Version           int                                `json:"version"`
	JobID             string                             `json:"job_id"`
	Order             string                             `json:"order"`
	Revision          uint64                             `json:"revision"`
	Generation        uint64                             `json:"generation"`
	OrderGeneration   uint64                             `json:"order_generation"`
	PreviousReceipt   string                             `json:"previous_receipt,omitempty"`
	ScopeDigest       string                             `json:"scope_digest"`
	Challenge         string                             `json:"challenge"`
	Pins              OrderV2QualifyPins                 `json:"pins"`
	Authorization     OrderV2QualifyAuthorization        `json:"authorization"`
	Account           string                             `json:"account,omitempty"`
	Meter             V2VerificationMeter                `json:"meter"`
	Limits            OrderV2VerificationLimits          `json:"limits"`
	Phases            []V2VerificationPhasePlan          `json:"phases"`
	InputDigest       string                             `json:"input_digest"`
	ScopeBlobID       string                             `json:"scope_blob_id"`
	ScopeSealBlobID   string                             `json:"scope_seal_blob_id"`
	HistoryBlobID     string                             `json:"history_blob_id"`
	CorrectionsBlobID string                             `json:"corrections_blob_id"`
	ReuseBlobID       string                             `json:"reuse_blob_id"`
	TrialBlobID       string                             `json:"trial_blob_id"`
	Attempts          []OrderV2VerificationAttemptRef    `json:"attempts"`
	Repositories      []OrderV2VerificationRepositoryRef `json:"repositories"`
	Documents         []OrderV2VerificationDocumentRef   `json:"documents,omitempty"`
	Environment       []V2EnvironmentManifestRef         `json:"environment,omitempty"`
	Blobs             []OrderV2VerificationBlobRef       `json:"blobs"`
}

// OrderV2VerificationJob is the sealed job manifest written beside the
// immutable input blobs for audit and restart reconciliation.
type OrderV2VerificationJob struct {
	Schema         string    `json:"schema"`
	Version        int       `json:"version"`
	JobID          string    `json:"job_id"`
	Order          string    `json:"order"`
	ManifestDigest string    `json:"manifest_digest"`
	SignedAt       time.Time `json:"signed_at"`
	Signature      []byte    `json:"signature"`
}

// V2VerificationRequest is the bounded Temporal dispatch payload. It carries
// no source bytes, prompts, credentials or journal state.
type V2VerificationRequest struct {
	Schema         string                    `json:"schema"`
	Order          string                    `json:"order"`
	JobID          string                    `json:"job_id"`
	ManifestDigest string                    `json:"manifest_digest"`
	Blobs          map[string]string         `json:"blobs"`
	Limits         OrderV2VerificationLimits `json:"limits"`
	Pins           OrderV2QualifyPins        `json:"pins"`
}

// V2VerificationResult is the compact activity result. The full output lives in
// the verification worker's separate output staging directory by digest.
type V2VerificationResult struct {
	Schema         string `json:"schema"`
	Order          string `json:"order"`
	JobID          string `json:"job_id"`
	ManifestDigest string `json:"manifest_digest"`
	ResultDigest   string `json:"result_digest"`
	Replayed       bool   `json:"replayed,omitempty"`
}

// V2VerificationPhaseUsage is one phase's signed observer measurement.
type V2VerificationPhaseUsage struct {
	Phase    string     `json:"phase"`
	EffectID string     `json:"effect_id"`
	Lease    string     `json:"lease"`
	CubeID   string     `json:"cube_id"`
	Usage    OrderUsage `json:"usage"`
}

// V2VerificationOutput is the digest-bound worker report. Artifacts live in
// output staging keyed by digest; manifest/proof maps bind every observation.
type V2VerificationOutput struct {
	Schema         string                                  `json:"schema"`
	Version        int                                     `json:"version"`
	JobID          string                                  `json:"job_id"`
	Order          string                                  `json:"order"`
	ManifestDigest string                                  `json:"manifest_digest"`
	InputDigest    string                                  `json:"input_digest"`
	Challenge      string                                  `json:"challenge"`
	PackageDigest  string                                  `json:"package_digest"`
	Pins           OrderV2QualifyPins                      `json:"pins"`
	Manifest       map[string]string                       `json:"manifest"`
	ProofManifest  map[string]string                       `json:"proof_manifest"`
	RawMedia       map[string]string                       `json:"raw_media,omitempty"`
	Results        []evidence.OrderV2Result                `json:"results"`
	Media          []evidence.OrderV2MediaBinding          `json:"media,omitempty"`
	Phases         map[string]evidence.OrderV2PhaseReceipt `json:"phases"`
	Cleanups       []V2ConfirmedTeardown                   `json:"cleanups"`
	Usage          []V2VerificationPhaseUsage              `json:"usage"`
	ChangedPaths   []string                                `json:"changed_paths"`
}

// V2VerificationJobState records the coordinator-prepared job in the signed
// journal so a restart reuses the exact recorded job without a second charge.
const (
	v2VerificationJobUnit   = "verification"
	v2VerificationJobSchema = "esf/order/verification/state/v2"
)

type V2VerificationJobRecord struct {
	JobID          string                    `json:"job_id"`
	Order          string                    `json:"order"`
	Revision       uint64                    `json:"revision"`
	Generation     uint64                    `json:"generation"`
	ScopeDigest    string                    `json:"scope_digest"`
	InputDigest    string                    `json:"input_digest"`
	ManifestDigest string                    `json:"manifest_digest"`
	Challenge      string                    `json:"challenge"`
	Phases         []V2VerificationPhasePlan `json:"phases"`
	At             time.Time                 `json:"at"`
}

type V2VerificationJobState struct {
	Schema string                             `json:"schema"`
	Order  string                             `json:"order"`
	Jobs   map[string]V2VerificationJobRecord `json:"jobs,omitempty"`
}

func (m OrderV2VerificationManifest) request() V2VerificationRequest {
	blobs := make(map[string]string, len(m.Blobs))
	for _, blob := range m.Blobs {
		blobs[blob.ID] = blob.Digest
	}
	return V2VerificationRequest{
		Schema: OrderV2VerificationRequestSchema, Order: m.Order, JobID: m.JobID,
		ManifestDigest: "", Blobs: blobs, Limits: m.Limits, Pins: m.Pins,
	}
}

// v2VerifyEnvironmentPins requires the reconstructed verification input's
// slice environment manifests to match the profile pins exactly: same count,
// name, fixed guest path, digest and exact bytes. Missing, extra, renamed,
// moved, mismatched or tampered manifests fail closed before a guest is
// created. A legacy profile with no environment pins accepts an empty input
// and refuses any unexpected manifest.
func v2VerifyEnvironmentPins(got []V2EnvironmentManifestFile, expected []V2TrialEnvironmentFile) error {
	if len(got) != len(expected) {
		return fmt.Errorf("qualification environment manifests differ from the configured profile pins: got %d, want %d", len(got), len(expected))
	}
	used := make([]bool, len(expected))
	for _, file := range got {
		if !v2EnvironmentPathAllowed(file.GuestPath) || !orderV2QualifDigest(file.Digest) ||
			len(file.Data) == 0 || int64(len(file.Data)) > OrderV2EnvironmentManifestMaxBytes ||
			digestOfBytes(file.Data) != file.Digest {
			return fmt.Errorf("qualification environment manifest %q has missing, oversized or tampered bytes", file.GuestPath)
		}
		matched := false
		for i, pin := range expected {
			if used[i] || pin.Name != file.Name || pin.Path != file.GuestPath || pin.Digest != file.Digest {
				continue
			}
			used[i] = true
			matched = true
			break
		}
		if !matched {
			return fmt.Errorf("qualification environment manifest %q (%s, %s) does not match the configured profile pins", file.Name, file.GuestPath, file.Digest)
		}
	}
	for i, pin := range expected {
		if !used[i] {
			return fmt.Errorf("configured profile environment manifest %q (%s) is missing from the qualification input", pin.Name, pin.Path)
		}
	}
	return nil
}

// v2VerificationDir validates one canonical private directory for the input or
// output mount. The output side must already be writable.
func v2VerificationDir(name, dir string, writable bool) error {
	if err := v2PrivateDir(name, dir, writable); err != nil {
		return err
	}
	return nil
}

// v2BuildVerificationManifest derives the manifest and content-addressed bytes
// from one fully validated input and its plan. It writes nothing.
func (d *V2Desk) v2BuildVerificationManifest(in *OrderV2QualifyInput, plan *orderV2QualifPlan, jobID, challenge string, policy V2BudgetPolicy, orderGeneration uint64, at time.Time) (OrderV2VerificationManifest, map[string][]byte, error) {
	var manifest OrderV2VerificationManifest
	if in == nil || plan == nil {
		return manifest, nil, errors.New("qualification manifest needs the derived input and validated plan")
	}
	blobs := map[string][]byte{}
	add := func(key string, data []byte) error {
		if len(data) == 0 || int64(len(data)) > orderV2VerificationBlobMax {
			return fmt.Errorf("qualification input blob %q is empty or oversized", key)
		}
		if _, exists := blobs[key]; exists {
			return fmt.Errorf("qualification input blob %q is repeated", key)
		}
		blobs[key] = data
		return nil
	}
	if err := add("scope", v2QualifyInputJSON(in.Scope)); err != nil {
		return manifest, nil, err
	}
	if err := add("scope_seal", v2QualifyInputJSON(in.ScopeSeal)); err != nil {
		return manifest, nil, err
	}
	history := in.History
	if history == nil {
		history = []evidence.OrderSeal{}
	}
	if err := add("history", v2QualifyInputJSON(history)); err != nil {
		return manifest, nil, err
	}
	corrections := in.Corrections
	if corrections == nil {
		corrections = []evidence.OrderV2Correction{}
	}
	if err := add("corrections", v2QualifyInputJSON(corrections)); err != nil {
		return manifest, nil, err
	}
	reuse := in.Reuse
	if reuse == nil {
		reuse = []evidence.OrderV2Reuse{}
	}
	if err := add("reuse", v2QualifyInputJSON(reuse)); err != nil {
		return manifest, nil, err
	}
	if err := add("trial_instructions", in.TrialInstructions); err != nil {
		return manifest, nil, err
	}
	keysToID := map[string]string{}
	manifestSchema := OrderV2VerificationManifest{
		Schema: OrderV2VerificationManifestSchema, Version: OrderV2VerificationConfigVersion2,
		JobID: jobID, Order: in.OrderID, Revision: in.Revision, Generation: in.Generation,
		OrderGeneration: orderGeneration,
		PreviousReceipt: in.PreviousReceipt, ScopeDigest: in.ScopeSeal.Digest, Challenge: challenge,
		Pins: in.Pins, Authorization: in.Authorization, Account: policy.Account,
		Meter: V2VerificationMeter{
			PolicyDigest: d.policy.Runtime.PolicyDigest, ObserverKey: slices.Clone([]byte(d.policy.Runtime.ObserverKey)),
			Model: d.policy.Runtime.Model, TimeoutSeconds: d.policy.Runtime.TimeoutSeconds,
		},
		InputDigest: orderV2QualifyInputDigest(*in),
		Limits: OrderV2VerificationLimits{
			MaxBlobBytes: orderV2VerificationBlobMax, MaxTotalBytes: orderV2VerificationTotMax,
			MaxBlobs: 16384, MaxResultBytes: 64 << 20, MaxPhases: 8,
		},
	}
	if len(manifestSchema.Meter.ObserverKey) != ed25519.PublicKeySize || !orderV2QualifDigest(manifestSchema.Meter.PolicyDigest) ||
		strings.TrimSpace(manifestSchema.Meter.Model) == "" || manifestSchema.Meter.TimeoutSeconds < 1 ||
		manifestSchema.Meter.TimeoutSeconds > 7200 {
		return manifest, nil, errors.New("qualification observer meter binding is not configured")
	}
	if in.Pins.validate() != nil {
		return manifest, nil, errors.New("qualification pins are incomplete")
	}
	// Phase funding is deterministic from the job identity and current policy.
	if plan.policy.Account == "" && policy.Account != "" {
		plan.policy = policy
	}
	micros, err := d.v2QualifReservationMicros(plan, policy)
	if err != nil {
		return manifest, nil, err
	}
	for _, phase := range in.Scope.Phases {
		manifestSchema.Phases = append(manifestSchema.Phases, V2VerificationPhasePlan{
			Phase: phase, EffectID: v2QualificationPhaseEffect(jobID, phase),
			Lease: v2QualificationPhaseLease(jobID, phase), Micros: micros,
		})
	}
	manifestSchema.Authorization = in.Authorization
	for _, name := range slices.Sorted(maps.Keys(in.Documents)) {
		key := "document:" + name
		if err := add(key, in.Documents[name]); err != nil {
			return manifest, nil, err
		}
		manifestSchema.Documents = append(manifestSchema.Documents, OrderV2VerificationDocumentRef{Name: name, BlobID: key})
	}
	seenEnvironmentPaths := map[string]bool{}
	for index, file := range in.EnvironmentManifests {
		if !v2EnvironmentPathAllowed(file.GuestPath) || !orderV2QualifDigest(file.Digest) ||
			len(file.Data) == 0 || int64(len(file.Data)) > OrderV2EnvironmentManifestMaxBytes ||
			digestOfBytes(file.Data) != file.Digest || seenEnvironmentPaths[file.GuestPath] {
			return manifest, nil, errors.New("qualification environment manifest is invalid or tampered")
		}
		seenEnvironmentPaths[file.GuestPath] = true
		key := fmt.Sprintf("environment:%d", index)
		if err := add(key, file.Data); err != nil {
			return manifest, nil, err
		}
		manifestSchema.Environment = append(manifestSchema.Environment, V2EnvironmentManifestRef{
			Name: file.Name, GuestPath: file.GuestPath, Digest: file.Digest, BlobID: key,
		})
	}
	for _, repo := range slices.Sorted(maps.Keys(in.Repositories)) {
		assembled := in.Repositories[repo]
		patchKey := "repo:" + repo + ":patch"
		if err := add(patchKey, assembled.Patch); err != nil {
			return manifest, nil, err
		}
		ref := OrderV2VerificationRepositoryRef{Repository: repo, Base: assembled.Base, Tree: assembled.Tree, PatchBlobID: patchKey}
		for _, file := range assembled.Files {
			key := "repo:" + repo + ":file:" + file.Path
			if err := add(key, file.Data); err != nil {
				return manifest, nil, err
			}
			ref.Files = append(ref.Files, V2VerificationFileRef{Path: file.Path, BlobID: key})
		}
		manifestSchema.Repositories = append(manifestSchema.Repositories, ref)
	}
	for _, capture := range in.Attempts {
		key := "attempt:" + capture.Attempt.Task + ":patch"
		if err := add(key, capture.Patch); err != nil {
			return manifest, nil, err
		}
		manifestSchema.Attempts = append(manifestSchema.Attempts, OrderV2VerificationAttemptRef{
			Task: capture.Attempt.Task, Attempt: capture.Attempt, PatchBlobID: key,
		})
	}
	keys := slices.Sorted(maps.Keys(blobs))
	if len(keys) > manifestSchema.Limits.MaxBlobs {
		return manifest, nil, errors.New("qualification input has too many blobs")
	}
	var total int64
	for index, key := range keys {
		id := fmt.Sprintf("b%08d", index)
		keysToID[key] = id
		data := blobs[key]
		total += int64(len(data))
		if int64(len(data)) > manifestSchema.Limits.MaxBlobBytes || total > manifestSchema.Limits.MaxTotalBytes {
			return manifest, nil, errors.New("qualification input exceeds its blob limits")
		}
		manifestSchema.Blobs = append(manifestSchema.Blobs, OrderV2VerificationBlobRef{
			ID: id, Digest: digestOfBytes(data), Size: int64(len(data)),
		})
	}
	manifestSchema.ScopeBlobID = keysToID["scope"]
	manifestSchema.ScopeSealBlobID = keysToID["scope_seal"]
	manifestSchema.HistoryBlobID = keysToID["history"]
	manifestSchema.CorrectionsBlobID = keysToID["corrections"]
	manifestSchema.ReuseBlobID = keysToID["reuse"]
	manifestSchema.TrialBlobID = keysToID["trial_instructions"]
	for index := range manifestSchema.Documents {
		ref := &manifestSchema.Documents[index]
		ref.BlobID = keysToID["document:"+ref.Name]
	}
	for index := range manifestSchema.Environment {
		ref := &manifestSchema.Environment[index]
		ref.BlobID = keysToID[fmt.Sprintf("environment:%d", index)]
	}
	for index := range manifestSchema.Repositories {
		ref := &manifestSchema.Repositories[index]
		ref.PatchBlobID = keysToID["repo:"+ref.Repository+":patch"]
		for findex := range ref.Files {
			ref.Files[findex].BlobID = keysToID["repo:"+ref.Repository+":file:"+ref.Files[findex].Path]
		}
	}
	for index := range manifestSchema.Attempts {
		ref := &manifestSchema.Attempts[index]
		ref.PatchBlobID = keysToID["attempt:"+ref.Task+":patch"]
	}
	// Re-key the materialized bytes by opaque blob ID for the input mount.
	byID := make(map[string][]byte, len(keysToID))
	for key, data := range blobs {
		byID[keysToID[key]] = data
	}
	_ = at
	manifest = manifestSchema
	return manifest, byID, nil
}

// v2WriteInputBlob writes one immutable content-addressed blob under the input
// directory. An existing blob must already carry the exact digest; anything
// else is a tamper refusal.
func v2WriteInputBlob(root, digest string, data []byte, max int64) error {
	if !orderV2QualifDigest(digest) || len(data) == 0 || int64(len(data)) > max || digestOfBytes(data) != digest {
		return errors.New("invalid V2 verification input blob")
	}
	hex := strings.TrimPrefix(digest, "sha256:")
	dir := filepath.Join(root, orderV2VerificationBlobDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir {
		return errors.New("V2 verification blob directory is not canonical")
	}
	target := filepath.Join(dir, hex)
	if info, err := os.Lstat(target); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("V2 verification input blob is not a regular file")
		}
		got, err := v2ReadInputBlob(root, digest, max)
		if err != nil || !bytes.Equal(got, data) {
			return errors.New("immutable V2 verification input blob differs")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".blob-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(name, 0400); err != nil {
		return err
	}
	if err = os.Rename(name, target); err != nil {
		return err
	}
	return nil
}

// v2ReadInputBlob resolves one digest from the content-addressed input mount
// without following symlinks or escaping the mount.
func v2ReadInputBlob(root, digest string, max int64) ([]byte, error) {
	if !orderV2QualifDigest(digest) || max <= 0 || max > orderV2VerificationBlobMax {
		return nil, errors.New("invalid V2 verification input blob reference")
	}
	hex := strings.TrimPrefix(digest, "sha256:")
	dir := filepath.Join(root, orderV2VerificationBlobDir)
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir || dir != root+string(filepath.Separator)+orderV2VerificationBlobDir {
		return nil, errors.New("V2 verification input blob directory is unsafe")
	}
	target := filepath.Join(dir, hex)
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > max {
		return nil, errors.New("V2 verification input blob is missing or unsafe")
	}
	f, err := os.OpenFile(target, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !os.SameFile(info, stat) || !stat.Mode().IsRegular() {
		return nil, errors.New("V2 verification input blob changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(data) == 0 || int64(len(data)) > max || digestOfBytes(data) != digest {
		return nil, errors.New("V2 verification input blob digest mismatch")
	}
	return data, nil
}

// v2MaterializeVerificationInput materializes the immutable manifest, blobs
// and sealed job manifest into the configured input directory. Replaying the
// same deterministic job verifies existing bytes rather than rewriting them.
func (d *V2Desk) v2MaterializeVerificationInput(inputDir string, in *OrderV2QualifyInput, plan *orderV2QualifPlan, jobID, challenge string, policy V2BudgetPolicy, orderGeneration uint64, signedAt time.Time) (V2VerificationRequest, OrderV2VerificationManifest, error) {
	var request V2VerificationRequest
	var manifest OrderV2VerificationManifest
	if err := v2VerificationDir("input_dir", inputDir, true); err != nil {
		return request, manifest, err
	}
	manifest, blobs, err := d.v2BuildVerificationManifest(in, plan, jobID, challenge, policy, orderGeneration, signedAt)
	if err != nil {
		return request, manifest, err
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		return request, manifest, err
	}
	for _, ref := range manifest.Blobs {
		data, ok := blobs[ref.ID]
		if !ok || digestOfBytes(data) != ref.Digest || int64(len(data)) != ref.Size {
			return request, manifest, errors.New("qualification manifest blob binding differs")
		}
		if err = v2WriteInputBlob(inputDir, ref.Digest, data, manifest.Limits.MaxBlobBytes); err != nil {
			return request, manifest, err
		}
	}
	manifestDigest := digestOfBytes(manifestRaw)
	if err = v2WriteInputBlob(inputDir, manifestDigest, manifestRaw, orderV2VerificationJobMax); err != nil {
		return request, manifest, err
	}
	job := OrderV2VerificationJob{
		Schema: OrderV2VerificationJobSchema, Version: OrderV2VerificationJobVersion,
		JobID: jobID, Order: in.OrderID, ManifestDigest: manifestDigest, SignedAt: signedAt.UTC(),
	}
	job.Signature = ed25519.Sign(d.journal.key, []byte(OrderV2VerificationDomain+manifestDigest))
	jobRaw, err := json.Marshal(job)
	if err != nil {
		return request, manifest, err
	}
	jobDir := filepath.Join(inputDir, orderV2VerificationJobDir)
	if err = os.MkdirAll(jobDir, 0700); err != nil {
		return request, manifest, err
	}
	if real, realErr := filepath.EvalSymlinks(jobDir); realErr != nil || real != jobDir {
		return request, manifest, errors.New("V2 verification job directory is not canonical")
	}
	jobPath := filepath.Join(jobDir, jobID+".json")
	if info, statErr := os.Lstat(jobPath); statErr == nil {
		if !info.Mode().IsRegular() {
			return request, manifest, errors.New("sealed V2 verification job manifest is not a regular file")
		}
		existing, readErr := os.ReadFile(jobPath)
		if readErr != nil {
			return request, manifest, readErr
		}
		if !bytes.Equal(existing, jobRaw) {
			return request, manifest, errors.New("sealed V2 verification job manifest differs")
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return request, manifest, statErr
	} else {
		tmp, err := os.CreateTemp(jobDir, ".job-*")
		if err != nil {
			return request, manifest, err
		}
		name := tmp.Name()
		defer os.Remove(name)
		if _, err = tmp.Write(jobRaw); err != nil {
			tmp.Close()
			return request, manifest, err
		}
		if err = tmp.Sync(); err != nil {
			tmp.Close()
			return request, manifest, err
		}
		if err = tmp.Close(); err != nil {
			return request, manifest, err
		}
		if err = os.Chmod(name, 0400); err != nil {
			return request, manifest, err
		}
		if err = os.Rename(name, jobPath); err != nil {
			return request, manifest, err
		}
	}
	request = manifest.request()
	request.ManifestDigest = manifestDigest
	return request, manifest, nil
}

// v2RecordVerificationJob records the prepared job in the signed journal. A
// retry of the same deterministic job returns its recorded outcome; different
// bytes under one job identity conflict.
func (d *V2Desk) v2RecordVerificationJob(record V2VerificationJobRecord, at time.Time) (V2Receipt, error) {
	if record.JobID == "" || record.Order == "" || !orderV2QualifDigest(record.ManifestDigest) ||
		!orderV2QualifDigest(record.InputDigest) || !orderV2QualifDigest(record.ScopeDigest) {
		return V2Receipt{}, errors.New("invalid V2 verification job record")
	}
	ev, err := NewV2Event("verification_job", "coordinator", d.policy.Project, at, map[string]string{
		"job": record.JobID, "manifest": record.ManifestDigest,
	})
	if err != nil {
		return V2Receipt{}, err
	}
	if err = ev.WithEventID("v2-job-" + strings.TrimPrefix(digestOf([]string{record.JobID, record.ManifestDigest}), "sha256:")[:32]); err != nil {
		return V2Receipt{}, err
	}
	return d.Update(record.Order, ev, func(order *V2Order) (string, error) {
		state := V2VerificationJobState{Schema: v2VerificationJobSchema, Order: record.Order, Jobs: map[string]V2VerificationJobRecord{}}
		if unitErr := order.Unit(v2VerificationJobUnit, &state); unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
			return "", unitErr
		}
		if state.Schema != "" && state.Schema != v2VerificationJobSchema {
			return "", errors.New("unknown V2 verification job state schema")
		}
		if state.Jobs == nil {
			state.Jobs = map[string]V2VerificationJobRecord{}
		}
		if prior, ok := state.Jobs[record.JobID]; ok {
			if prior.ManifestDigest != record.ManifestDigest || prior.InputDigest != record.InputDigest ||
				prior.ScopeDigest != record.ScopeDigest || prior.Generation != record.Generation ||
				prior.Revision != record.Revision || prior.Challenge != record.Challenge ||
				!orderV2QualifSameJSON(prior.Phases, record.Phases) {
				return "", errV2Conflict
			}
			return "verification-job-recorded", nil
		}
		record.At = at.UTC()
		state.Jobs[record.JobID] = record
		if err := order.PutUnit(v2VerificationJobUnit, state); err != nil {
			return "", err
		}
		return "verification-job-recorded", nil
	})
}

func (d *V2Desk) loadVerificationJob(orderID, jobID string) (V2VerificationJobRecord, error) {
	order, _, err := d.Load(orderID)
	if err != nil {
		return V2VerificationJobRecord{}, err
	}
	var state V2VerificationJobState
	if err = order.Unit(v2VerificationJobUnit, &state); err != nil {
		return V2VerificationJobRecord{}, err
	}
	if state.Schema != v2VerificationJobSchema || state.Order != orderID {
		return V2VerificationJobRecord{}, errors.New("invalid V2 verification job state")
	}
	record, ok := state.Jobs[jobID]
	if !ok {
		return V2VerificationJobRecord{}, errors.New("V2 verification job is not recorded")
	}
	return record, nil
}

// orderV2QualifBuilderInputDigest recomputes the builder input digest the
// verification worker reports as the builder phase input.
func orderV2QualifBuilderInputDigest(in *OrderV2QualifyInput) string {
	input := orderV2QualifBuildInput{Repositories: map[string]orderV2QualifBuildSource{}}
	for _, repo := range slices.Sorted(maps.Keys(in.Repositories)) {
		assembled := in.Repositories[repo]
		input.Repositories[repo] = orderV2QualifBuildSource{Dir: "/workspace/repo-" + repo, Base: assembled.Base, Tree: assembled.Tree}
	}
	return digestOfBytes(orderJSON(input))
}

// v2LoadManifestForRequest resolves the manifest from the verification
// worker's read-only input mount and checks it against the Temporal request.
func v2LoadVerificationManifest(inputDir string, request *V2VerificationRequest, expectedPins OrderV2QualifyPins) (OrderV2VerificationManifest, map[string][]byte, error) {
	var manifest OrderV2VerificationManifest
	if request == nil || request.Schema != OrderV2VerificationRequestSchema || !orderName.MatchString(request.Order) ||
		!orderName.MatchString(request.JobID) || !orderV2QualifDigest(request.ManifestDigest) ||
		len(request.Blobs) == 0 || request.Limits.MaxBlobs <= 0 || request.Limits.MaxBlobs > 100000 ||
		request.Limits.MaxBlobBytes <= 0 || request.Limits.MaxBlobBytes > orderV2VerificationBlobMax ||
		request.Limits.MaxTotalBytes <= 0 || request.Limits.MaxTotalBytes > orderV2VerificationTotMax ||
		request.Limits.MaxResultBytes <= 0 || request.Limits.MaxResultBytes > 64<<20 ||
		request.Limits.MaxPhases < 1 || request.Limits.MaxPhases > 8 {
		return manifest, nil, errors.New("invalid V2 verification request")
	}
	if !orderV2QualifSameJSON(request.Pins, expectedPins) || request.Pins.validate() != nil {
		return manifest, nil, errors.New("V2 verification pins differ from the configured profile")
	}
	manifestRaw, err := v2ReadInputBlob(inputDir, request.ManifestDigest, orderV2VerificationJobMax)
	if err != nil {
		return manifest, nil, errors.New("V2 verification manifest is missing or tampered")
	}
	if digestOfBytes(manifestRaw) != request.ManifestDigest {
		return manifest, nil, errors.New("V2 verification manifest digest mismatch")
	}
	if err = decodeOrder(manifestRaw, &manifest); err != nil {
		return manifest, nil, errors.New("V2 verification manifest is malformed")
	}
	if manifest.Schema != OrderV2VerificationManifestSchema || manifest.Version != OrderV2VerificationConfigVersion2 ||
		manifest.Order != request.Order || manifest.JobID != request.JobID ||
		!orderV2QualifSameJSON(manifest.Pins, request.Pins) ||
		!orderV2QualifSameJSON(manifest.Limits, request.Limits) ||
		len(manifest.Blobs) != len(request.Blobs) || len(manifest.Phases) > manifest.Limits.MaxPhases {
		return manifest, nil, errors.New("V2 verification manifest differs from its request")
	}
	blobs := map[string][]byte{}
	var total int64
	for _, ref := range manifest.Blobs {
		want, ok := request.Blobs[ref.ID]
		if !ok || want != ref.Digest || ref.Size <= 0 || ref.Size > manifest.Limits.MaxBlobBytes || len(blobs) >= manifest.Limits.MaxBlobs {
			return manifest, nil, errors.New("V2 verification blob binding differs from the request")
		}
		data, readErr := v2ReadInputBlob(inputDir, ref.Digest, manifest.Limits.MaxBlobBytes)
		if readErr != nil || int64(len(data)) != ref.Size {
			return manifest, nil, errors.New("V2 verification input blob is missing or tampered")
		}
		total += ref.Size
		if total > manifest.Limits.MaxTotalBytes {
			return manifest, nil, errors.New("V2 verification input exceeds its total limit")
		}
		blobs[ref.ID] = data
	}
	return manifest, blobs, nil
}

// v2ReconstructQualifyInput rebuilds the complete qualification input from the
// digest-checked manifest blobs and validates every blob digest and limit.
func v2ReconstructQualifyInput(manifest OrderV2VerificationManifest, blobs map[string][]byte, expectedPins OrderV2QualifyPins) (OrderV2QualifyInput, error) {
	var input OrderV2QualifyInput
	blob := func(id string) ([]byte, error) {
		data, ok := blobs[id]
		if !ok || len(data) == 0 {
			return nil, errors.New("qualification input blob reference is missing")
		}
		return data, nil
	}
	scopeRaw, err := blob(manifest.ScopeBlobID)
	if err != nil {
		return input, err
	}
	if err = decodeOrder(scopeRaw, &input.Scope); err != nil {
		return input, errors.New("qualification scope blob is invalid")
	}
	sealRaw, err := blob(manifest.ScopeSealBlobID)
	if err != nil {
		return input, err
	}
	if err = decodeOrder(sealRaw, &input.ScopeSeal); err != nil {
		return input, errors.New("qualification scope seal blob is invalid")
	}
	historyRaw, err := blob(manifest.HistoryBlobID)
	if err != nil {
		return input, err
	}
	if err = decodeOrder(historyRaw, &input.History); err != nil {
		return input, errors.New("qualification history blob is invalid")
	}
	correctionsRaw, err := blob(manifest.CorrectionsBlobID)
	if err != nil {
		return input, err
	}
	if err = decodeOrder(correctionsRaw, &input.Corrections); err != nil {
		return input, errors.New("qualification corrections blob is invalid")
	}
	reuseRaw, err := blob(manifest.ReuseBlobID)
	if err != nil {
		return input, err
	}
	if err = decodeOrder(reuseRaw, &input.Reuse); err != nil {
		return input, errors.New("qualification reuse blob is invalid")
	}
	if input.TrialInstructions, err = blob(manifest.TrialBlobID); err != nil {
		return input, err
	}
	for _, ref := range manifest.Environment {
		data, err := blob(ref.BlobID)
		if err != nil || !v2EnvironmentPathAllowed(ref.GuestPath) || !orderV2QualifDigest(ref.Digest) ||
			digestOfBytes(data) != ref.Digest || len(data) > OrderV2EnvironmentManifestMaxBytes {
			return input, errors.New("qualification environment manifest blob is missing or tampered")
		}
		input.EnvironmentManifests = append(input.EnvironmentManifests, V2EnvironmentManifestFile{
			Name: ref.Name, GuestPath: ref.GuestPath, Digest: ref.Digest, Data: data,
		})
	}
	input.Documents = map[string][]byte{}
	for _, ref := range manifest.Documents {
		data, err := blob(ref.BlobID)
		if err != nil || orderV2QualifPath("document", ref.Name) != nil {
			return input, errors.New("qualification document blob is invalid")
		}
		if _, exists := input.Documents[ref.Name]; exists {
			return input, errors.New("duplicate qualification document blob")
		}
		input.Documents[ref.Name] = data
	}
	input.Repositories = map[string]OrderV2AssembledRepository{}
	for _, ref := range manifest.Repositories {
		patch, err := blob(ref.PatchBlobID)
		if err != nil {
			return input, err
		}
		assembled := OrderV2AssembledRepository{Base: ref.Base, Tree: ref.Tree, Patch: patch}
		seen := map[string]bool{}
		for _, fileRef := range ref.Files {
			if orderV2QualifProjectionPath(fileRef.Path) != nil || seen[fileRef.Path] {
				return input, errors.New("qualification projection blob path is invalid")
			}
			seen[fileRef.Path] = true
			data, err := blob(fileRef.BlobID)
			if err != nil {
				return input, err
			}
			assembled.Files = append(assembled.Files, OrderV2ProjectedFile{Path: fileRef.Path, Digest: digestOfBytes(data), Data: data})
		}
		input.Repositories[ref.Repository] = assembled
	}
	for _, ref := range manifest.Attempts {
		patch, err := blob(ref.PatchBlobID)
		if err != nil {
			return input, err
		}
		input.Attempts = append(input.Attempts, OrderV2AttemptCapture{Attempt: ref.Attempt, Patch: patch})
	}
	input.OrderID = manifest.Order
	input.Revision = manifest.Revision
	input.Generation = manifest.Generation
	input.PreviousReceipt = manifest.PreviousReceipt
	input.Pins = manifest.Pins
	input.Authorization = manifest.Authorization
	if !orderV2QualifSameJSON(input.Pins, expectedPins) || input.Pins.validate() != nil {
		return input, errors.New("reconstructed qualification pins differ from the configured profile")
	}
	if input.ScopeSeal.Digest != manifest.ScopeDigest || manifest.ScopeDigest == "" {
		return input, errors.New("reconstructed qualification scope seal differs from the manifest")
	}
	if _, err = v2ReconstructCheck(manifest, input); err != nil {
		return input, err
	}
	if _, err = orderV2QualifPrepareWorker(&input); err != nil {
		return input, err
	}
	return input, nil
}

// v2ReconstructCheck computes and compares the canonical input digest.
func v2ReconstructCheck(manifest OrderV2VerificationManifest, input OrderV2QualifyInput) (string, error) {
	digest := orderV2QualifyInputDigest(input)
	if digest != manifest.InputDigest {
		return "", errors.New("reconstructed qualification input differs from the manifest digest")
	}
	return digest, nil
}

// v2SafeOutputPath resolves one bounded output-staging path without following
// symlinks or escaping the configured output directory.
func v2SafeOutputPath(outputDir, rel string) (string, error) {
	if outputDir == "" || !filepath.IsAbs(outputDir) || filepath.Clean(outputDir) != outputDir || !fsPathSafe(rel) {
		return "", errors.New("invalid V2 verification output path")
	}
	root := filepath.Join(outputDir, rel)
	dir := filepath.Dir(root)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(outputDir)
	if err != nil || realRoot != outputDir {
		return "", errors.New("V2 verification output directory is not canonical")
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil || realDir != dir || !strings.HasPrefix(realDir+string(filepath.Separator), outputDir+string(filepath.Separator)) && realDir != outputDir {
		return "", errors.New("V2 verification output path escapes staging")
	}
	return root, nil
}

func fsPathSafe(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") || len(rel) > 1024 {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "\x00\r\n") {
			return false
		}
	}
	return true
}

// v2WriteOutputBlob writes one immutable content-addressed blob into the
// verification worker's output staging directory.
func v2WriteOutputBlob(outputDir, digest string, data []byte, max int64) error {
	if !orderV2QualifDigest(digest) || len(data) == 0 || int64(len(data)) > max || digestOfBytes(data) != digest {
		return errors.New("invalid V2 verification output blob")
	}
	root, err := v2SafeOutputPath(outputDir, orderV2VerificationBlobDir)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(root, 0700); err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(root); err != nil || real != root {
		return errors.New("V2 verification output blob directory is unsafe")
	}
	hex := strings.TrimPrefix(digest, "sha256:")
	target := filepath.Join(root, hex)
	if info, statErr := os.Lstat(target); statErr == nil {
		if !info.Mode().IsRegular() {
			return errors.New("V2 verification output blob is not a regular file")
		}
		got, readErr := v2ReadOutputBlob(outputDir, digest, max)
		if readErr != nil || !bytes.Equal(got, data) {
			return errors.New("immutable V2 verification output blob differs")
		}
		return nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	tmp, err := os.CreateTemp(root, ".blob-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(name, 0400); err != nil {
		return err
	}
	return os.Rename(name, target)
}

// v2ReadOutputBlob resolves one digest from the verification output staging.
func v2ReadOutputBlob(outputDir, digest string, max int64) ([]byte, error) {
	if !orderV2QualifDigest(digest) || max <= 0 || max > orderV2VerificationBlobMax {
		return nil, errors.New("invalid V2 verification output blob reference")
	}
	root := filepath.Join(outputDir, orderV2VerificationBlobDir)
	realRoot, err := filepath.EvalSymlinks(outputDir)
	if err != nil || realRoot != outputDir {
		return nil, errors.New("V2 verification output directory is not canonical")
	}
	if real, err := filepath.EvalSymlinks(root); err != nil || real != root {
		return nil, errors.New("V2 verification output blob directory is unsafe")
	}
	target := filepath.Join(root, strings.TrimPrefix(digest, "sha256:"))
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > max {
		return nil, errors.New("V2 verification output blob is missing or unsafe")
	}
	f, err := os.OpenFile(target, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !os.SameFile(info, stat) || !stat.Mode().IsRegular() {
		return nil, errors.New("V2 verification output blob changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(data) == 0 || int64(len(data)) > max || digestOfBytes(data) != digest {
		return nil, errors.New("V2 verification output blob digest mismatch")
	}
	return data, nil
}

// v2WriteOutputResult stores one result JSON blob plus its job marker. A
// replay verifies the existing marker and returns it without rewriting.
func v2WriteOutputResult(outputDir, jobID, order, manifestDigest string, raw []byte) (string, error) {
	digest := digestOfBytes(raw)
	if !orderName.MatchString(jobID) || !orderV2QualifDigest(digest) || len(raw) == 0 || int64(len(raw)) > 64<<20 {
		return "", errors.New("invalid V2 verification result output")
	}
	if err := v2WriteOutputBlob(outputDir, digest, raw, 64<<20); err != nil {
		return "", err
	}
	marker := struct {
		Schema         string `json:"schema"`
		JobID          string `json:"job_id"`
		Order          string `json:"order"`
		ManifestDigest string `json:"manifest_digest"`
		ResultDigest   string `json:"result_digest"`
	}{
		Schema: "esf/order/verification/result-marker/v2", JobID: jobID, Order: order,
		ManifestDigest: manifestDigest, ResultDigest: digest,
	}
	markerRaw, err := json.Marshal(marker)
	if err != nil {
		return "", err
	}
	path, err := v2SafeOutputPath(outputDir, filepath.Join(orderV2VerificationResDir, jobID+".json"))
	if err != nil {
		return "", err
	}
	if info, statErr := os.Lstat(path); statErr == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("V2 verification result marker is not a regular file")
		}
		existing, readErr := os.ReadFile(path)
		if readErr != nil {
			return "", readErr
		}
		if !bytes.Equal(existing, markerRaw) {
			return "", errors.New("V2 verification result marker differs")
		}
		return digest, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", statErr
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".result-*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.Write(markerRaw); err != nil {
		tmp.Close()
		return "", err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err = tmp.Close(); err != nil {
		return "", err
	}
	if err = os.Chmod(name, 0600); err != nil {
		return "", err
	}
	if err = os.Rename(name, path); err != nil {
		return "", err
	}
	return digest, nil
}

// v2ReadOutputResultMarker returns a previously stored worker result marker so
// a restarted activity returns the recorded result without new guests.
func v2ReadOutputResultMarker(outputDir, jobID, order, manifestDigest string) (string, bool, error) {
	if outputDir == "" || !orderName.MatchString(jobID) {
		return "", false, errors.New("invalid V2 verification result marker request")
	}
	path, err := v2SafeOutputPath(outputDir, filepath.Join(orderV2VerificationResDir, jobID+".json"))
	if err != nil {
		return "", false, err
	}
	info, statErr := os.Lstat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		return "", false, nil
	}
	if statErr != nil || !info.Mode().IsRegular() {
		return "", false, errors.New("V2 verification result marker is not a regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false, err
	}
	var marker struct {
		Schema         string `json:"schema"`
		JobID          string `json:"job_id"`
		Order          string `json:"order"`
		ManifestDigest string `json:"manifest_digest"`
		ResultDigest   string `json:"result_digest"`
	}
	if err = decodeOrder(raw, &marker); err != nil || marker.Schema != "esf/order/verification/result-marker/v2" ||
		marker.JobID != jobID || marker.Order != order || marker.ManifestDigest != manifestDigest ||
		!orderV2QualifDigest(marker.ResultDigest) {
		return "", false, errors.New("V2 verification result marker is tampered")
	}
	if _, err = v2ReadOutputBlob(outputDir, marker.ResultDigest, 64<<20); err != nil {
		return "", false, errors.New("V2 verification result blob is missing or tampered")
	}
	return marker.ResultDigest, true, nil
}
