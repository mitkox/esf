package factory

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

func TestOrderViewMeasures(t *testing.T) {
	d, _, _ := grantFixture(t)
	s, seq := orderReviewState(t, d)
	candidate := func(unit, status string) evidence.OrderSeal {
		t.Helper()
		result := evidence.OrderResult{ID: "once", Status: status, Details: orderJSON(measuredValue{Actual: "one", Unit: unit})}
		seal, err := evidence.SealOrder("candidate", evidence.OrderCandidate{
			ScopeDigest: s.Scope.Digest, Generation: s.Generation, Results: []evidence.OrderResult{result},
		}, d.journal.key)
		if err != nil {
			t.Fatal(err)
		}
		return seal
	}
	s.Stage = "Held"
	s.Prior = []evidence.OrderSeal{candidate("row", "PASS")}
	s.Candidate = candidate("batch", "FAIL")
	if err := d.journal.append(s.ID, seq, "observed", s); err != nil {
		t.Fatal(err)
	}
	v, err := d.View(s.ID)
	if err != nil || len(v.Criteria) != 1 {
		t.Fatalf("view criteria = %v, %v", v.Criteria, err)
	}
	for field, want := range map[string]string{
		"unit": "row", "actual": "one", "actual_unit": "batch", "status": "FAIL",
		"previous": "one", "previous_unit": "row", "previous_status": "PASS",
	} {
		if got := v.Criteria[0][field]; got != want {
			t.Errorf("%s = %v, want %s", field, got, want)
		}
	}
}

func TestOrderViewDraftOwner(t *testing.T) {
	d, _, _ := grantFixture(t)
	s, seq := orderReviewState(t, d)
	d.policy.Approvals.People["owner"] = d.policy.Approvals.People["r1"]
	d.policy.Approvals.ReviewPath = "/review"
	s.Stage, s.Scope, s.Policy = "Draft", evidence.OrderSeal{}, digestOf(d.policy)
	s.Draft.Questions = []spec.Question{{ID: "choice", Sources: []string{"product/unique"}, Choices: []string{"A", "B"}}}
	if err := d.journal.append(s.ID, seq, "question", s); err != nil {
		t.Fatal(err)
	}
	check := func(user string, want bool) {
		t.Helper()
		v, err := d.ViewFor(s.ID, user, "owner")
		if err != nil || (v.DecisionURL != "") != want {
			t.Errorf("decision for %s = %q, %v, want available %v", user, v.DecisionURL, err, want)
		}
	}
	check("owner", true)
	check("r2", false)
	s.Choices = map[string]string{"choice": "A"}
	if err := d.journal.append(s.ID, seq+1, "resolved", s); err != nil {
		t.Fatal(err)
	}
	check("owner", false)
}

func TestOrderIndexLoadsOnlyRequestedJournals(t *testing.T) {
	d := testOrderDesk(t)
	importPower(t, d)
	if err := os.Mkdir(filepath.Join(d.journal.root, "zulu"), 0700); err != nil {
		t.Fatal(err)
	}
	rows, total, err := d.Index(0, 1)
	if err != nil || total != 2 || len(rows) != 1 || rows[0].ID != "meter" {
		t.Fatalf("first page = %+v, total %d, %v", rows, total, err)
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 1 || string(decoded[0]["subject"]) == "" || string(decoded[0]["subject"]) == `""` {
		t.Fatalf("V1 index row lost its subject: %s", raw)
	}
	if _, _, err := d.Index(1, 1); err == nil {
		t.Fatal("invalid journal on the requested page was accepted")
	}
}

// ── V2 team view (U14) ─────────────────────────────────────────────────────

func v2ViewFixture(t *testing.T) *v2DecisionFixture {
	t.Helper()
	f := v2DecisionFixtureFor(t)
	f.desk.policy.Approvals.People["carol"] = OrderPerson{Teams: "carol", GitHub: "carol", Roles: []string{"contributor"}}
	f.desk.policy.Approvals.People["quiet"] = OrderPerson{Teams: "quiet", GitHub: "quiet", Roles: []string{"reader"}}
	return f
}

func TestV2ViewShowsGoalDecisionOwnersAndAttribution(t *testing.T) {
	f := v2ViewFixture(t)
	route := f.scopeRoute(t, "route-scope")
	if len(route.Assignments) == 0 {
		t.Fatalf("unexpected scope route: %+v", route)
	}
	view, err := f.desk.V2ViewFor(f.order.ID, "rev1", V2RoleReviewer)
	if err != nil {
		t.Fatal(err)
	}
	if view.Schema != V2ViewSchema || view.ID != f.order.ID || view.Version != V2ViewVersion ||
		!strings.HasPrefix(view.Head, "h2-") || !strings.HasPrefix(view.Projection, "sha256:") {
		t.Fatalf("incomplete projection identity: %+v", view)
	}
	if view.Goal.Text != discoveryRequestText || view.Goal.Author != "alice" || view.Goal.Team != "core" {
		t.Fatalf("goal is not the recorded request: %+v", view.Goal)
	}
	if view.Stage != V2StageScopeReview || view.State.Class != "pending_judgment" || view.Current == nil {
		t.Fatalf("current decision is not first: %s %+v %+v", view.Stage, view.State, view.Current)
	}
	if view.Current.Purpose != "scope" || view.Current.Status != "pending" || len(view.Current.Owners) < 2 {
		t.Fatalf("unexpected current decision: %+v", view.Current)
	}
	owners := map[string]bool{}
	for _, owner := range view.Current.Owners {
		owners[owner.Person] = true
	}
	if !owners["operator"] || !owners["rev1"] {
		t.Fatalf("decision owners are incomplete: %+v", view.Current.Owners)
	}
	if len(view.Holds) == 0 || view.Holds[0].Kind != "pending_judgment" || len(view.Holds[0].Owners) == 0 {
		t.Fatalf("pending judgment hold is missing: %+v", view.Holds)
	}
	if len(view.Sources) != 2 || view.Sources[0].ID != "request" || view.Sources[0].Author != "alice" ||
		view.Sources[1].ID != "device" || view.Sources[1].Author != "carol" {
		t.Fatalf("attributed sources are wrong: %+v", view.Sources)
	}
	if len(view.Examples) != 3 || len(view.Tasks) != 4 {
		t.Fatalf("proposal sections are incomplete: %d examples, %d tasks", len(view.Examples), len(view.Tasks))
	}
	if view.Examples[0].Status != "waiting" || view.Examples[0].Expected == "" {
		t.Fatalf("example expectation is incomplete: %+v", view.Examples[0])
	}
	artifacts := map[string]V2ArtifactView{}
	for _, artifact := range view.Artifacts {
		artifacts[artifact.Name] = artifact
	}
	for _, name := range []string{"request.json", "proposal.json", "decisions.json"} {
		if _, ok := artifacts[name]; !ok {
			t.Errorf("missing generated artifact %s", name)
		}
	}
	if view.Spend.CeilingMicros != 20_000_000 || view.Spend.EstimatedMicros == 0 {
		t.Errorf("spend is not the approved budget: %+v", view.Spend)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	// The private expectation and verifier digest live in the check binding,
	// never in the public proposal or the console projection.
	for _, secret := range []string{"private-expectation-2f9c", strings.Repeat("a", 64)} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("projection leaked private check material %q", secret)
		}
	}
	// The reviewer packet is bound to the immutable decision subject.
	var packet *V2ArtifactView
	for _, artifact := range view.Artifacts {
		if artifact.Kind == "packet" {
			copied := artifact
			packet = &copied
		}
	}
	if packet == nil || packet.Subject != view.Current.Subject {
		t.Fatalf("reviewer packet missing or bound to another subject: %+v", packet)
	}
	data, err := f.desk.V2Attachment(view, packet.Name, packet.Subject)
	if err != nil {
		t.Fatal(err)
	}
	var shown V2DecisionPresentation
	if err := json.Unmarshal(data, &shown); err != nil || shown.SubjectDigest != view.Current.Subject {
		t.Fatalf("packet does not carry the immutable subject: %v", err)
	}
	if _, err := f.desk.V2Attachment(view, packet.Name, "sha256:"+strings.Repeat("0", 64)); !errors.Is(err, ErrV2ViewArtifact) {
		t.Fatalf("changed decision subject was accepted: %v", err)
	}

	contributor, err := f.desk.V2ViewFor(f.order.ID, "carol", V2RoleContributor)
	if err != nil {
		t.Fatal(err)
	}
	if contributor.Role != V2RoleContributor || len(contributor.Current.Owners) < 2 {
		t.Fatalf("contributor projection differs: %+v", contributor.Current)
	}
	for _, artifact := range contributor.Artifacts {
		if artifact.Kind == "packet" {
			t.Fatalf("contributor saw a reviewer-only packet %q", artifact.Name)
		}
	}
	if _, err := f.desk.V2Attachment(contributor, packet.Name, packet.Subject); !errors.Is(err, ErrV2ViewArtifact) {
		t.Fatalf("contributor fetched a reviewer-only packet: %v", err)
	}
	// The declared class can never exceed the live role. A reviewer-only role
	// is not granted by asking for it.
	if _, err := f.desk.V2ViewFor(f.order.ID, "quiet", V2RoleReviewer); !errors.Is(err, ErrV2ViewAccess) {
		t.Fatalf("unassigned reviewer class was accepted: %v", err)
	}
	if reader, err := f.desk.V2ViewFor(f.order.ID, "quiet", V2RoleReader); err != nil || reader.Role != V2RoleReader {
		t.Fatalf("reader projection failed: %+v, %v", reader.State, err)
	}
	if _, err := f.desk.V2ViewFor(f.order.ID, "ghost", V2RoleReader); !errors.Is(err, ErrV2ViewAccess) {
		t.Fatalf("unregistered person was accepted: %v", err)
	}
	// A revocation in the live policy takes effect on the next read.
	delete(f.desk.policy.Approvals.People, "rev1")
	if _, err := f.desk.V2ViewFor(f.order.ID, "rev1", V2RoleReviewer); !errors.Is(err, ErrV2ViewAccess) {
		t.Fatalf("revoked reader kept access: %v", err)
	}
}

type v2ViewEvidence struct {
	Proof, Trial, Fixture, Media, Package []byte
	Ref                                   V2CandidateRef
}

// v2ViewPublishCandidate writes one signed candidate and its immutable blobs,
// then publishes the compact reference the console reads.
func v2ViewPublishCandidate(t *testing.T, f *v2DecisionFixture) v2ViewEvidence {
	t.Helper()
	f.reload(t)
	order := f.order
	pkg, err := f.desk.StoreBlob([]byte("package bytes"))
	if err != nil {
		t.Fatal(err)
	}
	trial, err := f.desk.StoreBlob([]byte("# Trial\nUse a new permitted site and date range."))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := f.desk.StoreBlob([]byte("raw programmatic proof"))
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := f.desk.StoreBlob([]byte("private fixture bytes"))
	if err != nil {
		t.Fatal(err)
	}
	media, err := f.desk.StoreBlob([]byte("\x89PNG sanitized derivative"))
	if err != nil {
		t.Fatal(err)
	}
	tool := "sha256:" + strings.Repeat("c", 64)
	results := []evidence.OrderV2Result{
		{ID: "restart", Check: "restart-identities", Status: evidence.OrderV2StatusPass, Actual: "0",
			Unit: "duplicate event identity", PackageDigest: pkg, TargetCubeID: "cube-target",
			Challenge: "challenge-1", FixtureDigest: fixture, ToolDigest: tool,
			RawProofDigest: proof, Proof: "proof-restart.bin"},
		{ID: "site", Check: "site-selection", Status: evidence.OrderV2StatusFail, Actual: "south",
			Unit: "site", PackageDigest: pkg, TargetCubeID: "cube-target",
			Challenge: "challenge-1", FixtureDigest: fixture, ToolDigest: tool,
			RawProofDigest: proof, Proof: "proof-site.bin"},
		{ID: "sample", Check: "sample-export", Status: evidence.OrderV2StatusPendingHuman,
			PackageDigest: pkg, TargetCubeID: "cube-target", Challenge: "challenge-1"},
	}
	manifest := map[string]string{
		"package.bin": pkg, "trial.md": trial, "proof-restart.bin": proof,
		"proof-site.bin": proof, "fixture-restart.bin": fixture, "media-site.png": media,
		// Hostile or non-segment names never enter the allowlist.
		"../escape": proof, "<script>alert(1)</script>": proof, "proof-../../x": proof,
	}
	generation := order.Generation + 1
	scope := evidence.OrderV2Scope{OrderID: order.ID, Revision: order.Revision, Generation: generation, TrialInstructionsDigest: trial}
	scopeSeal, err := evidence.SealOrder(evidence.OrderKindScopeV2, scope, f.desk.journal.key)
	if err != nil {
		t.Fatal(err)
	}
	candidate := evidence.OrderV2Candidate{
		OrderID: order.ID, Revision: order.Revision, ScopeDigest: scopeSeal.Digest,
		Generation: generation, Challenge: "challenge-1",
		Repositories:  map[string]evidence.OrderV2CombinedTree{},
		Phases:        map[string]evidence.OrderV2PhaseReceipt{},
		PackageDigest: pkg, Manifest: manifest,
		ProofManifest:     map[string]string{"restart": proof, "site": proof},
		Results:           results,
		TrialInstructions: trial,
	}
	seal, err := evidence.SealOrder(evidence.OrderKindCandidateV2, candidate, f.desk.journal.key)
	if err != nil {
		t.Fatal(err)
	}
	ref := V2CandidateRef{Digest: seal.Digest, Generation: generation, At: *f.clock}
	if _, err = f.desk.PublishCandidate(order.ID, f.event(t, "publish_candidate", "publish-candidate"), ref); err != nil {
		t.Fatal(err)
	}
	if _, err = f.desk.V2RecordCandidate(order.ID, scopeSeal, seal); err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	return v2ViewEvidence{Proof: []byte("raw programmatic proof"), Trial: []byte("# Trial\nUse a new permitted site and date range."),
		Fixture: []byte("private fixture bytes"), Media: []byte("\x89PNG sanitized derivative"), Package: []byte("package bytes"), Ref: ref}
}

func TestV2ViewBindsProjectionCandidateAndRoleFiles(t *testing.T) {
	f := v2ViewFixture(t)
	route := f.scopeRoute(t, "route-scope")
	grant, _, lastEvent, answer := f.authorizeScope(t, route)
	if grant.SubjectDigest == "" {
		t.Fatal("scope was not authorized")
	}
	// A repeated confirmation returns the recorded winner instead of counting
	// twice. The view displays that winner.
	replayed, err := f.desk.V2Decide(t.Context(), f.access, f.order.ID, V2DecisionResponse{Event: lastEvent, Answer: answer})
	if err != nil || !replayed.Complete {
		t.Fatalf("duplicate confirmation did not recover the winner: %+v, %v", replayed, err)
	}
	settled, err := f.desk.V2ViewFor(f.order.ID, "rev1", V2RoleReviewer)
	if err != nil {
		t.Fatal(err)
	}
	if settled.Current == nil || settled.Current.Winner == nil ||
		settled.Current.Winner.Resolution != replayed.Resolution || settled.Current.Status != "settled" {
		t.Fatalf("settled decision does not show the winner: %+v", settled.Current)
	}
	before := settled
	// A comment changes the head, so every previously issued projection stops
	// matching. The independent vote stays recorded.
	comment := f.event(t, "contribute", "comment-1")
	if _, err = f.desk.Update(f.order.ID, comment, func(o *V2Order) (string, error) {
		return "contribution", o.AddContribution(V2Contribution{
			ID: "followup", Author: "carol", Text: "Please also include the device name.",
			Digest: digestOf("Please also include the device name."), Revision: o.Revision, At: f.now(),
		})
	}); err != nil {
		t.Fatal(err)
	}
	after, err := f.desk.V2ViewFor(f.order.ID, "rev1", V2RoleReviewer)
	if err != nil {
		t.Fatal(err)
	}
	if before.Head == after.Head || before.Projection == after.Projection {
		t.Fatal("a changed view kept the old head or projection")
	}
	status, err := f.desk.V2DecisionStatusFor(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	counted := 0
	for _, count := range status.Counts {
		counted += count
	}
	if counted == 0 {
		t.Fatal("an unchanged independent vote disappeared after the comment")
	}
	f.reload(t)
	evidenceFixture := v2ViewPublishCandidate(t, f)
	view, err := f.desk.V2ViewFor(f.order.ID, "rev1", V2RoleReviewer)
	if err != nil {
		t.Fatal(err)
	}
	if view.State.Class != "failed" || view.Candidate == nil || !view.Candidate.Sealed ||
		view.Candidate.Package == "" {
		t.Fatalf("candidate evidence is not projected: %+v %+v", view.State, view.Candidate)
	}
	if len(view.Candidate.Missing) != 0 {
		t.Fatalf("sample criterion should be pending human, not missing: %+v", view.Candidate)
	}
	tasks := map[string]V2TaskView{}
	for _, task := range view.Tasks {
		tasks[task.ID] = task
	}
	if tasks["client-site"].State != "failed" || tasks["service-replay"].State != "verified" {
		t.Fatalf("task states are wrong: %+v", tasks)
	}
	examples := map[string]V2ExampleView{}
	for _, example := range view.Examples {
		examples[example.ID] = example
	}
	if examples["restart"].Status != "pass" || examples["restart"].Proof != "proof-restart.bin" ||
		examples["site"].Status != "fail" || examples["site"].Observed != "south" ||
		examples["sample"].Status != "pending_human" {
		t.Fatalf("observed behavior is not paired with expectations: %+v", examples)
	}
	if view.Trial == nil || !view.Trial.Available || view.Trial.Instructions == nil ||
		view.Trial.Instructions.Name != "trial.md" {
		t.Fatalf("trial instructions are not exposed: %+v", view.Trial)
	}
	data, err := f.desk.V2Attachment(view, "proof-restart.bin", "")
	if err != nil || string(data) != string(evidenceFixture.Proof) {
		t.Fatalf("reviewer proof download failed: %v", err)
	}
	if _, err := f.desk.V2Attachment(view, "fixture-restart.bin", ""); err != nil {
		t.Fatalf("reviewer fixture download failed: %v", err)
	}
	for _, artifact := range view.Artifacts {
		if strings.ContainsAny(artifact.Name, "<>/") || strings.Contains(artifact.Name, "..") {
			t.Fatalf("unsafe evidence name entered the allowlist: %q", artifact.Name)
		}
	}
	if _, err := f.desk.V2Attachment(view, "../escape", ""); !errors.Is(err, ErrV2ViewArtifact) {
		t.Fatalf("unsafe name was served: %v", err)
	}

	contributor, err := f.desk.V2ViewFor(f.order.ID, "carol", V2RoleContributor)
	if err != nil {
		t.Fatal(err)
	}
	if contributor.Examples[0].ProofRestricted != true || contributor.Examples[0].Proof != "" {
		t.Fatalf("reviewer-only proof was exposed to a contributor: %+v", contributor.Examples[0])
	}
	if _, err := f.desk.V2Attachment(contributor, "proof-restart.bin", ""); !errors.Is(err, ErrV2ViewArtifact) {
		t.Fatalf("contributor fetched reviewer-only proof: %v", err)
	}
	if data, err := f.desk.V2Attachment(contributor, "media-site.png", ""); err != nil || string(data) != string(evidenceFixture.Media) {
		t.Fatalf("contributor could not fetch sanitized media: %v", err)
	}
	if data, err := f.desk.V2Attachment(contributor, "trial.md", ""); err != nil || string(data) != string(evidenceFixture.Trial) {
		t.Fatalf("contributor could not fetch trial instructions: %v", err)
	}
}

func TestV2ViewShowsTrialReceiptsAndDisposition(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	f.mustLaunch("trial-ana", "launch-view-1")
	route := f.route("route-view-package")
	accept := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}}
	out, err := f.vote(route, "ana", accept, "accept-view")
	if err != nil {
		t.Fatal(err)
	}
	f.desk.now = func() time.Time { return time.Now().UTC() }
	view, err := f.desk.V2ViewFor(f.orderID, "ana", V2RoleTrial)
	if err != nil {
		t.Fatal(err)
	}
	if view.Package == nil || view.Package.Outcome != evidence.OrderV2OutcomeAccepted ||
		len(view.Package.TrialBlockers) != 0 || view.Package.Evidence == nil {
		t.Fatalf("package projection: %+v", view.Package)
	}
	if view.State.Class != "closed" || !view.Closed {
		t.Fatalf("accepted order is not closed: %+v", view.State)
	}
	candidate := view.Candidate
	if candidate == nil || !candidate.Sealed || !candidate.Current || candidate.Disposition != evidence.OrderV2OutcomeAccepted {
		t.Fatalf("current candidate: %+v", candidate)
	}
	if candidate.DispositionDetail == nil || !candidate.DispositionDetail.Signed ||
		candidate.DispositionDetail.Outcome != evidence.OrderV2OutcomeAccepted ||
		len(candidate.DispositionDetail.HumanEvents) == 0 {
		t.Fatalf("signed disposition: %+v", candidate.DispositionDetail)
	}
	if len(candidate.Trials) != 1 || candidate.Trials[0].Reviewer != "ana" ||
		!candidate.Trials[0].Signed || !candidate.Trials[0].CleanupConfirmed ||
		len(candidate.Trials[0].AllowedInputs) == 0 || candidate.Trials[0].Usage == nil {
		t.Fatalf("trial receipt: %+v", candidate.Trials)
	}
	if candidate.Evidence == nil || !candidate.Evidence.Trusted || !candidate.Evidence.Integrity ||
		!candidate.Evidence.Current || candidate.Evidence.Outcome != evidence.OrderV2OutcomeAccepted ||
		candidate.Evidence.Error != "" {
		t.Fatalf("evidence verdict: %+v", candidate.Evidence)
	}
	if view.Trial == nil || !view.Trial.Available || !view.Trial.Ready ||
		len(view.Trial.Receipts) != 1 || len(view.Trial.Assignments) != 1 ||
		view.Trial.Assignments[0].Status != "ready" || len(view.Trial.Sessions) == 0 {
		t.Fatalf("trial projection: %+v", view.Trial)
	}
	session := view.Trial.Sessions[0]
	if session.State != V2TrialClosed || !session.CleanupConfirmed || session.Session == "" {
		t.Fatalf("trial session: %+v", session)
	}
	artifacts := map[string]V2ArtifactView{}
	for _, artifact := range view.Artifacts {
		artifacts[artifact.Name] = artifact
	}
	for _, name := range []string{"trial.md", "trial.json", "package.json", "disposition.json", "request.json", "proposal.json"} {
		if _, ok := artifacts[name]; !ok {
			t.Errorf("missing trial/disposition artifact %s", name)
		}
	}
	if data, err := f.desk.V2Attachment(view, "disposition.json", ""); err != nil {
		t.Fatalf("disposition download: %v", err)
	} else if !strings.Contains(string(data), evidence.OrderV2OutcomeAccepted) {
		t.Fatalf("disposition artifact is not the signed outcome: %s", data)
	}
	if out.Candidate != candidate.Digest {
		t.Fatalf("projection names another candidate: %s vs %s", candidate.Digest, out.Candidate)
	}
}

func TestV2ViewShowsRetainedCorrectionsAndHistoricalCandidate(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	f.mustLaunch("trial-ana", "launch-return-1")
	route := f.route("route-return-package")
	answer := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas and quotes"}
	out, err := f.vote(route, "ana", answer, "return-view")
	if err != nil {
		t.Fatal(err)
	}
	if out.Correction == nil {
		t.Fatal("return recorded no correction")
	}
	replacementSeal, _ := f.replacement(2, out.Seal.Digest, []string{out.Correction.ID})
	f.publishReplacement("replacement-view", replacementSeal, 2)
	f.desk.now = func() time.Time { return time.Now().UTC() }
	view, err := f.desk.V2ViewFor(f.orderID, "ana", V2RoleReviewer)
	if err != nil {
		t.Fatal(err)
	}
	if view.Package == nil || len(view.Package.Pending) != 0 {
		t.Fatalf("package after replacement: %+v", view.Package)
	}
	var historical, current *V2CandidateView
	for i := range view.Candidates {
		switch view.Candidates[i].Digest {
		case out.Candidate:
			copied := view.Candidates[i]
			historical = &copied
		case replacementSeal.Digest:
			copied := view.Candidates[i]
			current = &copied
		}
	}
	if historical == nil || !historical.Historical || historical.DispositionDetail == nil ||
		historical.DispositionDetail.Outcome != evidence.OrderV2OutcomeReturned {
		t.Fatalf("returned candidate history: %+v", historical)
	}
	if current == nil || !current.Current || current.Disposition != "" {
		t.Fatalf("replacement candidate: %+v", current)
	}
	var retained *V2CorrectionView
	for i := range view.Corrections {
		if view.Corrections[i].ID == out.Correction.ID {
			retained = &view.Corrections[i]
		}
	}
	if retained == nil || retained.Kind != "retained" ||
		retained.Text != answer.Correction || retained.Requirement != "replay" ||
		retained.Digest == "" || retained.SupersededBy != "" {
		t.Fatalf("retained correction chain: %+v", view.Corrections)
	}
}

func TestV2ViewStateDistinguishesHolds(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	frozen := spec.V2Frozen{
		Digest: "sha256:" + strings.Repeat("d", 64),
		Examples: []spec.V2Example{{
			ID: "criterion", Tasks: []string{"work"}, Check: spec.V2CheckRequest{Family: "family"},
		}},
		Tasks: []spec.V2Task{{ID: "work", Owner: "alice"}},
	}
	base := v2ViewFacts{
		Order: V2Order{ID: "v2-test", Stage: V2StageDraft}, Proposal: V2ProposalState{Frozen: frozen},
		HasProposal: true, Now: now, User: "reader", Role: V2RoleReader,
	}
	t.Run("waiting", func(t *testing.T) {
		state, holds := v2ViewState(base, V2TeamView{})
		if state.Class != "waiting" {
			t.Fatalf("draft state = %+v", state)
		}
		if len(holds) != 0 {
			t.Fatalf("draft holds = %+v", holds)
		}
	})
	t.Run("running", func(t *testing.T) {
		facts := base
		facts.Order.Stage = V2StageRunning
		if state, _ := v2ViewState(facts, V2TeamView{}); state.Class != "running" {
			t.Fatalf("running state = %+v", state)
		}
	})
	t.Run("pending human judgment", func(t *testing.T) {
		facts := base
		facts.Order.Stage = V2StageHeld
		facts.Decisions.Opens = map[string]V2OpenDecision{"subject": {SubjectDigest: "subject", Purpose: "scope", Roles: []string{"reviewer"}}}
		facts.Decisions.Assignments = map[string]V2Assignment{"seat": {
			ID: "seat", SubjectDigest: "subject", Purpose: "scope", Role: "reviewer",
			Owner: "rev1", Requires: 1,
		}}
		state, holds := v2ViewState(facts, V2TeamView{})
		if state.Class != "pending_judgment" || len(holds) == 0 || holds[0].Owners[0].Person != "rev1" {
			t.Fatalf("pending judgment = %+v %+v", state, holds)
		}
	})
	t.Run("missing evidence", func(t *testing.T) {
		facts := base
		facts.Order.Stage = V2StageVerified
		state, holds := v2ViewState(facts, V2TeamView{})
		if state.Class != "missing_evidence" || holds[0].Kind != "missing_evidence" {
			t.Fatalf("missing evidence = %+v %+v", state, holds)
		}
	})
	t.Run("failed criterion", func(t *testing.T) {
		facts := base
		facts.Order.Stage = V2StageRunning
		facts.HasCandidate = true
		facts.Document = &evidence.OrderV2Candidate{Results: []evidence.OrderV2Result{{ID: "criterion", Status: evidence.OrderV2StatusFail}}}
		state, holds := v2ViewState(facts, V2TeamView{})
		if state.Class != "failed" || len(holds) == 0 ||
			holds[0].Kind != "failed" || holds[0].Owners[0].Person != "alice" {
			t.Fatalf("failed criterion = %+v %+v", state, holds)
		}
	})
	t.Run("draft blocker", func(t *testing.T) {
		facts := base
		facts.Proposal.Draft = spec.V2Draft{Blockers: []string{"event key: resolution required"}}
		state, holds := v2ViewState(facts, V2TeamView{})
		if state.Class != "waiting" || len(holds) == 0 || holds[0].Kind != "blocked" {
			t.Fatalf("draft blocker = %+v %+v", state, holds)
		}
	})
	t.Run("closed", func(t *testing.T) {
		facts := base
		facts.Order.Stage = V2StageAccepted
		if state, _ := v2ViewState(facts, V2TeamView{}); state.Class != "closed" {
			t.Fatalf("closed state = %+v", state)
		}
	})
}

func TestV2ViewIndexListsOpaqueSignedHeads(t *testing.T) {
	f := v2ViewFixture(t)
	rows, total, err := f.desk.Index(0, 10)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("V2 index = %+v, total %d, %v", rows, total, err)
	}
	row := rows[0]
	if row.ID != f.order.ID || row.Version != V2ViewVersion || !strings.HasPrefix(row.Head, "h2-") {
		t.Fatalf("V2 index row = %+v", row)
	}
	_, digest, err := f.desk.journal.head(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if digest == "" || row.Head == digest || strings.Contains(row.Head, strings.TrimPrefix(digest, "sha256:")) {
		t.Fatalf("head token is not opaque: %q vs %q", row.Head, digest)
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 1 {
		t.Fatalf("V2 index shape = %s", raw)
	}
	if _, ok := decoded[0]["subject"]; ok {
		t.Fatalf("V2 index row emitted the V1 subject field: %s", raw)
	}
	for _, key := range []string{"version", "head"} {
		if _, ok := decoded[0][key]; !ok {
			t.Fatalf("V2 index row is missing %s: %s", key, raw)
		}
	}
	again, _, err := f.desk.Index(0, 10)
	if err != nil || again[0].Head != row.Head {
		t.Fatalf("head token is not stable: %v", err)
	}
}

func v2ArtifactIndex(view V2TeamView) map[string]V2ArtifactView {
	index := map[string]V2ArtifactView{}
	for _, artifact := range view.Artifacts {
		index[artifact.Name] = artifact
	}
	return index
}

func v2PacketArtifact(view V2TeamView) (V2ArtifactView, bool) {
	for _, artifact := range view.Artifacts {
		if artifact.Kind == "packet" {
			return artifact, true
		}
	}
	return V2ArtifactView{}, false
}

func TestV2ViewRevokedReviewersLoseReviewerArtifactsAndPackets(t *testing.T) {
	f := v2ViewFixture(t)
	route := f.scopeRoute(t, "route-scope")
	reviewer := v2RouteAssignment(t, route, "reviewer")
	if reviewer.Owner != "rev1" || !slices.Contains(reviewer.Alternates, "rev2") {
		t.Fatalf("unexpected reviewer assignment: %+v", reviewer)
	}
	// Record one reviewer vote before the candidate exists so rev1 is both a
	// current assignment owner and a past voter.
	answer := V2DecisionAnswer{Verdict: "authorize"}
	challenge := f.issue(t, "revoked-owner-vote", reviewer.ID, "rev1", answer)
	if out, err := f.decide(t, challenge, answer); err != nil || out.Complete {
		t.Fatalf("reviewer vote = %+v, %v", out, err)
	}
	v2ViewPublishCandidate(t, f)

	active, err := f.desk.V2ViewFor(f.order.ID, "rev1", V2RoleReviewer)
	if err != nil {
		t.Fatal(err)
	}
	activeArtifacts := v2ArtifactIndex(active)
	for _, name := range []string{"proof-restart.bin", "fixture-restart.bin"} {
		if _, ok := activeArtifacts[name]; !ok {
			t.Fatalf("active reviewer is missing %s: %+v", name, active.Artifacts)
		}
	}
	packet, ok := v2PacketArtifact(active)
	if !ok {
		t.Fatalf("active reviewer is missing the decision packet: %+v", active.Artifacts)
	}
	if data, err := f.desk.V2Attachment(active, packet.Name, packet.Subject); err != nil || len(data) == 0 {
		t.Fatalf("active reviewer packet = %d bytes, %v", len(data), err)
	}

	alternate, err := f.desk.V2ViewFor(f.order.ID, "rev2", V2RoleReviewer)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v2ArtifactIndex(alternate)["proof-restart.bin"]; !ok {
		t.Fatalf("active alternate is missing reviewer artifacts: %+v", alternate.Artifacts)
	}
	if _, ok := v2PacketArtifact(alternate); !ok {
		t.Fatalf("active alternate is missing the decision packet: %+v", alternate.Artifacts)
	}

	revoke := func(user string) {
		t.Helper()
		person := f.desk.policy.Approvals.People[user]
		person.Roles = slices.DeleteFunc(slices.Clone(person.Roles), func(role string) bool { return role == V2RoleReviewer })
		f.desk.policy.Approvals.People[user] = person
	}
	for _, user := range []string{"rev1", "rev2"} {
		revoke(user)
		if _, err := f.desk.V2ViewFor(f.order.ID, user, V2RoleReviewer); !errors.Is(err, ErrV2ViewAccess) {
			t.Fatalf("revoked reviewer %s kept the reviewer class: %v", user, err)
		}
		view, err := f.desk.V2ViewFor(f.order.ID, user, V2RoleReader)
		if err != nil || view.Role != V2RoleReader {
			t.Fatalf("revoked reviewer %s reader view = %q, %v", user, view.Role, err)
		}
		artifacts := v2ArtifactIndex(view)
		for _, name := range []string{"proof-restart.bin", "fixture-restart.bin", packet.Name} {
			if _, ok := artifacts[name]; ok {
				t.Fatalf("revoked reviewer %s saw reviewer-only artifact %s", user, name)
			}
		}
		for _, example := range view.Examples {
			if example.ID == "restart" && (example.Proof != "" || !example.ProofRestricted) {
				t.Fatalf("revoked reviewer %s kept a reviewer proof binding: %+v", user, example)
			}
		}
		if _, err := f.desk.V2Attachment(view, "proof-restart.bin", ""); !errors.Is(err, ErrV2ViewArtifact) {
			t.Fatalf("revoked reviewer %s fetched proof: %v", user, err)
		}
		if _, err := f.desk.V2Attachment(view, "fixture-restart.bin", ""); !errors.Is(err, ErrV2ViewArtifact) {
			t.Fatalf("revoked reviewer %s fetched fixture: %v", user, err)
		}
		if _, err := f.desk.V2Attachment(view, packet.Name, packet.Subject); !errors.Is(err, ErrV2ViewArtifact) {
			t.Fatalf("revoked reviewer %s fetched packet: %v", user, err)
		}
	}
}

func TestV2ViewReviewerEvidenceRequiresLiveRole(t *testing.T) {
	f := v2ViewFixture(t)
	route := f.scopeRoute(t, "route-scope")
	assignment := v2RouteAssignment(t, route, "reviewer")
	answer := V2DecisionAnswer{Verdict: "authorize"}
	challenge := f.issue(t, "live-role-vote", assignment.ID, "rev1", answer)
	if _, err := f.decide(t, challenge, answer); err != nil {
		t.Fatal(err)
	}
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	var decisions V2DecisionState
	if err := order.Unit(v2DecisionUnit, &decisions); err != nil {
		t.Fatal(err)
	}
	decisions.init()
	seat := decisions.Assignments[assignment.ID]
	votes := decisions.Votes[assignment.ID]
	if seat.Owner != "rev1" || len(votes) == 0 || votes[0].Principal == "" {
		t.Fatalf("reviewer vote was not retained: %+v %+v", seat, votes)
	}
	// Remove the owner/alternate and envelope-holder paths so only the counted
	// vote could authorize the subject.
	seat.Owner, seat.Alternates = "operator", nil
	decisions.Assignments = maps.Clone(decisions.Assignments)
	decisions.Assignments[assignment.ID] = seat
	proposal := V2ProposalState{}
	if got := f.desk.v2RoleClass(order, proposal, decisions, "rev1"); got != V2RoleReviewer {
		t.Fatalf("active reviewer class = %q", got)
	}
	if !f.desk.v2MayReviewSubject(proposal, decisions, "rev1", route.SubjectDigest) {
		t.Fatal("active reviewer with a counted vote was refused the subject")
	}
	// Removing the live reviewer role revokes access despite the retained vote.
	person := f.desk.policy.Approvals.People["rev1"]
	person.Roles = []string{"owner"}
	f.desk.policy.Approvals.People["rev1"] = person
	if got := f.desk.v2RoleClass(order, proposal, decisions, "rev1"); got == V2RoleReviewer {
		t.Fatalf("revoked voter kept reviewer class %q", got)
	}
	if f.desk.v2MayReviewSubject(proposal, decisions, "rev1", route.SubjectDigest) {
		t.Fatal("revoked voter was allowed to review the subject")
	}
	// Restore the live role to check that invalid or retired votes and retired
	// assignments are ignored.
	person.Roles = []string{"reviewer", "owner"}
	f.desk.policy.Approvals.People["rev1"] = person
	expiredVotes := slices.Clone(votes)
	expiredVotes[0].Event.Challenge.Deadline = f.now().Add(-time.Minute)
	expired := decisions
	expired.Votes = maps.Clone(decisions.Votes)
	expired.Votes[assignment.ID] = expiredVotes
	if f.desk.v2MayReviewSubject(proposal, expired, "rev1", route.SubjectDigest) {
		t.Fatal("expired vote authorized the subject")
	}
	retiredVote := decisions
	retiredVote.Retired = []V2RetiredVote{{Assignment: assignment.ID, Reviewer: "rev1", Reason: "revoked", At: f.now()}}
	if f.desk.v2MayReviewSubject(proposal, retiredVote, "rev1", route.SubjectDigest) {
		t.Fatal("retired vote authorized the subject")
	}
	retiredAssignment := decisions
	retiredAssignment.Assignments = maps.Clone(decisions.Assignments)
	retiredSeat := retiredAssignment.Assignments[assignment.ID]
	retiredSeat.Retired = "reassigned"
	retiredAssignment.Assignments[assignment.ID] = retiredSeat
	if f.desk.v2MayReviewSubject(proposal, retiredAssignment, "rev1", route.SubjectDigest) {
		t.Fatal("retired assignment authorized the subject")
	}
}

func v2RoleTestLoadState(t *testing.T, f *v2DecisionFixture) (V2Order, V2ProposalState, V2DecisionState) {
	t.Helper()
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	var proposal V2ProposalState
	if err := order.Unit(v2ProposalUnit, &proposal); err != nil {
		t.Fatal(err)
	}
	var decisions V2DecisionState
	if err := order.Unit(v2DecisionUnit, &decisions); err != nil {
		t.Fatal(err)
	}
	decisions.init()
	return order, proposal, decisions
}

func v2RoleTestUpdateAssignment(t *testing.T, f *v2DecisionFixture, id, eventID string, mutate func(*V2Assignment)) {
	t.Helper()
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	var decisions V2DecisionState
	if err := order.Unit(v2DecisionUnit, &decisions); err != nil {
		t.Fatal(err)
	}
	decisions.init()
	seat := decisions.Assignments[id]
	mutate(&seat)
	decisions.Assignments = maps.Clone(decisions.Assignments)
	decisions.Assignments[id] = seat
	if _, err := f.desk.Update(f.order.ID, f.event(t, "route", eventID), func(o *V2Order) (string, error) {
		return "rerouted", o.PutUnit(v2DecisionUnit, decisions)
	}); err != nil {
		t.Fatal(err)
	}
}

func v2RoleTestAssertReviewerAccess(t *testing.T, f *v2DecisionFixture, subject string) {
	t.Helper()
	view, err := f.desk.V2ViewFor(f.order.ID, "operator", V2RoleReviewer)
	if err != nil {
		t.Fatalf("operator reviewer view: %v", err)
	}
	if view.Role != V2RoleReviewer {
		t.Fatalf("operator role = %q, want %q", view.Role, V2RoleReviewer)
	}
	artifacts := v2ArtifactIndex(view)
	for _, name := range []string{"proof-restart.bin", "fixture-restart.bin"} {
		if _, ok := artifacts[name]; !ok {
			t.Fatalf("operator reviewer is missing %s: %+v", name, view.Artifacts)
		}
	}
	packet, ok := v2PacketArtifact(view)
	if !ok {
		t.Fatalf("operator reviewer is missing the decision packet: %+v", view.Artifacts)
	}
	if packet.Subject != subject {
		t.Fatalf("operator packet subject = %q, want %q", packet.Subject, subject)
	}
	if data, err := f.desk.V2Attachment(view, packet.Name, packet.Subject); err != nil || len(data) == 0 {
		t.Fatalf("operator packet download = %d bytes, %v", len(data), err)
	}
	if data, err := f.desk.V2Attachment(view, "proof-restart.bin", ""); err != nil || string(data) != "raw programmatic proof" {
		t.Fatalf("operator proof download = %q, %v", data, err)
	}
	bound := false
	for _, example := range view.Examples {
		if example.ID == "restart" {
			bound = true
			if example.Proof != "proof-restart.bin" || example.ProofRestricted {
				t.Fatalf("operator proof binding = %+v", example)
			}
		}
	}
	if !bound {
		t.Fatalf("operator reviewer is missing the manual example: %+v", view.Examples)
	}
}

func v2RoleTestAssertReaderDenied(t *testing.T, f *v2DecisionFixture) {
	t.Helper()
	reader, err := f.desk.V2ViewFor(f.order.ID, "operator", V2RoleReader)
	if err != nil {
		t.Fatalf("operator reader view: %v", err)
	}
	if reader.Role != V2RoleReader {
		t.Fatalf("operator reader role = %q, want %q", reader.Role, V2RoleReader)
	}
	artifacts := v2ArtifactIndex(reader)
	for _, name := range []string{"proof-restart.bin", "fixture-restart.bin"} {
		if _, ok := artifacts[name]; ok {
			t.Fatalf("operator reader saw reviewer-only artifact %s", name)
		}
	}
	if _, ok := v2PacketArtifact(reader); ok {
		t.Fatal("operator reader saw the decision packet")
	}
	if _, err := f.desk.V2Attachment(reader, "proof-restart.bin", ""); !errors.Is(err, ErrV2ViewArtifact) {
		t.Fatalf("operator reader fetched proof: %v", err)
	}
}

func TestV2ViewLiveAssignmentRoleGrantsReviewerAccess(t *testing.T) {
	prepare := []struct {
		name    string
		prepare func(t *testing.T, f *v2DecisionFixture, route V2DecisionRoute)
	}{
		{
			name:    "owner",
			prepare: func(t *testing.T, f *v2DecisionFixture, route V2DecisionRoute) {},
		},
		{
			name: "alternate",
			prepare: func(t *testing.T, f *v2DecisionFixture, route V2DecisionRoute) {
				assignment := v2RouteAssignment(t, route, "operator")
				v2RoleTestUpdateAssignment(t, f, assignment.ID, "reroute-operator-alternate", func(seat *V2Assignment) {
					seat.Owner, seat.Alternates = "rev1", []string{"operator"}
				})
			},
		},
		{
			name: "counted voter",
			prepare: func(t *testing.T, f *v2DecisionFixture, route V2DecisionRoute) {
				assignment := v2RouteAssignment(t, route, "operator")
				answer := V2DecisionAnswer{Verdict: "authorize"}
				challenge := f.issue(t, "operator-counted-vote", assignment.ID, "operator", answer)
				if _, err := f.decide(t, challenge, answer); err != nil {
					t.Fatal(err)
				}
				v2RoleTestUpdateAssignment(t, f, assignment.ID, "reroute-operator-voter", func(seat *V2Assignment) {
					seat.Owner, seat.Alternates = "rev1", nil
				})
			},
		},
	}
	for _, tc := range prepare {
		t.Run(tc.name, func(t *testing.T) {
			f := v2ViewFixture(t)
			route := f.scopeRoute(t, "route-scope")
			assignment := v2RouteAssignment(t, route, "operator")
			if assignment.Owner != "operator" || assignment.Role != "operator" {
				t.Fatalf("unexpected operator assignment: %+v", assignment)
			}
			tc.prepare(t, f, route)
			v2ViewPublishCandidate(t, f)

			v2RoleTestAssertReviewerAccess(t, f, route.SubjectDigest)
			v2RoleTestAssertReaderDenied(t, f)

			// Removing the live operator role denies the next read even while
			// the owner, alternate or vote record and frozen envelope remain.
			person := f.desk.policy.Approvals.People["operator"]
			person.Roles = slices.DeleteFunc(slices.Clone(person.Roles), func(role string) bool { return role == "operator" })
			f.desk.policy.Approvals.People["operator"] = person
			if _, err := f.desk.V2ViewFor(f.order.ID, "operator", V2RoleReviewer); !errors.Is(err, ErrV2ViewAccess) {
				t.Fatalf("revoked operator kept reviewer access: %v", err)
			}
			order, proposal, decisions := v2RoleTestLoadState(t, f)
			if got := f.desk.v2RoleClass(order, proposal, decisions, "operator"); got == V2RoleReviewer {
				t.Fatalf("revoked operator kept reviewer class %q", got)
			}
			if f.desk.v2MayReviewSubject(proposal, decisions, "operator", route.SubjectDigest) {
				t.Fatal("revoked operator was allowed to review the subject")
			}
			v2RoleTestAssertReaderDenied(t, f)
		})
	}
}

func TestV2ViewAssignmentRoleRequiresLiveAndFrozenRole(t *testing.T) {
	f := v2ViewFixture(t)
	route := f.scopeRoute(t, "route-scope")
	assignment := v2RouteAssignment(t, route, "operator")
	order, proposal, decisions := v2RoleTestLoadState(t, f)
	seat := decisions.Assignments[assignment.ID]
	seat.Owner, seat.Alternates = "rev1", []string{"operator"}
	decisions.Assignments = maps.Clone(decisions.Assignments)
	decisions.Assignments[assignment.ID] = seat
	if got := f.desk.v2RoleClass(order, proposal, decisions, "operator"); got != V2RoleReviewer {
		t.Fatalf("live operator alternate class = %q", got)
	}
	if !f.desk.v2MayReviewSubject(proposal, decisions, "operator", route.SubjectDigest) {
		t.Fatal("live operator alternate was refused the subject")
	}

	// The live policy must still grant the assignment role.
	person := f.desk.policy.Approvals.People["operator"]
	roles := slices.Clone(person.Roles)
	person.Roles = []string{"owner"}
	f.desk.policy.Approvals.People["operator"] = person
	if got := f.desk.v2RoleClass(order, proposal, decisions, "operator"); got == V2RoleReviewer {
		t.Fatalf("revoked operator alternate kept reviewer class %q", got)
	}
	if f.desk.v2MayReviewSubject(proposal, decisions, "operator", route.SubjectDigest) {
		t.Fatal("revoked operator alternate was allowed to review the subject")
	}

	// The frozen envelope must also name a non-reviewer assignment role.
	person.Roles = roles
	f.desk.policy.Approvals.People["operator"] = person
	env := proposal.Envelope
	env.People = maps.Clone(env.People)
	delete(env.People, "operator")
	proposal.Envelope = env
	if got := f.desk.v2RoleClass(order, proposal, decisions, "operator"); got == V2RoleReviewer {
		t.Fatalf("operator absent from the frozen envelope kept reviewer class %q", got)
	}
	if f.desk.v2MayReviewSubject(proposal, decisions, "operator", route.SubjectDigest) {
		t.Fatal("operator absent from the frozen envelope was allowed to review the subject")
	}

	// Retired and blocked assignments never derive reviewer access.
	env.People["operator"] = spec.V2Person{Roles: []string{"operator"}}
	proposal.Envelope = env
	retiredSeat := seat
	retiredSeat.Retired = "reassigned"
	decisions.Assignments[assignment.ID] = retiredSeat
	if got := f.desk.v2RoleClass(order, proposal, decisions, "operator"); got == V2RoleReviewer {
		t.Fatalf("retired assignment derived reviewer class %q", got)
	}
	if f.desk.v2MayReviewSubject(proposal, decisions, "operator", route.SubjectDigest) {
		t.Fatal("retired assignment authorized the subject")
	}
	blockedSeat := seat
	blockedSeat.Blocked = "role removed"
	decisions.Assignments[assignment.ID] = blockedSeat
	if got := f.desk.v2RoleClass(order, proposal, decisions, "operator"); got == V2RoleReviewer {
		t.Fatalf("blocked assignment derived reviewer class %q", got)
	}
	if f.desk.v2MayReviewSubject(proposal, decisions, "operator", route.SubjectDigest) {
		t.Fatal("blocked assignment authorized the subject")
	}
}

func TestV2ViewNonReviewerCountedVoteMustBeCurrent(t *testing.T) {
	f := v2ViewFixture(t)
	route := f.scopeRoute(t, "route-scope")
	assignment := v2RouteAssignment(t, route, "operator")
	answer := V2DecisionAnswer{Verdict: "authorize"}
	challenge := f.issue(t, "operator-vote-validity", assignment.ID, "operator", answer)
	if _, err := f.decide(t, challenge, answer); err != nil {
		t.Fatal(err)
	}
	order, proposal, decisions := v2RoleTestLoadState(t, f)
	votes := decisions.Votes[assignment.ID]
	if len(votes) == 0 || votes[0].Principal == "" {
		t.Fatalf("operator vote was not retained: %+v", votes)
	}
	seat := decisions.Assignments[assignment.ID]
	seat.Owner, seat.Alternates = "rev1", nil
	decisions.Assignments = maps.Clone(decisions.Assignments)
	decisions.Assignments[assignment.ID] = seat
	if got := f.desk.v2RoleClass(order, proposal, decisions, "operator"); got != V2RoleReviewer {
		t.Fatalf("operator counted voter class = %q", got)
	}
	if !f.desk.v2MayReviewSubject(proposal, decisions, "operator", route.SubjectDigest) {
		t.Fatal("operator counted voter was refused the subject")
	}

	expired := decisions
	expiredVotes := slices.Clone(votes)
	expiredVotes[0].Event.Challenge.Deadline = f.now().Add(-time.Minute)
	expired.Votes = maps.Clone(decisions.Votes)
	expired.Votes[assignment.ID] = expiredVotes
	if got := f.desk.v2RoleClass(order, proposal, expired, "operator"); got == V2RoleReviewer {
		t.Fatalf("expired operator vote derived reviewer class %q", got)
	}
	if f.desk.v2MayReviewSubject(proposal, expired, "operator", route.SubjectDigest) {
		t.Fatal("expired operator vote authorized the subject")
	}

	retired := decisions
	retired.Retired = []V2RetiredVote{{Assignment: assignment.ID, Reviewer: "operator", Reason: "revoked", At: f.now()}}
	if got := f.desk.v2RoleClass(order, proposal, retired, "operator"); got == V2RoleReviewer {
		t.Fatalf("retired operator vote derived reviewer class %q", got)
	}
	if f.desk.v2MayReviewSubject(proposal, retired, "operator", route.SubjectDigest) {
		t.Fatal("retired operator vote authorized the subject")
	}

	invalid := decisions
	invalidVotes := slices.Clone(votes)
	invalidVotes[0].Event.Challenge.Binding.Role = V2RoleReviewer
	invalid.Votes = maps.Clone(decisions.Votes)
	invalid.Votes[assignment.ID] = invalidVotes
	if got := f.desk.v2RoleClass(order, proposal, invalid, "operator"); got == V2RoleReviewer {
		t.Fatalf("invalid operator vote derived reviewer class %q", got)
	}
	if f.desk.v2MayReviewSubject(proposal, invalid, "operator", route.SubjectDigest) {
		t.Fatal("invalid operator vote authorized the subject")
	}
}

func TestV2ViewTrialClassRequiresLiveRole(t *testing.T) {
	f := v2ViewFixture(t)
	f.scopeRoute(t, "route-scope")

	// A frozen envelope trial entry alone never derives the trial class.
	order, proposal, decisions := v2RoleTestLoadState(t, f)
	env := proposal.Envelope
	env.People = maps.Clone(env.People)
	env.People["quiet"] = spec.V2Person{Roles: []string{V2RoleTrial}}
	proposal.Envelope = env
	if got := f.desk.v2RoleClass(order, proposal, decisions, "quiet"); got == V2RoleTrial {
		t.Fatalf("envelope-only trial holder got class %q", got)
	}

	// The live trial role grants the trial class, and removing it denies the
	// next read.
	person := f.desk.policy.Approvals.People["operator"]
	person.Roles = append(slices.Clone(person.Roles), V2RoleTrial)
	f.desk.policy.Approvals.People["operator"] = person
	view, err := f.desk.V2ViewFor(f.order.ID, "operator", V2RoleTrial)
	if err != nil || view.Role != V2RoleTrial {
		t.Fatalf("live trial operator view = %q, %v", view.Role, err)
	}
	person.Roles = slices.DeleteFunc(slices.Clone(person.Roles), func(role string) bool { return role == V2RoleTrial })
	f.desk.policy.Approvals.People["operator"] = person
	if _, err := f.desk.V2ViewFor(f.order.ID, "operator", V2RoleTrial); !errors.Is(err, ErrV2ViewAccess) {
		t.Fatalf("revoked trial role kept the trial class: %v", err)
	}
	if reader, err := f.desk.V2ViewFor(f.order.ID, "operator", V2RoleReader); err != nil || reader.Role != V2RoleReader {
		t.Fatalf("revoked trial operator reader view = %q, %v", reader.Role, err)
	}
}
