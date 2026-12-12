package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/ordertest"
)

func orderFixture(t *testing.T) (OrderBundle, OrderScope, OrderCandidate, OrderReceipt, OrderVerifyOptions) {
	t.Helper()
	details, machine, manual := ordertest.Scope()
	scope := OrderScope{
		OrderID: "meter", Revision: 1,
		Criteria: []OrderCondition{{ID: "replay", Details: machine}, {ID: "review", Manual: true, Details: manual}},
		Details:  details,
	}
	files, qualification := ordertest.Package(ordertest.Base(), ordertest.Tool())
	b := OrderBundle{Scope: orderSeal(t, "scope", scope), Attachments: files}
	value := ordertest.Measurement(files, "replay", "one", "row", ordertest.Tool())
	candidate := OrderCandidate{
		ScopeDigest: b.Scope.Digest, Generation: 1,
		Results:  []OrderResult{{ID: "replay", Status: "PASS", Proof: "proof-replay.bin", Details: value}, {ID: "review", Status: "PENDING_HUMAN", Details: ordertest.Pending(files)}},
		Manifest: ordertest.Manifest(files),
		Details:  qualification,
	}
	b.Candidate = orderSeal(t, "candidate", candidate)
	receipt := OrderReceipt{
		OrderID: "meter", Revision: 1, Generation: 1,
		CandidateDigest: b.Candidate.Digest, Decision: "attest",
		Answers: map[string]bool{"review": true}, Details: json.RawMessage(`[{"actor":"ana"}]`),
	}
	return b, scope, candidate, receipt, OrderVerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(1)}}
}

func TestOrderRefusesProofOnly(t *testing.T) {
	b, _, c, receipt, opts := orderFixture(t)
	b.Attachments = map[string][]byte{"proof": []byte("passed")}
	c.Manifest = map[string]string{"proof": testDigest("passed")}
	c.Results[0].Proof = "proof"
	b.Candidate = orderSeal(t, "candidate", c)
	receipt.CandidateDigest = b.Candidate.Digest
	b.Receipt = orderSeal(t, "receipt", receipt)
	if got, err := VerifyOrder(b, opts); err == nil || got.MachineReady || got.Attested {
		t.Fatalf("signed proof alone qualified a package: %+v", got)
	}
}

func TestOrderRequiresBoundDeliverables(t *testing.T) {
	// Re-sign each malformed packet. Its manifest, contents and signatures
	// agree, so rejection must depend on the independent scope and contract.
	reject := func(t *testing.T, b OrderBundle, c OrderCandidate, r OrderReceipt, opts OrderVerifyOptions) {
		t.Helper()
		c.Manifest = ordertest.Manifest(b.Attachments)
		b.Candidate = orderSeal(t, "candidate", c)
		r.CandidateDigest = b.Candidate.Digest
		b.Receipt = orderSeal(t, "receipt", r)
		if got, err := VerifyOrder(b, opts); err == nil || got.MachineReady || got.Attested {
			t.Fatalf("invalid packet verified: %+v, %v", got, err)
		}
	}
	for _, name := range []string{"package.bin", "sbom.json", "provenance.json", "reproduction.json", "rollback.md", "runbook.md", "execution.json", "attempt-storage.json", "source-api.patch", "proof-replay.bin", "fixture-replay.bin"} {
		t.Run(name, func(t *testing.T) {
			b, _, c, r, opts := orderFixture(t)
			delete(b.Attachments, name)
			reject(t, b, c, r, opts)
			b.Attachments[name] = []byte(" ")
			reject(t, b, c, r, opts)
		})
	}
	for field, wrong := range map[string]string{"Actual": "two", "Unit": "events", "FixtureDigest": testDigest("wrong"), "ToolDigest": testDigest("wrong"), "PackageDigest": testDigest("wrong"), "ProofDigest": testDigest("wrong")} {
		t.Run(field, func(t *testing.T) {
			b, _, c, r, opts := orderFixture(t)
			var fields map[string]string
			if err := json.Unmarshal(c.Results[0].Details, &fields); err != nil {
				t.Fatal(err)
			}
			fields[field] = wrong
			c.Results[0].Details, _ = json.Marshal(fields)
			reject(t, b, c, r, opts)
		})
	}
	for _, file := range []string{"proof-replay.bin", "fixture-replay.bin", "source-api.patch", "package.bin", "attempt-storage.json", "execution.json", "extra"} {
		t.Run("substituted "+file, func(t *testing.T) {
			b, _, c, r, opts := orderFixture(t)
			b.Attachments[file] = []byte(`{"other":"subject"}`)
			reject(t, b, c, r, opts)
		})
	}
	t.Run("ambiguous measurement", func(t *testing.T) {
		b, _, c, r, opts := orderFixture(t)
		c.Results[0].Details = bytes.Replace(c.Results[0].Details, []byte(`"Actual":"one"`), []byte(`"Actual":"two","actual":"one"`), 1)
		reject(t, b, c, r, opts)
	})
	t.Run("work outside approved paths", func(t *testing.T) {
		b, _, c, r, opts := orderFixture(t)
		b.Attachments["attempt-storage.json"] = bytes.Replace(b.Attachments["attempt-storage.json"], []byte(`"src/store"`), []byte(`"other/store"`), 1)
		reject(t, b, c, r, opts)
	})
	t.Run("omitted earlier feedback", func(t *testing.T) {
		b, scope, c, r, opts := orderFixture(t)
		scope.Details = append(json.RawMessage(`{"Feedback":[`+string(ordertest.Feedback("prior"))+`],`), scope.Details[1:]...)
		b.Scope = orderSeal(t, "scope", scope)
		c.ScopeDigest = b.Scope.Digest
		reject(t, b, c, r, opts)
	})
	for _, field := range []string{"BuilderDigest", "InstallerDigest", "VerifierDigest"} {
		t.Run("program changed "+field, func(t *testing.T) {
			b, scope, c, r, opts := orderFixture(t)
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(scope.Details, &fields); err != nil {
				t.Fatal(err)
			}
			fields[field], _ = json.Marshal(testDigest("different program"))
			scope.Details, _ = json.Marshal(fields)
			b.Scope = orderSeal(t, "scope", scope)
			c.ScopeDigest = b.Scope.Digest
			reject(t, b, c, r, opts)
		})
	}
}

func TestOrderRequiresPolicyAdmission(t *testing.T) {
	b, _, c, r, opts := orderFixture(t)
	raw := b.Attachments["execution.json"]
	for _, field := range []string{"", `"PolicyAdmitted":false,`} {
		b.Attachments["execution.json"] = bytes.Replace(raw, []byte(`"PolicyAdmitted":true,`), []byte(field), 1)
		c.Manifest = ordertest.Manifest(b.Attachments)
		b.Candidate = orderSeal(t, "candidate", c)
		got, err := VerifyOrder(b, opts)
		if field == "" {
			if err == nil || got.MachineReady {
				t.Error("omitted machine policy outcome allowed")
			}
			continue
		}
		if err != nil || !got.Trusted || !got.Integrity || !got.Complete || got.MachineReady || got.Attested {
			t.Fatalf("held evidence: %+v, %v", got, err)
		}
		r.CandidateDigest = b.Candidate.Digest
		b.Receipt = orderSeal(t, "receipt", r)
		if got, err := VerifyOrder(b, opts); err == nil || got.MachineReady || got.Attested {
			t.Fatal("receipt waived policy hold")
		}
	}
}

func TestOrderSeparateMachineAndHumanEvidence(t *testing.T) {
	b, _, _, receipt, opts := orderFixture(t)
	got, err := VerifyOrder(b, opts)
	if err != nil || !got.Trusted || !got.Integrity || !got.Complete || !got.MachineReady || got.Attested || got.Freshness != "unknown" || got.Revocation != "unknown" {
		t.Fatalf("ready packet: %+v, %v", got, err)
	}
	b.Receipt = orderSeal(t, "receipt", receipt)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var offline OrderBundle
	if err := json.Unmarshal(data, &offline); err != nil {
		t.Fatal(err)
	}
	got, err = VerifyOrder(offline, opts)
	if err != nil || !got.MachineReady || !got.Attested || got.Decision != "attest" {
		t.Fatalf("offline receipt: %+v, %v", got, err)
	}
	for _, mutate := range []func(*OrderReceipt){
		func(r *OrderReceipt) { r.CandidateDigest = testDigest("different package") },
		func(r *OrderReceipt) { r.Generation++ },
		func(r *OrderReceipt) { r.OrderID = "another" },
		func(r *OrderReceipt) { r.Revision++ },
		func(r *OrderReceipt) { r.Answers = nil },
		func(r *OrderReceipt) { r.Answers = map[string]bool{"review": false} },
		func(r *OrderReceipt) { r.Answers = map[string]bool{"review": true, "replay": true} },
		func(r *OrderReceipt) { r.Details = nil },
	} {
		other := receipt
		mutate(&other)
		b.Receipt = orderSeal(t, "receipt", other)
		if got, err := VerifyOrder(b, opts); err == nil || got.Attested {
			t.Errorf("inconsistent receipt verified: %+v", other)
		}
	}
	receipt.Decision = "reject"
	receipt.Answers["review"] = false
	b.Receipt = orderSeal(t, "receipt", receipt)
	if got, err := VerifyOrder(b, opts); err != nil || !got.MachineReady || got.Attested || got.Decision != "reject" {
		t.Fatalf("refusal: %+v, %v", got, err)
	}
}

func TestOrderRejectsSubstitutionsAndIncompleteClaims(t *testing.T) {
	for name, mutate := range map[string]func(*OrderCandidate){
		"missing review index":  func(c *OrderCandidate) { c.Details = nil },
		"omission":              func(c *OrderCandidate) { c.Results = c.Results[1:] },
		"duplicate":             func(c *OrderCandidate) { c.Results[1] = c.Results[0] },
		"unexpected":            func(c *OrderCandidate) { c.Results[1].ID = "other" },
		"changed scope":         func(c *OrderCandidate) { c.ScopeDigest = testDigest("other") },
		"unmeasured pass":       func(c *OrderCandidate) { c.Results[0].Proof = "" },
		"absent proof":          func(c *OrderCandidate) { c.Results[0].Proof = "absent" },
		"machine grants manual": func(c *OrderCandidate) { c.Results[1].Status = "PASS" },
		"manual waiver":         func(c *OrderCandidate) { c.Results[0].Status = "PENDING_HUMAN" },
	} {
		t.Run(name, func(t *testing.T) {
			b, _, c, _, opts := orderFixture(t)
			mutate(&c)
			b.Candidate = orderSeal(t, "candidate", c)
			if got, err := VerifyOrder(b, opts); err == nil || got.MachineReady {
				t.Fatalf("inconsistent signed candidate verified: %+v", got)
			}
		})
	}
	for _, status := range []string{"FAIL", "MISSING", "STALE", "INCONCLUSIVE"} {
		b, _, c, receipt, opts := orderFixture(t)
		c.Results[0].Status = status
		switch status {
		case "FAIL":
			c.Results[0].Details = ordertest.Measurement(b.Attachments, "replay", "two", "row", ordertest.Tool())
		case "MISSING":
			delete(b.Attachments, "proof-replay.bin")
			delete(b.Attachments, "fixture-replay.bin")
			c.Results[0].Proof = ""
			c.Results[0].Details = ordertest.Pending(b.Attachments)
		}
		c.Manifest = ordertest.Manifest(b.Attachments)
		b.Candidate = orderSeal(t, "candidate", c)
		if got, err := VerifyOrder(b, opts); err != nil || !got.Trusted || got.MachineReady || got.Attested {
			t.Fatalf("%s: %+v, %v", status, got, err)
		}
		receipt.CandidateDigest = b.Candidate.Digest
		b.Receipt = orderSeal(t, "receipt", receipt)
		if got, err := VerifyOrder(b, opts); err == nil || got.Attested {
			t.Fatalf("attestation waived %s", status)
		}
	}
	for _, mutate := range []func(map[string][]byte){
		func(a map[string][]byte) { delete(a, "proof-replay.bin") },
		func(a map[string][]byte) { a["extra"] = []byte("unreviewed") },
		func(a map[string][]byte) { a["package.bin"] = a["proof-replay.bin"] },
	} {
		b, _, _, _, opts := orderFixture(t)
		mutate(b.Attachments)
		if got, err := VerifyOrder(b, opts); !errors.Is(err, ErrAttachmentMismatch) || !got.Trusted || got.Integrity || got.MachineReady {
			t.Fatalf("attachment verdict: %+v, %v", got, err)
		}
	}
}

func TestOrderRefusesRepeatedOrRewrittenReturnHistory(t *testing.T) {
	b, _, c, r, opts := orderFixture(t)
	first := OrderCondition{ID: "previous", Details: ordertest.Feedback("previous")}
	second := OrderCondition{ID: "next", Details: ordertest.Feedback("next")}
	r.Decision, r.Answers = "return", nil
	for _, invalid := range [][]OrderCondition{{first, first}, {{ID: "replay", Details: first.Details}}} {
		r.Returns = invalid
		b.Receipt = orderSeal(t, "receipt", r)
		if got, err := VerifyOrder(b, opts); err == nil || got.Decision == "return" {
			t.Errorf("accepted repeated condition: %+v", invalid)
		}
	}
	b.Receipt = OrderSeal{}
	for _, row := range []OrderCondition{first, second} {
		r.Returns = []OrderCondition{row}
		seal := orderSeal(t, "receipt", r)
		b.History = append(b.History, seal)
		c.PreviousReceipt, c.Generation = seal.Digest, c.Generation+1
		c.Returns = append(c.Returns, row)
		c.Results = append(c.Results, OrderResult{ID: row.ID, Status: "PASS", Proof: "proof-" + row.ID + ".bin", Details: ordertest.Measurement(b.Attachments, row.ID, "old", "format", ordertest.Tool())})
		c.Manifest = ordertest.Manifest(b.Attachments)
		b.Candidate = orderSeal(t, "candidate", c)
		r.CandidateDigest, r.PreviousReceipt, r.Generation = b.Candidate.Digest, seal.Digest, c.Generation
	}
	if got, err := VerifyOrder(b, opts); err != nil || !got.MachineReady || got.Attested {
		t.Fatalf("complete rematch: %+v %v", got, err)
	}
	// Rewrite both the summary and the rows, retaining a genuine second
	// receipt that still commits to its predecessor.
	b.History, c.Returns = b.History[1:], c.Returns[1:]
	c.Results = append(c.Results[:2], c.Results[3])
	b.Candidate = orderSeal(t, "candidate", c)
	if got, err := VerifyOrder(b, opts); err == nil || got.MachineReady {
		t.Fatal("broken return chain verified")
	}
}

func TestOrderReturnHistoryAndAuthorizedReplacement(t *testing.T) {
	b, scope, c, r, opts := orderFixture(t)
	condition := OrderCondition{ID: "fallback", Details: ordertest.Feedback("fallback")}
	r.Decision, r.Returns, r.Answers = "return", []OrderCondition{condition}, nil
	b.Receipt = orderSeal(t, "receipt", r)
	if got, err := VerifyOrder(b, opts); err != nil || got.Attested || got.Decision != "return" {
		t.Fatalf("return: %+v, %v", got, err)
	}
	b.History, b.Receipt = []OrderSeal{b.Receipt}, OrderSeal{}
	c.Generation, c.PreviousReceipt, c.Returns = 2, b.History[0].Digest, r.Returns
	opts.PreviousReceipt = c.PreviousReceipt
	verify := func(wantReady bool) {
		t.Helper()
		b.Scope = orderSeal(t, "scope", scope)
		c.ScopeDigest = b.Scope.Digest
		b.Candidate = orderSeal(t, "candidate", c)
		got, err := VerifyOrder(b, opts)
		if got.MachineReady != wantReady || (err == nil) != wantReady {
			t.Fatalf("want ready %v, got %+v, %v", wantReady, got, err)
		}
	}
	verify(false) // Missing rematch.
	c.Results = append(c.Results, OrderResult{ID: condition.ID, Status: "PASS", Proof: "proof-fallback.bin", Details: ordertest.Measurement(b.Attachments, "fallback", "new", "format", ordertest.Tool())})
	c.Manifest = ordertest.Manifest(b.Attachments)
	verify(false) // A matching original criterion cannot waive a failing returned option.
	c.Results[2].Details = ordertest.Measurement(b.Attachments, "fallback", "old", "format", ordertest.Tool())
	c.Manifest = ordertest.Manifest(b.Attachments)
	verify(true)
	c.Results = c.Results[:2]
	delete(b.Attachments, "proof-fallback.bin")
	delete(b.Attachments, "fixture-fallback.bin")
	c.Manifest = ordertest.Manifest(b.Attachments)
	scope.Supersessions = []OrderSupersession{{ID: condition.ID, Authority: "owner", Reason: "replaced at review"}}
	verify(false) // Cannot retire the return under its original scope.
	scope.Revision++
	verify(true)
	c.Returns[0].Details = json.RawMessage(`{"option":"A"}`)
	verify(false)
	c.Returns = nil
	verify(false)
	c.PreviousReceipt, scope.Supersessions, b.History = "", nil, nil
	verify(false) // The independent checkpoint still requires the return.
}

func TestOrderExternalTrustAndCheckpoint(t *testing.T) {
	b, _, _, r, opts := orderFixture(t)
	var err error
	b.Receipt, err = SealOrder("receipt", r, testPrivateKey(2))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := VerifyOrder(b, opts); !errors.Is(err, ErrUnknownSigningKey) || got.Attested {
		t.Fatalf("untrusted receipt: %+v, %v", got, err)
	}
	opts.PublicKeys = append(opts.PublicKeys, testPublicKey(2))
	opts.AsOf, opts.CurrentDigest, opts.Revoked = time.Now().UTC(), b.Candidate.Digest, map[string]bool{}
	if got, err := VerifyOrder(b, opts); err != nil || !got.Attested || !got.AsOf.Equal(opts.AsOf) || got.Freshness != "current" || got.Revocation != "not_revoked" {
		t.Fatalf("checkpoint: %+v, %v", got, err)
	}
	opts.CurrentDigest = testDigest("newer")
	if got, _ := VerifyOrder(b, opts); got.Freshness != "stale" {
		t.Fatalf("stale candidate: %+v", got)
	}
	opts.CurrentDigest = b.Candidate.Digest
	opts.Revoked[b.Receipt.KeyID] = true
	if got, err := VerifyOrder(b, opts); err == nil || got.Trusted || got.Attested || got.Revocation != "revoked" {
		t.Fatalf("revoked signer: %+v, %v", got, err)
	}
}
