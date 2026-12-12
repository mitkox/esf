package factory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/forge"
)

func (f *lifecycleForgeFixture) storeCIResult(t *testing.T, result forge.CIResult) {
	t.Helper()
	signed, err := forge.SignCIResult(f.ciKey, result)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ci.Ingest(context.Background(), forge.CIExpectation{
		Repository: result.Repository, Commit: result.Commit, CheckContext: result.CheckContext,
	}, signed); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleCIReadMatchesPublishedRepository(t *testing.T) {
	f := newLifecycleForgeFixture(t, "change-ci-repo", "run-ci-repo")
	f.publish(t)
	foreign := f.signedCIResult(testSHA, forge.CIConclusionSuccess).Result
	foreign.Repository = "acme/fork"
	f.storeCIResult(t, foreign)
	in := LifecycleCIReadInput{ChangeID: f.changeID}
	if read, err := f.acts.ReadCIResult(context.Background(), in); err != nil || read.State != LifecycleCIStatePending {
		t.Fatalf("only another repository reported success: %+v, error %v", read, err)
	}
	local := f.signedCIResult(testSHA, forge.CIConclusionFailure).Result
	local.ObservedAt = foreign.ObservedAt.Add(-time.Minute)
	f.storeCIResult(t, local)
	triage, err := f.triage.Load(f.changeID)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := f.acts.lifecycleCIEvidence(f.loadChange(t), triage, f.repository)
	if err != nil || len(evidence) != 1 || evidence[0].Repository != f.repository || string(evidence[0].Conclusion) != string(local.Conclusion) {
		t.Fatalf("CI evidence for the published repository: %+v, error %v", evidence, err)
	}
}

func TestLifecycleCIReadUsesLatestConclusion(t *testing.T) {
	f := newLifecycleForgeFixture(t, "change-ci-latest", "run-ci-latest")
	f.publish(t)
	result := f.signedCIResult(testSHA, forge.CIConclusionSuccess).Result
	f.storeCIResult(t, result)
	result.Conclusion = forge.CIConclusionFailure
	result.RunID = "ci-run-2"
	f.storeCIResult(t, result)
	in := LifecycleCIReadInput{ChangeID: f.changeID}
	if read, err := f.acts.ReadCIResult(context.Background(), in); err != nil || read.State != LifecycleCIStateFailure {
		t.Fatalf("failure at the same provider timestamp: %+v, error %v", read, err)
	}
	result.RunID = "ci-run-3"
	result.ObservedAt = result.ObservedAt.Add(time.Second)
	result.Conclusion = forge.CIConclusionSuccess
	f.storeCIResult(t, result)
	if read, err := f.acts.ReadCIResult(context.Background(), in); err != nil || read.State != LifecycleCIStateSuccess {
		t.Fatalf("later success: %+v, error %v", read, err)
	}
}

func TestLifecycleCIRequiredAfterRestart(t *testing.T) {
	for _, drift := range []string{"disabled", "provider", "check"} {
		t.Run(drift, func(t *testing.T) {
			f := newLifecycleForgeFixture(t, "change-ci-restart", "run-ci-restart")
			f.publish(t)
			result := f.signedCIResult(testSHA, forge.CIConclusionSuccess).Result
			switch drift {
			case "disabled":
				f.withoutCI(t)
			case "provider":
				result.Provider = "other-ci"
				keyPath := filepath.Join(t.TempDir(), "ci.key")
				if err := os.WriteFile(keyPath, f.ciKey, 0o600); err != nil {
					t.Fatal(err)
				}
				ci, err := forge.NewCIIngester(forge.CIConfig{
					Provider: result.Provider, ArtifactRoot: f.root, SigningKeyFile: keyPath,
				})
				if err != nil {
					t.Fatal(err)
				}
				f.ci, f.delivery.CI, f.delivery.CIReader = ci, ci, ci
				f.rebuildActs(t)
			case "check":
				result.CheckContext = "esf/other"
				f.delivery.CheckContext = result.CheckContext
				f.rebuildActs(t)
			}
			// A success under the replacement configuration cannot clear the original check.
			f.storeCIResult(t, result)
			read, err := f.acts.ReadCIResult(context.Background(), LifecycleCIReadInput{ChangeID: f.changeID})
			if err != nil || read.State != LifecycleCIStateUnavailable {
				t.Errorf("CI after restart: %+v, error %v", read, err)
			}
			_, err = f.acts.PublishReviewSurface(context.Background(), LifecyclePublicationInput{
				ChangeID: f.changeID, RunID: f.runID, Revision: testSHA, BaseBranch: "main",
			})
			if err == nil {
				t.Error("republication replaced the CI requirement on the same revision")
			}
		})
	}
}

func TestLifecycleWorkflowConcludedCIFailure(t *testing.T) {
	for _, conclusion := range []forge.CIConclusion{
		forge.CIConclusionFailure, forge.CIConclusionCancelled, forge.CIConclusionTimedOut, forge.CIConclusionActionRequired,
	} {
		t.Run(string(conclusion), func(t *testing.T) {
			f := newLifecycleForgeFixture(t, "change-ci-failure", "run-ci-failure")
			f.storeCIResult(t, f.signedCIResult(testSHA, conclusion).Result)
			env := f.newWorkflowEnv()
			f.mockChildSucceeds(t, env)
			result, err := f.run(env, f.input())
			if err != nil || result.State != LifecycleVerificationFailed || f.state(t) != LifecycleVerificationFailed {
				t.Fatalf("CI failure: %+v, error %v", result, err)
			}
			transitions := f.historyHas(t, LifecycleReview, LifecycleVerificationFailed)
			if len(transitions) != 1 || !strings.Contains(transitions[0].Reason, string(conclusion)) {
				t.Fatalf("review failure transitions = %+v", transitions)
			}
			if f.publicationRecord(t).Promoted || f.forge.mergeCalls != 0 {
				t.Fatal("failed CI allowed promotion or merge")
			}
		})
	}
}
