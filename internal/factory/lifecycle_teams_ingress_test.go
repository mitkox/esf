package factory

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/forge"
)

func TestLifecycleTeamsCardAuthorizesOneDecisionAcrossWorkers(t *testing.T) {
	for _, conflict := range []string{"another actor", "opposite decision"} {
		t.Run(conflict, func(t *testing.T) {
			f := newLifecycleForgeFixture(t, "change-card-race", "run-card-race")
			f.advanceToReview(t)
			f.publish(t)
			first := f.acts
			f.rebuildActs(t)
			workers := []*ChangeLifecycleActivities{first, f.acts}
			decisions := []chat.VerifiedDecision{f.chatDecision(t, "carol"), f.chatDecision(t, "bob")}
			if conflict == "opposite decision" {
				decisions[1] = decisions[0]
				decisions[1].Decision = chat.DecisionReject
			}
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i, worker := range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					_, _ = worker.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{
						ChangeID: f.changeID, Decision: decisions[i],
					})
				}()
			}
			close(start)
			wg.Wait()
			records, err := f.approvals.List(f.changeID)
			if err != nil || len(records) != 1 || len(f.signaler.signaled()) != 1 {
				t.Fatalf("record count %d, signals %v, error %v", len(records), f.signaler.signaled(), err)
			}
			loser := decisions[1]
			if records[0].Actor.ID == loser.Actor.ID && records[0].Decision == mapChatDecision(loser.Decision) {
				loser = decisions[0]
			}
			f.rebuildActs(t)
			out, err := f.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{ChangeID: f.changeID, Decision: loser})
			if err != nil || !out.Refused || out.Recorded || len(f.signaler.signaled()) != 1 {
				t.Fatalf("conflicting retry: %+v, error %v, signals %v", out, err, f.signaler.signaled())
			}
		})
	}
}

func TestLifecycleTeamsRequiresPublishedCardAndMatchingPermission(t *testing.T) {
	for _, mismatch := range []string{"card", "provider", "repository", "actor"} {
		t.Run(mismatch, func(t *testing.T) {
			f := newLifecycleForgeFixture(t, "change-card-binding", "run-card-binding")
			f.advanceToReview(t)
			f.publish(t)
			decision := f.chatDecision(t, "carol")
			fact := forge.PermissionFact{
				Provider: forge.ProviderGitHub, Repository: f.repository, Actor: "carol",
				AccountType: ApprovalAccountUser, Verified: true, MeetsRequirement: true, Permission: PermissionWrite,
			}
			switch mismatch {
			case "card":
				decision.Nonce = "another-card"
			case "provider":
				fact.Provider = "other-provider"
			case "repository":
				fact.Repository = "another/repository"
			case "actor":
				fact.Actor = "bob"
			}
			f.forge.permissions["carol"] = fact
			out, err := f.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{ChangeID: f.changeID, Decision: decision})
			if err != nil || !out.Refused || out.Recorded || len(f.signaler.signaled()) != 0 {
				t.Fatalf("wrong %s: %+v, error %v", mismatch, out, err)
			}
		})
	}
}

func TestLifecycleTeamsPollRecoversUnsignaledDecision(t *testing.T) {
	f := newLifecycleForgeFixture(t, "change-card-poll", "run-card-poll")
	f.advanceToReview(t)
	f.publish(t)
	f.writeTriage(t, func(triage *RiskTriageRecord) { triage.Enforced.RequiredApprovals = 2 })
	f.acts.signaler = lifecyclePollOnlySignaler{}
	ctx := context.Background()
	in := LifecycleChatDecisionInput{ChangeID: f.changeID, Decision: f.chatDecision(t, "carol")}
	out, err := f.acts.RecordChatDecision(ctx, in)
	if err != nil || !out.Recorded || len(f.signaler.signaled()) != 0 {
		t.Fatalf("poll-only record: %+v, error %v", out, err)
	}
	f.rebuildActs(t)
	f.forge.readReviewsErr = errors.New("temporary review outage")
	poll, err := f.acts.PollReviewDecisions(ctx, LifecycleDecisionPollInput{ChangeID: f.changeID})
	if err != nil || len(poll.ApprovalIDs) != 1 || poll.ApprovalIDs[0] != out.ApprovalID {
		t.Fatalf("poll: %+v, error %v", poll, err)
	}
	applied, err := f.acts.ApplyLifecycleDecision(ctx, LifecycleDecisionInput{
		ChangeID: f.changeID, ActionID: out.ApprovalID, ExpectedState: LifecycleReview,
	})
	if err != nil || !applied.Pending || applied.Recorded != 1 {
		t.Fatalf("apply: %+v, error %v", applied, err)
	}
	f.forge.readReviewsErr = nil
	poll, err = f.acts.PollReviewDecisions(ctx, LifecycleDecisionPollInput{ChangeID: f.changeID})
	if err != nil || len(poll.ApprovalIDs) != 0 {
		t.Fatalf("consumed decision delivered again: %+v, error %v", poll, err)
	}
	if retry, err := f.acts.RecordChatDecision(ctx, in); err != nil || !retry.Recorded || len(f.signaler.signaled()) != 0 {
		t.Fatalf("partial approval was signaled again: %+v, error %v, signals %v", retry, err, f.signaler.signaled())
	}
}

func TestLifecycleTeamsWorkflowAppliesPollOnlyDecision(t *testing.T) {
	f := newLifecycleForgeFixture(t, "change-card-workflow", "run-card-workflow")
	f.withoutCI(t)
	f.acts.signaler = lifecyclePollOnlySignaler{}
	env := f.newWorkflowEnv()
	f.mockChildSucceeds(t, env)
	var recorded LifecycleChatDecisionOutput
	var recordErr error
	env.RegisterDelayedCallback(func() {
		recorded, recordErr = f.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{
			ChangeID: f.changeID, Decision: f.chatDecision(t, "carol"),
		})
	}, time.Second)
	result, err := f.run(env, f.input())
	if recordErr != nil || !recorded.Recorded || err != nil || result.State != LifecycleMergeReady || result.ActionID != recorded.ApprovalID {
		t.Fatalf("record: %+v, error %v, workflow: %+v, error %v", recorded, recordErr, result, err)
	}
	if approvals := f.loadChange(t).Lifecycle.Approvals; len(approvals) != 1 || approvals[0].Actor != "carol" {
		t.Fatalf("poll-only approvals = %+v", approvals)
	}
}

func TestLifecycleTeamsLegacyRecordConsumesCard(t *testing.T) {
	f := newLifecycleForgeFixture(t, "change-card-upgrade", "run-card-upgrade")
	f.advanceToReview(t)
	f.publish(t)
	legacy := f.approvalRecord(t)
	legacy.Channel = chat.ChannelTeams
	legacy.Nonce = f.publicationRecord(t).TeamsNonce
	f.appendApproval(t, legacy)
	out, err := f.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{
		ChangeID: f.changeID, Decision: f.chatDecision(t, "carol"),
	})
	if err != nil || !out.Refused || len(f.signaler.signaled()) != 0 {
		t.Fatalf("replacement for pre-upgrade decision: %+v, error %v", out, err)
	}
	poll, err := f.acts.PollReviewDecisions(context.Background(), LifecycleDecisionPollInput{ChangeID: f.changeID})
	if err != nil || len(poll.ApprovalIDs) != 1 || poll.ApprovalIDs[0] != legacy.ApprovalID {
		t.Fatalf("lost prior decision: %+v, error %v", poll, err)
	}
	// Older workers could write different selections for one nonce.
	// Recovering one arbitrarily would assign authority to the wrong choice.
	legacy.ApprovalID = "approval-wf-second"
	legacy.Decision = ApprovalDecisionReject
	f.appendApproval(t, legacy)
	poll, err = f.acts.PollReviewDecisions(context.Background(), LifecycleDecisionPollInput{ChangeID: f.changeID})
	if err == nil || len(poll.ApprovalIDs) != 0 {
		t.Fatalf("ambiguous pre-upgrade history: %+v, error %v", poll, err)
	}
}
