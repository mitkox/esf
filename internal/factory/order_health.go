package factory

import (
	"errors"
	"slices"
	"time"

	"github.com/mitkox/esf/internal/chat"
)

// OrderHealth is a private polling result for an operator's alert manager.
// Omit subject IDs, people, provider errors, prompts and measurement data.
type OrderHealth struct {
	Stage          string    `json:"stage"`
	Updated        time.Time `json:"updated"`
	Attempts       int       `json:"attempts"`
	Repairs        int       `json:"repairs"`
	Plans          int       `json:"plans"`
	ReservedMicros int64     `json:"reserved_micros"`
	Pending        int       `json:"pending"`
	Alerts         []string  `json:"alerts"`
}

func (d *OrderDesk) Health(id string, staleAfter time.Duration) (OrderHealth, error) {
	var s WorkOrder
	if _, err := d.journal.load(id, &s); err != nil || s.ID != id || s.Project != d.policy.Project || staleAfter <= 0 {
		return OrderHealth{}, errors.New("cannot establish work order health")
	}
	now := time.Now()
	h := OrderHealth{Stage: s.Stage, Updated: s.Updated, Attempts: s.Attempts, Repairs: s.Repairs, Plans: s.Plans, ReservedMicros: s.Spent, Pending: len(s.Run.Pending), Alerts: []string{}}
	alert := func(code string) { h.Alerts = append(h.Alerts, code) }
	switch s.Stage {
	case "Attested", "Rejected", "Cancelled":
		return h, nil
	case "Held":
		alert("held")
	case "Draft":
		if s.Plans >= d.policy.MaxPlans {
			alert("planning_limit")
		}
	case "Planning":
	case "SpecReview", "ArtifactReady":
		if d.reviewPolicy(s) != nil {
			alert("review_blocked")
		}
		if s.Stage == "ArtifactReady" && d.verifyCandidate(s) != nil {
			alert("evidence_invalid")
		}
	case "Running":
		if d.active(s) != nil {
			alert("grant_invalid")
		}
	default:
		alert("unknown_stage")
	}
	if oneOf(s.Stage, "Draft", "SpecReview", "ArtifactReady") {
		lifetime := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy).Policy.ApprovalLifetime.Std()
		expired := slices.ContainsFunc(s.Review.Votes, func(v OrderVote) bool { return !v.current(now, lifetime) })
		for _, c := range s.Review.Pending {
			expired = expired || !now.Before(c.ExpiresAt) || now.Sub(c.IssuedAt) > chat.DefaultReplayWindow
		}
		if expired {
			alert("review_expired")
		}
	}
	if s.Updated.After(now) || now.Sub(s.Updated) >= staleAfter {
		alert("stale")
	}
	if d.validateInputs(s, now) != nil {
		alert("inputs_or_policy_invalid")
	}
	return h, nil
}
