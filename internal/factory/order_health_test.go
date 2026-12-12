package factory

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
)

func TestOrderHealth(t *testing.T) {
	d, key, a := grantFixture(t)
	authorizeFixture(t, d, key, a)
	state, seq := orderReviewState(t, d)
	alerts := func() []string {
		h, err := d.Health(state.ID, time.Hour)
		if err != nil || strings.Contains(string(orderJSON(h)), "private") {
			t.Fatal("invalid health record", err)
		}
		return h.Alerts
	}
	if got := alerts(); len(got) != 0 {
		t.Fatal(got)
	}
	state.Expires = time.Now().Add(-time.Hour)
	if err := d.journal.append(state.ID, seq, "expiry", state); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(alerts(), "grant_invalid") {
		t.Fatal("expired grant ignored")
	}
	state.Stage = "Held"
	state.Hold = "private"
	if err := d.journal.append(state.ID, seq+1, "halt", state); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(alerts(), "held") {
		t.Fatal("missing hold")
	}
	if _, err := d.Health("absent", time.Minute); err == nil {
		t.Fatal("unknown order reported healthy")
	}
}

func TestOrderHealthReplayWindow(t *testing.T) {
	for _, stage := range []string{"Draft", "SpecReview", "ArtifactReady"} {
		d, _, _ := grantFixture(t)
		s, seq := orderReviewState(t, d)
		s.Stage = stage
		s.Review.Pending = map[string]chat.OrderChallenge{"pending": {IssuedAt: time.Now().Add(-chat.DefaultReplayWindow - time.Second), ExpiresAt: time.Now().Add(time.Hour)}}
		if err := d.journal.append(s.ID, seq, "fixture", s); err != nil {
			t.Fatal(err)
		}
		h, err := d.Health(s.ID, time.Hour)
		if err != nil || !slices.Contains(h.Alerts, "review_expired") {
			t.Fatal(stage, h, err)
		}
	}
}
