package factory

import (
	"slices"
	"strings"
	"testing"
	"time"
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
