package factory

import (
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
	"strings"
	"testing"
	"time"
)

func TestOrderWorkflowWave(t *testing.T) {
	graph := []spec.Task{{ID: "base"}, {ID: "left", Item: spec.Item{Depends: []string{"base"}}}, {ID: "right", Item: spec.Item{Depends: []string{"base"}}}, {ID: "join", Item: spec.Item{Depends: []string{"left", "right"}}}}
	outputs := map[string]string{}
	for _, step := range []struct{ add, want string }{{"", "base"}, {"base", "left,right"}, {"right", "left"}, {"left", "join"}, {"join", ""}} {
		if step.add != "" {
			outputs[step.add] = "ok"
		}
		if got := readyTasks(graph, outputs, 2); strings.Join(got, ",") != step.want {
			t.Fatalf("after %v: got %v", step.add, got)
		}
	}
}
func TestOrderWorkflowLease(t *testing.T) {
	d, key, a := grantFixture(t)
	authorizeFixture(t, d, key, a)
	var s WorkOrder
	if _, err := d.journal.load("meter", &s); err != nil {
		t.Fatal(err)
	}
	ref := orderReference(s)
	first, err := d.reserve(ref)
	if err != nil || len(first) != 1 {
		t.Fatal(first, err)
	}
	again, err := d.reserve(ref)
	if err != nil || len(again) != 1 || first[0] != again[0] {
		t.Fatal(again, err)
	}
	var fresh WorkOrder
	seq, err := d.journal.load("meter", &fresh)
	if err != nil || fresh.Attempts != 1 || fresh.Spent != 50 {
		t.Fatal(fresh.Attempts, fresh.Spent, err)
	}
	if _, _, err = d.resolve(first[0]); err != nil {
		t.Fatal(err)
	}
	stale := first[0]
	stale.Token = digestOf("stale")
	if _, _, err = d.resolve(stale); err == nil {
		t.Fatal("altered lease")
	}
	if err = d.claim(first[0]); err != nil {
		t.Fatal(err)
	}
	if err = d.claim(first[0]); err == nil {
		t.Fatal("duplicate execution")
	}
	fresh.Expires = time.Now().Add(-time.Hour)
	if err = d.journal.append(fresh.ID, seq, "test:expiry", fresh); err != nil {
		t.Fatal(err)
	}
	if _, _, err = d.resolve(first[0]); err == nil {
		t.Fatal("expired grant")
	}
}

func TestOrderReconcileFencesDraft(t *testing.T) {
	d, _, _ := grantFixture(t)
	if err := d.Stop(t.Context(), "meter"); err != nil {
		t.Fatal(err)
	}
	p := sandbox.NewFake()
	sb, err := p.Create(t.Context(), sandbox.Spec{Metadata: map[string]string{"order_id": "meter"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Reconcile(t.Context(), p, "meter"); err == nil {
		t.Fatal("reconciled a live Cube")
	}
	if err = p.Destroy(t.Context(), sb.ID()); err != nil {
		t.Fatal(err)
	}
	if err = d.Reconcile(t.Context(), p, "meter"); err != nil {
		t.Fatal(err)
	}
	var s WorkOrder
	if _, err = d.journal.load("meter", &s); err != nil || s.Stage != "Draft" || s.Revision != 2 || !s.Scope.IsZero() || len(s.Grant) != 0 {
		t.Fatal("old authority survived", err, s.Stage, s.Revision)
	}
}
