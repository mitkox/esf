package forge

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func teamFixture(t *testing.T) (TeamInput, ed25519.PrivateKey, map[string]TeamPolicy) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	in := TeamInput{
		Order: "meter", Project: "energy", Team: "product", Source: "contract",
		Owner: "olga", Requester: "rene", Sponsor: "sam", Classification: "private",
		Revision: 7, SignedAt: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC),
		Statements:  []Statement{{ID: "reading", Text: "Store **one** reading per event.\n", Mandatory: true}},
		Attachments: []TeamAttachment{{Path: "fixtures/sample.json", Data: []byte(`{"site":"a","sequence":42}`)}},
	}
	return in, key, map[string]TeamPolicy{
		in.Team: {Owner: in.Owner, Requester: in.Requester, Sponsor: in.Sponsor, PublicKey: pub, MaxAgeSeconds: 3600},
	}
}

func teamBytes(t *testing.T, in TeamInput, key ed25519.PrivateKey) []byte {
	t.Helper()
	if err := in.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTeamImportPreservesSignedRevisionAndOrigins(t *testing.T) {
	in, key, teams := teamFixture(t)
	previous := make(map[string]TeamInput)
	submit := func(input TeamInput, key ed25519.PrivateKey) TeamInput {
		t.Helper()
		raw := teamBytes(t, input, key)
		got, err := ImportTeam(raw, in.Order, in.Project, teams, previous, in.SignedAt)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := json.Marshal(got)
		if err != nil || !bytes.Equal(raw, stored) || got.Digest == "" || got.Version != 1 {
			t.Fatalf("signed revision changed on import: %v", err)
		}
		return got
	}
	first := submit(in, key)
	previous[in.Team] = first
	if submit(in, key).Digest != first.Digest {
		t.Fatal("duplicate did not converge")
	}
	other, secondKey, secondRegistry := teamFixture(t)
	other.Team = "integration"
	teams[other.Team] = secondRegistry[in.Team]
	previous[other.Team] = submit(other, secondKey)
	if got := previous[other.Team]; got.Team != other.Team || got.Digest == first.Digest {
		t.Fatal("second origin lost")
	}
	other.Revision, other.Supersedes = 8, 7
	other.Statements[0].Text = "Store every submitted reading."
	if got := submit(other, secondKey); got.Supersedes != 7 || got.Statements[0].Text == first.Statements[0].Text || previous[other.Team].Revision != 7 {
		t.Fatal("conflicting change or prior revision lost")
	}
}

func TestTeamImportRejectsInvalidManifest(t *testing.T) {
	for name, change := range map[string]func(*TeamInput){
		"wrong order":            func(in *TeamInput) { in.Order = "other" },
		"wrong project":          func(in *TeamInput) { in.Project = "other" },
		"unregistered team":      func(in *TeamInput) { in.Team = "other" },
		"unregistered owner":     func(in *TeamInput) { in.Owner = "other" },
		"unregistered requester": func(in *TeamInput) { in.Requester = "other" },
		"unregistered sponsor":   func(in *TeamInput) { in.Sponsor = "other" },
		"unknown source":         func(in *TeamInput) { in.Source = "" },
		"unclassified":           func(in *TeamInput) { in.Classification = "" },
		"expired":                func(in *TeamInput) { in.SignedAt = in.SignedAt.Add(-time.Hour - time.Second) },
		"future":                 func(in *TeamInput) { in.SignedAt = in.SignedAt.Add(time.Second) },
		"unversioned":            func(in *TeamInput) { in.Revision = 0 },
		"missing predecessor":    func(in *TeamInput) { in.Supersedes = 6 },
		"no statements":          func(in *TeamInput) { in.Statements = nil },
		"blank statement":        func(in *TeamInput) { in.Statements[0].Text = " " },
		"oversized export":       func(in *TeamInput) { in.Statements[0].Text = strings.Repeat("x", 1<<20) },
		"duplicate section":      func(in *TeamInput) { in.Statements = append(in.Statements, in.Statements[0]) },
		"absolute path":          func(in *TeamInput) { in.Attachments[0].Path = "/tmp/x.json" },
		"path traversal":         func(in *TeamInput) { in.Attachments[0].Path = "data/../x.json" },
		"backslash":              func(in *TeamInput) { in.Attachments[0].Path = `..\x.json` },
		"active content":         func(in *TeamInput) { in.Attachments[0].Path = "init.sh" },
		"invalid contract":       func(in *TeamInput) { in.Attachments[0].Data = []byte("#!/bin/sh") },
		"unavailable fixture":    func(in *TeamInput) { in.Attachments[0].Data = nil },
		"duplicate fixture":      func(in *TeamInput) { in.Attachments = append(in.Attachments, in.Attachments[0]) },
		"large fixture":          func(in *TeamInput) { in.Attachments[0].Data = append(bytes.Repeat([]byte(" "), 256<<10), '[', ']') },
	} {
		t.Run(name, func(t *testing.T) {
			in, key, registry := teamFixture(t)
			order, project, now := in.Order, in.Project, in.SignedAt
			change(&in)
			if _, err := ImportTeam(teamBytes(t, in, key), order, project, registry, nil, now); err == nil {
				t.Fatal("admitted invalid submission")
			}
		})
	}
}

func TestTeamImportAuthenticatesBeforeIndexing(t *testing.T) {
	in, key, teams := teamFixture(t)
	raw := teamBytes(t, in, key)
	_, unregistered, _ := teamFixture(t)
	for name, data := range map[string][]byte{
		"wrong key":             teamBytes(t, in, unregistered),
		"changed bytes":         bytes.Replace(raw, []byte("one"), []byte("two"), 1),
		"changed serialization": append(bytes.Clone(raw), '\n'),
		"selector":              bytes.Replace(raw, []byte("{"), []byte(`{"harness":"shell",`), 1),
		"shadowed field":        bytes.Replace(raw, []byte("{"), []byte(`{"team":"other",`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ImportTeam(data, in.Order, in.Project, teams, nil, in.SignedAt); err == nil {
				t.Fatal("admitted unauthenticated input")
			}
		})
	}
}

func TestTeamImportRejectsConflictingRevisions(t *testing.T) {
	in, key, teams := teamFixture(t)
	raw := teamBytes(t, in, key)
	accepted, err := ImportTeam(raw, in.Order, in.Project, teams, nil, in.SignedAt)
	if err != nil {
		t.Fatal(err)
	}
	previous := map[string]TeamInput{in.Team: accepted}
	collision, rollback, gap, switched := in, in, in, in
	collision.Statements = []Statement{{ID: "reading", Text: "Different text"}}
	rollback.Revision = 6
	gap.Revision, gap.Supersedes = 9, 8
	switched.Source, switched.Revision, switched.Supersedes = "different", 8, 7
	for name, change := range map[string]TeamInput{
		"collision": collision, "older revision": rollback,
		"wrong predecessor": gap, "different source": switched,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ImportTeam(teamBytes(t, change, key), in.Order, in.Project, teams, previous, in.SignedAt); err == nil {
				t.Fatal("admitted conflicting revision")
			}
		})
	}
}
