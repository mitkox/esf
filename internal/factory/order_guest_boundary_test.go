package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
)

func TestV2PlanningGrantBindsOrderStageAndRequest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	grant := V2PlanningGrant{
		Schema: V2PlanningGrantSchema, Version: V2PlanningGrantVersion,
		Project: "proj", Order: "v2-order-grant", Stage: v2PlanningProgramModePropose,
		RequestDigest: digestOfBytes([]byte("active-planning-request")), Model: "model-a",
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := SignV2PlanningGrant(&grant, priv); err != nil {
		t.Fatalf("sign planning grant: %v", err)
	}
	if err := VerifyV2PlanningGrant(grant, pub, "proj", "v2-order-grant", v2PlanningProgramModePropose, grant.RequestDigest, now.Add(time.Minute)); err != nil {
		t.Fatalf("valid planning grant refused: %v", err)
	}
	for _, tc := range []struct {
		name  string
		check func() error
	}{
		{"wrong order", func() error {
			return VerifyV2PlanningGrant(grant, pub, "proj", "v2-order-other", v2PlanningProgramModePropose, grant.RequestDigest, now)
		}},
		{"cross stage", func() error {
			return VerifyV2PlanningGrant(grant, pub, "proj", "v2-order-grant", v2PlanningProgramModeDraft, grant.RequestDigest, now)
		}},
		{"wrong request", func() error {
			return VerifyV2PlanningGrant(grant, pub, "proj", "v2-order-grant", v2PlanningProgramModePropose, digestOfBytes([]byte("other-request")), now)
		}},
		{"wrong project", func() error {
			return VerifyV2PlanningGrant(grant, pub, "other", "v2-order-grant", v2PlanningProgramModePropose, grant.RequestDigest, now)
		}},
		{"expired", func() error {
			return VerifyV2PlanningGrant(grant, pub, "proj", "v2-order-grant", v2PlanningProgramModePropose, grant.RequestDigest, now.Add(10*time.Minute))
		}},
		{"missing signature", func() error {
			unsigned := grant
			unsigned.Signature = nil
			return VerifyV2PlanningGrant(unsigned, pub, "proj", "v2-order-grant", v2PlanningProgramModePropose, grant.RequestDigest, now)
		}},
		{"tampered stage", func() error {
			tampered := grant
			tampered.Stage = "feedback"
			return VerifyV2PlanningGrant(tampered, pub, "proj", "v2-order-grant", "feedback", grant.RequestDigest, now)
		}},
		{"tampered request", func() error {
			tampered := grant
			tampered.RequestDigest = digestOfBytes([]byte("substituted"))
			return VerifyV2PlanningGrant(tampered, pub, "proj", "v2-order-grant", v2PlanningProgramModePropose, tampered.RequestDigest, now)
		}},
		{"wrong key", func() error {
			otherPub, _, _ := ed25519.GenerateKey(nil)
			return VerifyV2PlanningGrant(grant, otherPub, "proj", "v2-order-grant", v2PlanningProgramModePropose, grant.RequestDigest, now)
		}},
		{"lifetime too long", func() error {
			long := grant
			long.ExpiresAt = now.Add(v2PlanningGrantMaxLifetime + time.Minute)
			return SignV2PlanningGrant(&long, priv)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.check(); err == nil {
				t.Fatalf("invalid planning grant %s accepted", tc.name)
			}
		})
	}

	// The grant file is the only authority material delivered to the guest.
	raw, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	digest := digestOfBytes(raw)
	fake := sandbox.NewFake()
	guest, err := fake.Create(t.Context(), sandbox.Spec{Template: "planning-template"})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeV2PlanningGrant(t.Context(), guest, raw, digest); err != nil {
		t.Fatalf("write planning grant: %v", err)
	}
	got, err := guest.ReadFile(t.Context(), V2PlanningGrantPath)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("planning guest grant file = %q %v", got, err)
	}
	if err := writeV2PlanningGrant(t.Context(), guest, raw, digestOfBytes([]byte("other"))); err == nil {
		t.Fatal("planning grant with wrong digest accepted")
	}
	if err := writeV2PlanningGrant(t.Context(), guest, []byte(`{"schema":"other"}`), digestOfBytes([]byte(`{"schema":"other"}`))); err == nil {
		t.Fatal("malformed planning grant accepted")
	}
	if _, err := guest.ReadFile(t.Context(), "/run/esf/planning/grant.json"); err != nil {
		t.Fatal(err)
	}
}

func TestV2AttemptEnvironmentViewIsGuestLocalAndSecretBound(t *testing.T) {
	envBytes := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"host":"db.lab.example","port":5432,"password":"attempt-secret-{{attempt}}","attempt_database":"indos_db_{{attempt}}","attempt_schema":"indos_schema_{{attempt}}","attempt_username":"indos_user_{{attempt}}"},"ca_pem":"lab-ca-pem","keycloak_client_secret":"unrelated-keycloak-secret","fixture_token":"unrelated-fixture-token"}`)
	envDigest := digestOfBytes(envBytes)
	files := []V2EnvironmentManifestFile{{
		GuestPath: V2EnvironmentManifestPath, Digest: envDigest, Data: envBytes,
	}}
	attempt := V2Attempt{Order: "v2-order-attempt", ID: "attempt-env-1", Task: "task-1", Generation: 3}
	view, raw, err := v2BuildAttemptEnvironmentView(attempt, files, OrderV2ProfileAttemptEnvironment{
		DatabasePrefix: "db_", SchemaPrefix: "schema_", UsernamePrefix: "user_", CredentialTTLSeconds: 60,
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("attempt environment view: %v", err)
	}
	if view.Database == nil || view.Database.Database != "indos_db_attempt_env_1" || view.Database.Schema != "indos_schema_attempt_env_1" ||
		view.Database.Username != "indos_user_attempt_env_1" || view.Database.Password != "attempt-secret-attempt_env_1" ||
		view.Database.CA != "lab-ca-pem" || view.Database.Endpoint != "db.lab.example:5432" {
		t.Fatalf("attempt database view = %+v", view.Database)
	}
	if view.CredentialExpiresAt.IsZero() || !strings.Contains(string(raw), "attempt-secret-attempt_env_1") ||
		!strings.Contains(string(raw), "db.lab.example:5432") || !strings.Contains(string(raw), "lab-ca-pem") {
		t.Fatalf("attempt environment view = %s", raw)
	}
	for _, unrelated := range []string{"unrelated-keycloak-secret", "unrelated-fixture-token"} {
		if strings.Contains(string(raw), unrelated) {
			t.Fatalf("attempt environment view copied unrelated manifest secret %q: %s", unrelated, raw)
		}
	}
	var viewObject map[string]json.RawMessage
	if err := json.Unmarshal(raw, &viewObject); err != nil {
		t.Fatalf("attempt environment view JSON: %v", err)
	}
	for _, verbatim := range []string{"manifests", "environment", "environment_manifests"} {
		if _, ok := viewObject[verbatim]; ok {
			t.Fatalf("attempt environment view carries verbatim manifest field %q: %s", verbatim, raw)
		}
	}
	fake := sandbox.NewFake()
	guest, err := fake.Create(t.Context(), sandbox.Spec{Template: "attempt-template"})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeV2AttemptEnvironment(t.Context(), guest, raw, digestOfBytes(raw)); err != nil {
		t.Fatalf("write attempt environment view: %v", err)
	}
	got, err := guest.ReadFile(t.Context(), V2AttemptEnvironmentPath)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("attempt guest environment view = %q %v", got, err)
	}
	if bytes.Contains(got, []byte("unrelated-keycloak-secret")) || bytes.Contains(got, []byte("unrelated-fixture-token")) {
		t.Fatalf("attempt guest file leaked unrelated manifest secret: %s", got)
	}
	// The model worker packet has no environment field and never carries the
	// attempt credential; only the guest-local file does.
	packetType := jsonTypeOf(V2WorkerPacket{})
	for _, forbidden := range []string{"environment", "password", "ca_pem", "database"} {
		if strings.Contains(strings.ToLower(packetType), forbidden) {
			t.Fatalf("model worker packet exposes %q", forbidden)
		}
	}
	// A tampered manifest digest is refused before any view is built.
	badFiles := []V2EnvironmentManifestFile{{GuestPath: V2EnvironmentManifestPath, Digest: envDigest, Data: append(bytes.Clone(envBytes), ' ')}}
	if _, _, err := v2BuildAttemptEnvironmentView(attempt, badFiles, OrderV2ProfileAttemptEnvironment{}, time.Now().UTC()); err == nil {
		t.Fatal("tampered attempt environment manifest accepted")
	}
	// An explicit attempt-bound credential/identifier in the manifest is kept.
	explicit := []byte(`{"schema":"esf/order/environment/v2","database":{"endpoint":"db2:5432","attempt_database":"db_{{attempt}}","attempt_schema":"schema_{{attempt}}","attempt_username":"user_{{attempt}}","attempt_password":"pw-{{attempt}}"},"lab_ca":"ca-x"}`)
	files = []V2EnvironmentManifestFile{{GuestPath: V2EnvironmentManifestPath, Digest: digestOfBytes(explicit), Data: explicit}}
	view, _, err = v2BuildAttemptEnvironmentView(attempt, files, OrderV2ProfileAttemptEnvironment{}, time.Now().UTC())
	if err != nil || view.Database == nil || view.Database.Database != "db_attempt_env_1" || view.Database.Schema != "schema_attempt_env_1" ||
		view.Database.Username != "user_attempt_env_1" || view.Database.Password != "pw-attempt_env_1" || view.Database.CA != "ca-x" ||
		view.Database.Endpoint != "db2:5432" {
		t.Fatalf("explicit attempt environment view = %+v %v", view.Database, err)
	}
}

func TestV2AttemptEnvironmentViewIsolatesAttemptIdentifiers(t *testing.T) {
	manifest := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432","password":"attempt-password-{{attempt}}"},"ca_pem":"lab-ca"}`)
	files := []V2EnvironmentManifestFile{{GuestPath: V2EnvironmentManifestPath, Digest: digestOfBytes(manifest), Data: manifest}}
	cfg := OrderV2ProfileAttemptEnvironment{DatabasePrefix: "db_", SchemaPrefix: "schema_", UsernamePrefix: "user_"}
	first, _, err := v2BuildAttemptEnvironmentView(V2Attempt{Order: "v2-order-iso", ID: "attempt-one", Task: "task-1"}, files, cfg, time.Now().UTC())
	if err != nil || first.Database == nil {
		t.Fatalf("first attempt view: %+v %v", first.Database, err)
	}
	second, _, err := v2BuildAttemptEnvironmentView(V2Attempt{Order: "v2-order-iso", ID: "attempt-two", Task: "task-1"}, files, cfg, time.Now().UTC())
	if err != nil || second.Database == nil {
		t.Fatalf("second attempt view: %+v %v", second.Database, err)
	}
	for name, pair := range map[string][2]string{
		"database": {first.Database.Database, second.Database.Database},
		"schema":   {first.Database.Schema, second.Database.Schema},
		"username": {first.Database.Username, second.Database.Username},
	} {
		if pair[0] == pair[1] || pair[0] == "" || pair[1] == "" {
			t.Fatalf("attempt-specific %s identifiers collide: %q vs %q", name, pair[0], pair[1])
		}
	}
	if first.Database.Endpoint != second.Database.Endpoint || first.Database.Password == second.Database.Password ||
		first.Database.Password == "" || second.Database.Password == "" ||
		first.Database.CA != second.Database.CA {
		t.Fatalf("attempt views do not isolate per-attempt passwords or differ on shared endpoint/CA: %+v %+v", first.Database, second.Database)
	}
}

func jsonTypeOf(value any) string {
	typ := reflect.TypeOf(value)
	var fields []string
	for i := 0; i < typ.NumField(); i++ {
		fields = append(fields, typ.Field(i).Tag.Get("json"))
	}
	raw, _ := json.Marshal(fields)
	return string(raw)
}

func TestV2TrialVerificationInputIdentityAndEnvironmentRoundTrip(t *testing.T) {
	inputDir := t.TempDir()
	pins := trialGuestTestPins(t)
	identity := OrderV2ProfileTrialIdentity{
		Username: "trial-viewer-1", Password: "trial-scoped-pass-1", Role: "viewer",
		Realm: "indos", ClientID: "indos-trial", TTLSeconds: 300,
	}
	identityBytes, err := identity.payload()
	if err != nil {
		t.Fatal(err)
	}
	identityDigest := digestOfBytes(identityBytes)
	envBytes := []byte(`{"schema":"esf/order/environment/v2","database":{"endpoint":"db.lab.example:5432","password":"attempt-password"},"ca_pem":"lab-ca"}`)
	envDigest := digestOfBytes(envBytes)
	pins.IdentityDigest = identityDigest
	pins.Environment = []V2TrialEnvironmentFile{{Path: V2EnvironmentManifestPath, Digest: envDigest}}
	now := time.Now().UTC().Truncate(time.Second)
	job := V2TrialJob{
		Schema: V2TrialJobSchema, Version: V2TrialJobVersion, JobID: "trial-job-input", Order: "v2-order-input",
		Session: "trial-session-input", Assignment: "trial-bob", Reviewer: "bob", Role: "reviewer",
		Effect: "effect-input", Account: "acct", ReserveMicros: 10,
		CandidateDigest: digestOfBytes([]byte("candidate")), ScopeDigest: digestOfBytes([]byte("scope")),
		Generation: 1, Revision: 1, PackageDigest: digestOfBytes([]byte("package")),
		InstructionsDigest: digestOfBytes([]byte("instructions")), EvidenceDigest: digestOfBytes([]byte("evidence")),
		Relay: pins.AllowOut[0], RelayTLS: true, Origin: pins.Origin, Fixture: pins.Fixtures[0],
		Fixtures: []string{pins.Fixtures[0]}, AllowedInputs: []string{pins.AllowedInputs[0]},
		IdleSeconds: 30, Limits: defaultV2TrialLimits(), Pins: pins,
		Meter:    V2TrialMeter{ObserverKey: make([]byte, ed25519.PublicKeySize), PolicyDigest: digestOfBytes([]byte("policy")), Model: "model-a", TimeoutSeconds: 60},
		IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), AbsoluteDeadline: now.Add(15 * time.Minute),
		Ticket: "ticket", IdentityDigest: identityDigest, IdentityExpiresAt: now.Add(5 * time.Minute),
	}
	job.InputDigest, err = job.computeInputDigest()
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest, err := v2WriteTrialJob(inputDir, job, []byte("package"), []byte("instructions"))
	if err != nil {
		t.Fatalf("write trial job: %v", err)
	}
	if err := v2WriteInputBlob(inputDir, identityDigest, identityBytes, v2TrialIdentityMaxBytes); err != nil {
		t.Fatalf("write identity blob: %v", err)
	}
	if err := v2WriteInputBlob(inputDir, envDigest, envBytes, OrderV2EnvironmentManifestMaxBytes); err != nil {
		t.Fatalf("write environment blob: %v", err)
	}
	loaded, _, _, err := v2LoadTrialJob(inputDir, manifestDigest)
	if err != nil {
		t.Fatalf("load trial job: %v", err)
	}
	gotIdentity, err := v2LoadTrialIdentity(inputDir, loaded)
	if err != nil || !bytes.Equal(gotIdentity, identityBytes) {
		t.Fatalf("load trial identity = %q %v", gotIdentity, err)
	}
	environment, err := v2LoadTrialEnvironment(inputDir, loaded)
	if err != nil || !bytes.Equal(environment[envDigest], envBytes) || len(environment) != 1 {
		t.Fatalf("load trial environment = %v %v", environment, err)
	}
	// Credential-bearing blobs refuse group/other-readable and symlinked
	// materializations before any bytes are returned.
	identityBlob := filepath.Join(inputDir, orderV2VerificationBlobDir, strings.TrimPrefix(identityDigest, "sha256:"))
	envBlob := filepath.Join(inputDir, orderV2VerificationBlobDir, strings.TrimPrefix(envDigest, "sha256:"))
	if err := os.Chmod(identityBlob, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := v2LoadTrialIdentity(inputDir, loaded); err == nil {
		t.Fatal("group-readable trial identity blob accepted")
	}
	if err := os.Chmod(identityBlob, 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(envBlob, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := v2LoadTrialEnvironment(inputDir, loaded); err == nil {
		t.Fatal("group-readable trial environment blob accepted")
	}
	if err := os.Chmod(envBlob, 0400); err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string]string{"identity": identityBlob, "environment": envBlob} {
		backup := blob + ".backup"
		if err := os.Rename(blob, backup); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(backup, blob); err != nil {
			t.Fatal(err)
		}
		if name == "identity" {
			if _, err := v2LoadTrialIdentity(inputDir, loaded); err == nil {
				t.Fatal("symlinked trial identity blob accepted")
			}
		} else {
			if _, err := v2LoadTrialEnvironment(inputDir, loaded); err == nil {
				t.Fatal("symlinked trial environment blob accepted")
			}
		}
		if err := os.Remove(blob); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(backup, blob); err != nil {
			t.Fatal(err)
		}
	}
	// A missing pinned identity or environment blob fails before any guest.
	missing := loaded
	missing.IdentityDigest = digestOfBytes([]byte("missing-identity"))
	missing.Pins.IdentityDigest = missing.IdentityDigest
	if _, err := v2LoadTrialIdentity(inputDir, missing); err == nil {
		t.Fatal("missing trial identity blob accepted")
	}
	missingEnv := loaded
	missingEnv.Pins.Environment = []V2TrialEnvironmentFile{{Path: V2EnvironmentManifestPath, Digest: digestOfBytes([]byte("missing-env"))}}
	if _, err := v2LoadTrialEnvironment(inputDir, missingEnv); err == nil {
		t.Fatal("missing trial environment blob accepted")
	}
	// Tampering with the identity blob invalidates the verification input.
	tamperPath := filepath.Join(inputDir, orderV2VerificationBlobDir, strings.TrimPrefix(identityDigest, "sha256:"))
	if err := os.Chmod(tamperPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tamperPath, append(bytes.Clone(identityBytes), ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := v2LoadTrialIdentity(inputDir, loaded); err == nil {
		t.Fatal("tampered trial identity blob accepted")
	}
}

func TestV2TrialWorkerDeliversIdentityAndEnvironmentBeforeHarness(t *testing.T) {
	root := t.TempDir()
	envBytes := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432","password":"attempt-password"},"ca_pem":"lab-ca"}`)
	envFile := filepath.Join(root, "environment.json")
	if err := os.WriteFile(envFile, envBytes, 0600); err != nil {
		t.Fatal(err)
	}
	identity := OrderV2ProfileTrialIdentity{
		Username: "trial-viewer-1", Password: "trial-scoped-pass-1", Role: "viewer",
		Realm: "indos", ClientID: "indos-trial", TTLSeconds: 300,
	}
	identityBytes, err := identity.payload()
	if err != nil {
		t.Fatal(err)
	}
	identityDigest := digestOfBytes(identityBytes)
	f := newVerifiedTrialFixtureWithProfile(t, func(p *OrderV2Profile) {
		p.Trial.Identity = identity
		p.Environment.Manifest = OrderV2ProgramPin{Path: envFile, Digest: digestOfBytes(envBytes)}
		p.Environment.Attempt = OrderV2ProfileAttemptEnvironment{DatabasePrefix: "db_", SchemaPrefix: "schema_", UsernamePrefix: "user_"}
	})
	begin := beginVerifiedTrial(t, f, "begin-identity-env-1")
	if begin.JobID == "" {
		t.Fatal("begin did not materialize a trial job")
	}
	acts, provider := attachTrialWorker(t, f)
	result, err := acts.V2VerificationTrial(t.Context(), V2VerificationTrialRequest{
		Schema: OrderV2VerificationTrialRequestSchema, Order: f.order.ID, JobID: begin.JobID,
		Session: begin.Session, ManifestDigest: begin.ManifestDigest,
	})
	if err != nil || result.ResultDigest == "" || len(provider.Live()) != 0 {
		t.Fatalf("trial worker identity/environment session: %+v %v live=%v", result, err, provider.Live())
	}
	provider.mu.Lock()
	manifests := append([]V2TrialGuestManifest(nil), provider.manifests...)
	guestRoot := provider.roots[result.Guest]
	provider.mu.Unlock()
	if len(manifests) != 1 {
		t.Fatalf("recorded guest manifests = %d", len(manifests))
	}
	manifest := manifests[0]
	if manifest.IdentityPath != V2TrialIdentityPath || manifest.IdentityDigest != identityDigest ||
		manifest.IdentityExpiresAt.IsZero() || manifest.EnvironmentPath != V2EnvironmentManifestPath ||
		manifest.EnvironmentDigest != digestOfBytes(envBytes) || len(manifest.EnvironmentFiles) != 1 {
		t.Fatalf("guest manifest did not bind identity/environment: %+v", manifest)
	}
	rawManifest, _ := json.Marshal(manifest)
	if strings.Contains(string(rawManifest), identity.Password) || strings.Contains(string(rawManifest), "attempt-password") {
		t.Fatalf("guest manifest leaked a credential: %s", rawManifest)
	}
	identityFile, err := os.ReadFile(filepath.Join(guestRoot, V2TrialIdentityPath))
	if err != nil || !bytes.Equal(identityFile, identityBytes) {
		t.Fatalf("guest identity file = %q %v", identityFile, err)
	}
	envInstalled, err := os.ReadFile(filepath.Join(guestRoot, V2EnvironmentManifestPath))
	if err != nil || !bytes.Equal(envInstalled, envBytes) {
		t.Fatalf("guest environment file = %q %v", envInstalled, err)
	}
	// A tampered identity blob in the verification input is refused before a
	// second guest is created.
	blobPath := filepath.Join(f.inputDir, orderV2VerificationBlobDir, strings.TrimPrefix(identityDigest, "sha256:"))
	if err := os.Chmod(blobPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, append(bytes.Clone(identityBytes), ' '), 0600); err != nil {
		t.Fatal(err)
	}
	acts2, provider2 := attachTrialWorker(t, f)
	if _, err := acts2.V2VerificationTrial(t.Context(), V2VerificationTrialRequest{
		Schema: OrderV2VerificationTrialRequestSchema, Order: f.order.ID, JobID: begin.JobID,
		Session: begin.Session, ManifestDigest: begin.ManifestDigest,
	}); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatalf("tampered identity blob = %v, want identity refusal", err)
	}
	if created := provider2.Created(); len(created) != 0 {
		t.Fatalf("tampered identity created %d guest(s): %v", len(created), created)
	}
}

type boundaryRecordingGuest struct {
	*qualifyV2Guest
	mu     sync.Mutex
	writes map[string][]byte
}

func (g *boundaryRecordingGuest) WriteFile(ctx context.Context, name string, data []byte) error {
	g.mu.Lock()
	g.writes[name] = bytes.Clone(data)
	g.mu.Unlock()
	return g.qualifyV2Guest.WriteFile(ctx, name, data)
}

func (g *boundaryRecordingGuest) wrote(name string) []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return bytes.Clone(g.writes[name])
}

type boundaryRecordingProvider struct {
	*qualifyV2Provider
	mu       sync.Mutex
	recorded []*boundaryRecordingGuest
}

func (p *boundaryRecordingProvider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	sb, err := p.qualifyV2Provider.Create(ctx, spec)
	if err != nil {
		return nil, err
	}
	inner, ok := sb.(*qualifyV2Guest)
	if !ok {
		return nil, errors.New("qualification fixture returned an unexpected guest")
	}
	rec := &boundaryRecordingGuest{qualifyV2Guest: inner, writes: map[string][]byte{}}
	p.mu.Lock()
	p.recorded = append(p.recorded, rec)
	p.mu.Unlock()
	return rec, nil
}

func TestV2QualificationDeliversEnvironmentToTargetVerifierAndCapture(t *testing.T) {
	envBytes := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432","password":"attempt-password"},"ca_pem":"lab-ca"}`)
	envFile := filepath.Join(t.TempDir(), "environment.json")
	if err := os.WriteFile(envFile, envBytes, 0600); err != nil {
		t.Fatal(err)
	}
	f := v2VerificationFixtureWithProfile(t, func(p *OrderV2Profile) {
		p.Environment.Manifest = OrderV2ProgramPin{Path: envFile, Digest: digestOfBytes(envBytes)}
		p.Environment.Attempt = OrderV2ProfileAttemptEnvironment{DatabasePrefix: "db_"}
	})
	f.startAdmission()
	pins, err := v2ProfileQualifyPins(f.profile.profile)
	if err != nil {
		t.Fatal(err)
	}
	base := f.scope.Repositories["api"].Base
	provider := newQualifyV2Provider(t, pins, f.scope, f.fixturesForScope(), base, f.attemptTree["api-export"])
	provider.guard = nil
	recording := &boundaryRecordingProvider{qualifyV2Provider: provider}
	acts, _ := f.workerActivities(nil)
	acts.ProviderFactory = func(_ OrderV2VerificationConfig, guard *V2CreateGuard) (sandbox.Provider, error) {
		return NewV2GuardedProvider(recording, guard)
	}
	coord := f.coordinatorActivities()
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "env-seed"})
	if err != nil || !prepared.Configured {
		t.Fatalf("qualification prepare: %+v %v", prepared, err)
	}
	if _, err := acts.V2VerificationQualify(t.Context(), prepared.Request); err != nil {
		t.Fatalf("qualification verify with environment manifest: %v", err)
	}
	saw := map[string]bool{}
	recording.mu.Lock()
	for _, guest := range recording.recorded {
		phase := provider.phases[guest.ID()]
		saw[phase] = true
		got := guest.wrote(V2EnvironmentManifestPath)
		want := phase == evidence.OrderV2PhaseTarget || phase == evidence.OrderV2PhaseVerifier || phase == evidence.OrderV2PhaseCapture
		if want && !bytes.Equal(got, envBytes) {
			t.Fatalf("%s guest environment manifest = %q", phase, got)
		}
		if !want && len(got) != 0 {
			t.Fatalf("%s guest received an environment manifest it is not pinned for", phase)
		}
	}
	recording.mu.Unlock()
	required := append([]string{evidence.OrderV2PhaseBuilder, evidence.OrderV2PhaseTarget, evidence.OrderV2PhaseVerifier}, f.scope.Phases...)
	for _, phase := range required {
		if !saw[phase] {
			t.Fatalf("qualification did not record a %s guest", phase)
		}
	}
}

func TestV2TrialGuestSpecKeepsLegacyRelayOnlyUnlessSplitConfigured(t *testing.T) {
	relay := "relay.lab.example:7443"
	effect := "a2-0123456789abcdef01234567"
	legacyRuntime := OrderRuntime{
		Template: "trial-template", TimeoutSeconds: 60,
		AllowOut: []string{relay, "candidate.lab.example:8443", "fixture.lab.example:8080"},
	}
	legacySpec, err := legacyRuntime.V2TrialGuestSpec(relay, "v2-order-egress", effect)
	if err != nil {
		t.Fatalf("legacy trial spec: %v", err)
	}
	relayNetwork, err := cube.RelayNetwork(relay)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(legacySpec.Network, relayNetwork) || legacySpec.Network.AllowsInternet() {
		t.Fatalf("legacy trial guest network = %+v, want relay-only %+v", legacySpec.Network, relayNetwork)
	}

	trialRoot := t.TempDir()
	trialFile := filepath.Join(trialRoot, "trial.md")
	if err := os.WriteFile(trialFile, []byte(v2ProfileTrialText), 0600); err != nil {
		t.Fatal(err)
	}
	legacy := v2ProfileDocument(t, trialFile, map[string]string{"api": strings.Repeat("a", 40)})
	legacy.Trial.AllowOut = slices.Clone(legacyRuntime.AllowOut)
	if err := legacy.Validate(); err != nil {
		t.Fatalf("legacy profile refused: %v", err)
	}
	legacyPins, _, err := v2TrialPinsFromProfile(legacy)
	if err != nil || legacyPins.SplitEgress {
		t.Fatalf("legacy trial pins split flag = %v, err=%v", legacyPins.SplitEgress, err)
	}
	legacyFromPins, err := (OrderRuntime{
		Template: legacyPins.Template, TimeoutSeconds: legacyPins.TimeoutSeconds,
		AllowOut: legacyPins.AllowOut, TrialSplitEgress: legacyPins.SplitEgress,
	}).V2TrialGuestSpec(relay, "v2-order-egress", effect)
	if err != nil || !reflect.DeepEqual(legacyFromPins.Network, relayNetwork) {
		t.Fatalf("legacy profile trial guest network = %+v, err=%v", legacyFromPins.Network, err)
	}

	split := v2SplitEgressProfile(t)
	splitTrialFile := filepath.Join(t.TempDir(), "trial.md")
	if err := os.WriteFile(splitTrialFile, []byte(v2ProfileTrialText), 0600); err != nil {
		t.Fatal(err)
	}
	split.Trial.Instructions = OrderV2ProgramPin{Path: splitTrialFile, Digest: digestOfBytes([]byte(v2ProfileTrialText))}
	if err := split.Validate(); err != nil {
		t.Fatalf("split profile refused: %v", err)
	}
	splitPins, _, err := v2TrialPinsFromProfile(split)
	if err != nil || !splitPins.SplitEgress {
		t.Fatalf("split trial pins split flag = %v, err=%v", splitPins.SplitEgress, err)
	}
	splitSpec, err := (OrderRuntime{
		Template: splitPins.Template, TimeoutSeconds: splitPins.TimeoutSeconds,
		AllowOut: splitPins.AllowOut, TrialSplitEgress: splitPins.SplitEgress,
	}).V2TrialGuestSpec(relay, "v2-order-egress", effect)
	if err != nil {
		t.Fatalf("split trial spec: %v", err)
	}
	if splitSpec.Network.AllowsInternet() || !slices.Equal(splitSpec.Network.AllowOut, split.Trial.AllowOut) {
		t.Fatalf("split trial guest network = %+v", splitSpec.Network)
	}
	if _, err := (OrderRuntime{Template: "trial-template", TimeoutSeconds: 30, TrialSplitEgress: true}).V2TrialGuestSpec(relay, "v2-order-egress", effect); err == nil {
		t.Fatal("split trial spec without an allowlist accepted")
	}
}

func TestV2QualificationPinsKeepFixturesOutOfBuilderAndTarget(t *testing.T) {
	split := v2SplitEgressProfile(t)
	pins, err := v2ProfileQualifyPins(split)
	if err != nil {
		t.Fatalf("split qualification pins: %v", err)
	}
	fixtureHost, err := cube.AllowOutHost("fixture.lab.example:8080")
	if err != nil {
		t.Fatal(err)
	}
	if len(pins.BaseAllowOut) == 0 || len(pins.BaseAllowOut) >= len(pins.AllowOut) {
		t.Fatalf("base qualification allowlist = %v, full = %v", pins.BaseAllowOut, pins.AllowOut)
	}
	for _, entry := range pins.BaseAllowOut {
		host, err := cube.AllowOutHost(entry)
		if err != nil || host == fixtureHost {
			t.Fatalf("base qualification allowlist contains fixture host: %v (%v)", pins.BaseAllowOut, err)
		}
	}
	plan := &orderV2QualifPlan{orderID: "v2-order-qual", pins: pins}
	for _, phase := range []string{evidence.OrderV2PhaseBuilder, evidence.OrderV2PhaseTarget, evidence.OrderV2PhaseVerifier, evidence.OrderV2PhaseCapture} {
		spec := orderV2QualifGuestSpec(plan, phase, v2QualifPhaseFunding{EffectID: "a2-0123456789abcdef01234567"})
		hasFixture := false
		for _, entry := range spec.Network.AllowOut {
			host, err := cube.AllowOutHost(entry)
			if err != nil {
				t.Fatal(err)
			}
			if host == fixtureHost {
				hasFixture = true
			}
		}
		wantFixture := phase == evidence.OrderV2PhaseVerifier || phase == evidence.OrderV2PhaseCapture
		if hasFixture != wantFixture {
			t.Fatalf("%s allowlist contains fixture=%v, want %v: %v", phase, hasFixture, wantFixture, spec.Network.AllowOut)
		}
	}
	legacy := v2ProfileDocument(t, filepath.Join(t.TempDir(), "trial.md"), map[string]string{"api": strings.Repeat("a", 40)})
	legacyPins, err := v2ProfileQualifyPins(legacy)
	if err != nil {
		t.Fatalf("legacy qualification pins: %v", err)
	}
	if len(legacyPins.BaseAllowOut) != 0 {
		t.Fatalf("legacy qualification pins unexpectedly set a base allowlist: %v", legacyPins.BaseAllowOut)
	}
	legacySpec := orderV2QualifGuestSpec(&orderV2QualifPlan{orderID: "v2-order-qual", pins: legacyPins}, evidence.OrderV2PhaseBuilder, v2QualifPhaseFunding{EffectID: "a2-0123456789abcdef01234567"})
	if !slices.Equal(legacySpec.Network.AllowOut, legacyPins.AllowOut) {
		t.Fatalf("legacy builder allowlist = %v, want shared %v", legacySpec.Network.AllowOut, legacyPins.AllowOut)
	}
}

func TestV2ValidateExecutionAllowOutRequiresPinnedDatabaseEndpoints(t *testing.T) {
	split := v2SplitEgressProfile(t)
	view := V2AttemptEnvironmentView{Database: &V2AttemptEnvironmentDatabase{Endpoint: "db.lab.example:5432"}}
	if err := v2ValidateExecutionAllowOut(split, split.Trial.AllowOutExecution, view); err != nil {
		t.Fatalf("valid split execution allowlist refused: %v", err)
	}
	for _, tc := range []struct {
		name    string
		allow   []string
		view    V2AttemptEnvironmentView
		wantErr string
	}{
		{"candidate overlap", []string{"gateway.lab.example:8000", "db.lab.example:5432", "candidate.lab.example:8443"}, view, "not a pinned database endpoint"},
		{"keycloak overlap", []string{"gateway.lab.example:8000", "db.lab.example:5432", "keycloak.lab.example:443"}, view, "not a pinned database endpoint"},
		{"relay overlap", []string{"gateway.lab.example:8000", "db.lab.example:5432", "relay.lab.example:7443"}, view, "not a pinned database endpoint"},
		{"missing database host", []string{"gateway.lab.example:8000"}, view, "must include pinned database endpoint"},
		{"missing database endpoint", split.Trial.AllowOutExecution, V2AttemptEnvironmentView{}, "requires a pinned database endpoint"},
		{"per-slice database omitted", []string{"gateway.lab.example:8000", "db.lab.example:5432"},
			V2AttemptEnvironmentView{Database: &V2AttemptEnvironmentDatabase{Endpoint: "db.lab.example:5432"}, Databases: map[string]V2AttemptEnvironmentDatabase{"telemetry": {Endpoint: "db2.lab.example:5432"}}},
			"must include pinned database endpoint host db2.lab.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := v2ValidateExecutionAllowOut(split, tc.allow, tc.view)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("execution allowlist refusal = %v, want %q", err, tc.wantErr)
			}
		})
	}
	legacy := v2ProfileDocument(t, filepath.Join(t.TempDir(), "trial.md"), map[string]string{"api": strings.Repeat("a", 40)})
	if err := v2ValidateExecutionAllowOut(legacy, []string{"legacy.test:443"}, V2AttemptEnvironmentView{}); err != nil {
		t.Fatalf("legacy execution allowlist refused: %v", err)
	}
}

func TestV2AttemptIdentifiersAreStrictAndAttemptUnique(t *testing.T) {
	slugOne, err := v2AttemptSlug("attempt-one")
	if err != nil {
		t.Fatal(err)
	}
	slugTwo, err := v2AttemptSlug("attempt-two")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Upper", " attempt-one", "attempt-one ", "attempt_one", "attempt.one", strings.Repeat("a", 64)} {
		if _, err := v2AttemptSlug(bad); err == nil {
			t.Fatalf("malformed attempt id %q accepted", bad)
		}
	}
	for _, bad := range []string{" DB_{{attempt}}", "db_{{attempt}} ", "DB_{{attempt}}", "db-x", "static_db", strings.Repeat("a", 64)} {
		if _, err := v2AttemptBoundIdentifier(bad, "", "esf_attempt_", slugOne); err == nil {
			t.Fatalf("malformed or unbound explicit identifier %q accepted", bad)
		}
	}
	exactPrefix := "p_" + strings.Repeat("x", 63-len(slugOne)-2)
	exact, err := v2AttemptBoundIdentifier(exactPrefix+"{{attempt}}", "", "esf_attempt_", slugOne)
	if err != nil || len(exact) != 63 || !strings.HasSuffix(exact, slugOne) {
		t.Fatalf("63-character attempt template = %q len=%d err=%v", exact, len(exact), err)
	}
	if _, err := v2AttemptBoundIdentifier(exactPrefix+"x{{attempt}}", "", "esf_attempt_", slugOne); err == nil {
		t.Fatal("64-character attempt template accepted")
	}
	longPrefix := strings.Repeat("p", 59) + "_"
	first, err := v2AttemptBoundIdentifier("", longPrefix, "esf_attempt_", slugOne)
	if err != nil {
		t.Fatal(err)
	}
	second, err := v2AttemptBoundIdentifier("", longPrefix, "esf_attempt_", slugTwo)
	if err != nil {
		t.Fatal(err)
	}
	if first == second || len(first) > 63 || len(second) > 63 || !strings.HasSuffix(first, slugOne) || !strings.HasSuffix(second, slugTwo) {
		t.Fatalf("long shared prefix identifiers = %q, %q", first, second)
	}
	for _, template := range []string{"shared_" + strings.Repeat("t", 30) + "_{{attempt}}", "template_" + strings.Repeat("q", 35) + "_{{attempt}}"} {
		a, err := v2AttemptBoundIdentifier(template, "", "esf_attempt_", slugOne)
		if err != nil {
			t.Fatal(err)
		}
		b, err := v2AttemptBoundIdentifier(template, "", "esf_attempt_", slugTwo)
		if err != nil {
			t.Fatal(err)
		}
		if a == b || len(a) > 63 || len(b) > 63 || !strings.HasSuffix(a, slugOne) || !strings.HasSuffix(b, slugTwo) {
			t.Fatalf("shared template identifiers = %q, %q", a, b)
		}
	}
	if _, err := v2AttemptBoundIdentifier(longPrefix+"{{attempt}}", "", "esf_attempt_", slugOne); err == nil {
		t.Fatal("over-long shared explicit template accepted instead of failing closed")
	}
	// An exact attempt ID must contain the complete attempt slug.
	if _, err := v2AttemptBoundIdentifier("db_fixed", "", "esf_attempt_", slugOne); err == nil {
		t.Fatal("explicit identifier without the attempt slug accepted")
	}
}

func TestV2AttemptCredentialIsAttemptBoundAndGenericCredentialsIgnored(t *testing.T) {
	build := func(raw string) (V2AttemptEnvironmentView, []byte, error) {
		files := []V2EnvironmentManifestFile{{GuestPath: V2EnvironmentManifestPath, Digest: digestOfBytes([]byte(raw)), Data: []byte(raw)}}
		view, viewRaw, err := v2BuildAttemptEnvironmentView(
			V2Attempt{Order: "v2-order-cred", ID: "attempt-one", Task: "task-1"},
			files, OrderV2ProfileAttemptEnvironment{DatabasePrefix: "db_", SchemaPrefix: "schema_", UsernamePrefix: "user_"}, time.Now().UTC(),
		)
		return view, viewRaw, err
	}
	view, raw, err := build(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432","password":"db-{{attempt}}"},"credentials":{"password":"shadow-secret","secret":"shadow-secret","username":"shadow-user","attempt_password":"shadow-attempt"},"ca_pem":"lab-ca"}`)
	if err != nil || view.Database == nil {
		t.Fatalf("credential scoped view: %+v %v", view.Database, err)
	}
	if view.Database.Password != "db-attempt_one" || strings.Contains(string(raw), "shadow-") {
		t.Fatalf("generic credentials influenced attempt view: %+v %s", view.Database, raw)
	}
	view, raw, err = build(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432"},"credentials":{"password":"shadow-secret","secret":"shadow-secret"},"ca_pem":"lab-ca"}`)
	if err != nil || view.Database == nil || view.Database.Password != "" || strings.Contains(string(raw), "shadow-") {
		t.Fatalf("generic credentials supplied a DB password: %+v %s err=%v", view.Database, raw, err)
	}
	for name, manifest := range map[string]string{
		"attempt_credentials":         `{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432"},"attempt_credentials":{"password":"ac-{{attempt}}"},"ca_pem":"lab-ca"}`,
		"top-level attempt_password":  `{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432"},"attempt_password":"ap-{{attempt}}","ca_pem":"lab-ca"}`,
		"top-level database_password": `{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432"},"database_password":"dp-{{attempt}}","ca_pem":"lab-ca"}`,
	} {
		view, _, err := build(manifest)
		if err != nil || view.Database == nil || !strings.Contains(view.Database.Password, "attempt_one") {
			t.Fatalf("%s password view = %+v %v", name, view.Database, err)
		}
	}
	if _, _, err := build(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432","password":"shared-static"},"ca_pem":"lab-ca"}`); err == nil || !strings.Contains(err.Error(), "not bound") {
		t.Fatalf("static database password accepted: %v", err)
	}
}

func TestV2SyncTrialInstallAcceptsProfileTemplateDifferentFromRuntime(t *testing.T) {
	desk := &V2Desk{policy: OrderPolicy{Runtime: OrderRuntime{Template: "policy-runtime-template"}}}
	guest, err := sandbox.NewFake().Create(t.Context(), sandbox.Spec{Template: "profile-trial-template"})
	if err != nil {
		t.Fatal(err)
	}
	pkg, instructions := []byte("candidate package"), []byte("trial instructions")
	plan := &orderV2TrialPlan{
		packageBytes: pkg, instructions: instructions,
		candidate: evidence.OrderV2Candidate{
			PackageDigest: digestOfBytes(pkg), TrialInstructions: digestOfBytes(instructions),
		},
		guestSpec: sandbox.Spec{Template: "profile-trial-template"},
	}
	if err := desk.installOrderV2Trial(t.Context(), guest, plan); err != nil {
		t.Fatalf("profile trial template rejected against policy runtime template: %v", err)
	}
	wrong := *plan
	wrong.guestSpec.Template = "other-template"
	if err := desk.installOrderV2Trial(t.Context(), guest, &wrong); err == nil {
		t.Fatal("trial guest from an unplanned template accepted")
	}
}

type v2FailingDestroyProvider struct{ *sandbox.Fake }

func (p v2FailingDestroyProvider) Destroy(context.Context, string) error {
	return errors.New("fake attempt destroy failed")
}

func TestV2AttemptReleaseJoinsCleanupError(t *testing.T) {
	fake := sandbox.NewFake()
	guest, err := fake.Create(t.Context(), sandbox.Spec{Template: "attempt-template"})
	if err != nil {
		t.Fatal(err)
	}
	host := &v2AttemptHost{
		deps:  V2AttemptHostDeps{Provider: v2FailingDestroyProvider{Fake: fake}},
		guest: guest,
	}
	err = host.releaseWithError(t.Context(), errors.New("attempt environment write failed"))
	if err == nil || !strings.Contains(err.Error(), "attempt environment write failed") ||
		!strings.Contains(err.Error(), "cleanup") && !errors.Is(err, errV2AttemptCleanupUnconfirmed) {
		t.Fatalf("attempt release error = %v", err)
	}
}

func TestV2PlanningGuestReceivesSignedStageGrant(t *testing.T) {
	f := v2ProfileDesk(t)
	obs := f.preparePlanning(t, 17, 0)
	v2BindProfileCutover(t, f, obs.key, 0)
	seen := 0
	program := func(req V2PlanningProgramRequest, guest *v2PlanTestGuest) (any, error) {
		seen++
		if req.GrantPath != V2PlanningGrantPath || !evidenceDigestShapePattern.MatchString(req.GrantDigest) {
			return nil, errors.New("planning request did not name its signed grant")
		}
		guest.mu.Lock()
		raw := bytes.Clone(guest.files[V2PlanningGrantPath])
		guest.mu.Unlock()
		if len(raw) == 0 || digestOfBytes(raw) != req.GrantDigest {
			return nil, errors.New("planning guest did not retain the exact signed grant")
		}
		var grant V2PlanningGrant
		if err := decodeOrder(raw, &grant); err != nil {
			return nil, err
		}
		requestDigest := ""
		switch req.Mode {
		case v2PlanningProgramModeDiscover:
			requestDigest = req.Input.InputDigest
		case v2PlanningProgramModeDraft:
			requestDigest = req.Discovery.Digest
		case v2PlanningProgramModePropose:
			requestDigest = digestOf(req.Context)
		}
		if err := VerifyV2PlanningGrant(grant, f.desk.journal.pub, f.desk.Project(), req.Order, req.Mode, requestDigest, grant.IssuedAt); err != nil {
			return nil, err
		}
		// A grant for one stage never authorizes another stage.
		if VerifyV2PlanningGrant(grant, f.desk.journal.pub, f.desk.Project(), req.Order, "feedback", requestDigest, grant.IssuedAt) == nil {
			return nil, errors.New("cross-stage planning grant accepted")
		}
		return v2TestProgram(req, guest)
	}
	_, guarded := newV2PlanTestProvider(t, f.profile, program)
	planner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
	if err != nil {
		t.Fatal(err)
	}
	order := f.createOrderRequest(t, "request-grant")
	if _, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{
		Authority: f.access, RouteScope: true, At: f.clock,
	}); err != nil {
		t.Fatalf("planning with signed stage grants: %v", err)
	}
	if seen != 3 {
		t.Fatalf("planning program ran %d times, want discover/draft/propose", seen)
	}
}

func TestV2VerificationEnvironmentPinsRejectMismatchAndAcceptLegacyEmpty(t *testing.T) {
	envBytes := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432"},"ca_pem":"lab-ca"}`)
	digest := digestOfBytes(envBytes)
	profile := v2ProfileDocument(t, filepath.Join(t.TempDir(), "trial.md"), map[string]string{"api": strings.Repeat("a", 40)})
	profile.Environment.Manifest = OrderV2ProgramPin{Path: filepath.Join(t.TempDir(), "environment.json"), Digest: digest}
	pins, err := profile.environmentPins()
	if err != nil || len(pins) != 1 || pins[0].Digest != digest || pins[0].Path != V2EnvironmentManifestPath {
		t.Fatalf("profile environment pins = %+v %v", pins, err)
	}
	matching := []V2EnvironmentManifestFile{{GuestPath: V2EnvironmentManifestPath, Digest: digest, Data: envBytes}}
	if err := v2VerifyEnvironmentPins(matching, pins); err != nil {
		t.Fatalf("matching environment manifest refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		got  []V2EnvironmentManifestFile
	}{
		{"missing manifest", nil},
		{"extra manifest", append(slices.Clone(matching), V2EnvironmentManifestFile{GuestPath: v2EnvironmentManifestDir + "/extra.json", Name: "extra", Digest: digestOfBytes([]byte("extra")), Data: []byte("extra")})},
		{"mismatched digest", []V2EnvironmentManifestFile{{GuestPath: V2EnvironmentManifestPath, Digest: digestOfBytes([]byte("other")), Data: []byte("other")}}},
		{"mismatched path", []V2EnvironmentManifestFile{{GuestPath: v2EnvironmentManifestDir + "/other.json", Name: "other", Digest: digest, Data: envBytes}}},
		{"mismatched name", []V2EnvironmentManifestFile{{Name: "other", GuestPath: V2EnvironmentManifestPath, Digest: digest, Data: envBytes}}},
		{"tampered bytes", []V2EnvironmentManifestFile{{GuestPath: V2EnvironmentManifestPath, Digest: digest, Data: append(bytes.Clone(envBytes), ' ')}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := v2VerifyEnvironmentPins(tc.got, pins); err == nil {
				t.Fatalf("mismatched environment manifest %s accepted", tc.name)
			}
		})
	}
	// Legacy profile with no environment pins accepts an empty input and refuses
	// any unexpected manifest.
	legacy := v2ProfileDocument(t, filepath.Join(t.TempDir(), "trial.md"), map[string]string{"api": strings.Repeat("a", 40)})
	legacyPins, err := legacy.environmentPins()
	if err != nil || len(legacyPins) != 0 {
		t.Fatalf("legacy environment pins = %+v %v", legacyPins, err)
	}
	if err := v2VerifyEnvironmentPins(nil, legacyPins); err != nil {
		t.Fatalf("legacy empty environment input refused: %v", err)
	}
	if err := v2VerifyEnvironmentPins(matching, legacyPins); err == nil {
		t.Fatal("unexpected environment manifest accepted for a legacy profile")
	}
}
