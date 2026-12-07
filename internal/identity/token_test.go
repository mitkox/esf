package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetic credentials. They are deliberately low-entropy fixtures and are
// never real credentials.
const (
	testOperatorToken = "operator-fixture-token-0123456789abcdef" // gitleaks:allow
	testPipelineToken = "pipeline-fixture-token-0123456789abcdef" // gitleaks:allow
	testReadOnlyToken = "readonly-fixture-token-0123456789abcdef" // gitleaks:allow
)

func writeIdentityTokenFile(t *testing.T, dir, name, value string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	return path
}

func identityFixture(t *testing.T) []CredentialFile {
	t.Helper()
	dir := t.TempDir()
	return []CredentialFile{
		{Role: RoleOperator, Path: writeIdentityTokenFile(t, dir, "operator.token", testOperatorToken)},
		{Role: RolePipeline, Path: writeIdentityTokenFile(t, dir, "pipeline.token", testPipelineToken)},
		{Role: RoleReadOnly, Path: writeIdentityTokenFile(t, dir, "read-only.token", testReadOnlyToken)},
	}
}

func TestIdentityAuthorizationMatrix(t *testing.T) {
	t.Parallel()

	allActions := []Action{
		ActionApprove, ActionSubmit, ActionRead, ActionReadOwn,
		ActionMerge, ActionDeploy, ActionRollback, ActionCancel,
		ActionReopen, ActionSupersede, ActionReconcile,
		ActionLifecycleApprove,
	}
	expected := map[Role]map[Action]bool{
		RoleOperator: {
			ActionApprove: true, ActionSubmit: true, ActionRead: true,
			ActionMerge: true, ActionDeploy: true, ActionRollback: true,
			ActionCancel: true, ActionReopen: true, ActionSupersede: true,
			ActionReconcile: true,
		},
		// A pipeline may submit and may read its own work, but it can never
		// read another principal's work through this grant.
		RolePipeline: {ActionSubmit: true, ActionReadOwn: true},
		RoleReadOnly: {ActionRead: true},
	}
	for _, role := range Roles() {
		for _, action := range allActions {
			if got, want := Allowed(role, action), expected[role][action]; got != want {
				t.Errorf("Allowed(%s, %s) = %v, want %v", role, action, got, want)
			}
		}
	}
	if Allowed(Role("admin"), ActionMerge) {
		t.Fatal("an unknown role was authorized")
	}
	if Allowed(RoleOperator, Action("launch-missiles")) {
		t.Fatal("an unknown action was authorized")
	}
}

func TestIdentityDirectRunApproveIsOperatorOnly(t *testing.T) {
	t.Parallel()
	if !Allowed(RoleOperator, ActionApprove) {
		t.Fatal("the operator role must be able to answer the direct-run review gate")
	}
	if Allowed(RolePipeline, ActionApprove) {
		t.Fatal("a pipeline token must not answer a review gate")
	}
	if Allowed(RoleReadOnly, ActionApprove) {
		t.Fatal("a read-only token must not answer a review gate")
	}
}

func TestIdentityNoServiceActorCanSatisfyAHumanApproval(t *testing.T) {
	t.Parallel()
	for _, role := range Roles() {
		actor := ServiceActor(role)
		if actor.HumanApprovalEligible() {
			t.Fatalf("service role %s was treated as a human approval", role)
		}
		if actor.Source != SourceService || !actor.Verified {
			t.Fatalf("service actor %+v is not attributed to the service source", actor)
		}
	}
	for _, tc := range []struct {
		name  string
		actor Actor
		want  bool
	}{
		{"verified forge identity", Actor{ID: "alice@example.org", Source: SourceForge, Verified: true}, true},
		{"forge identity without an id", Actor{Source: SourceForge, Verified: true}, false},
		{"unverified forge identity", Actor{ID: "forged", Source: SourceForge}, false},
		{"verified CLI identity", Actor{ID: "local-user", Source: SourceCLI, Verified: true}, false},
		{"webhook automation", Actor{ID: "scheduler", Source: SourceWebhook, Verified: true}, false},
		{"system actor", Actor{ID: "system", Source: SourceSystem, Verified: true}, false},
		{"zero actor", Actor{}, false},
	} {
		if got := tc.actor.HumanApprovalEligible(); got != tc.want {
			t.Errorf("%s: HumanApprovalEligible() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestIdentityActorValidationAndRoles(t *testing.T) {
	t.Parallel()

	if err := (Actor{ID: "alice", Source: SourceForge, Verified: true}).Validate(); err != nil {
		t.Fatalf("valid actor rejected: %v", err)
	}
	if err := (Actor{}).Validate(); err == nil {
		t.Fatal("actor without an identifier accepted")
	}
	if err := (Actor{ID: "alice", Source: Source("email")}).Validate(); err == nil {
		t.Fatal("actor with an unknown source accepted")
	}
	for _, source := range []Source{SourceCLI, SourceForge, SourceWebhook, SourceSystem, SourceService} {
		if !source.Valid() {
			t.Errorf("source %q is not valid", source)
		}
	}
	for _, role := range []Role{RoleOperator, RolePipeline, RoleReadOnly} {
		if !role.Valid() {
			t.Errorf("role %q is not valid", role)
		}
		parsed, err := ParseRole(string(role))
		if err != nil || parsed != role {
			t.Fatalf("ParseRole(%q) = %q, %v", role, parsed, err)
		}
	}
	if _, err := ParseRole("admin"); err == nil {
		t.Fatal("unknown role parsed")
	}
	if got := ServiceActor(RolePipeline).ID; got != "service:pipeline" {
		t.Fatalf("service actor id = %q", got)
	}
}

func TestIdentityTokenRoleComesFromConfiguredSlotNotFileContents(t *testing.T) {
	t.Parallel()

	files := identityFixture(t)
	// Give the pipeline slot a token whose contents look like an operator
	// token. The slot must still decide the role; the duplicate-value rule is
	// separate, so the value is unique.
	files[1].Path = writeIdentityTokenFile(t, filepath.Dir(files[1].Path), "pipeline-again.token", "operator-"+strings.Repeat("z", 32))

	credentials, err := LoadCredentials(files)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	principal, ok := credentials.Authenticate("operator-" + strings.Repeat("z", 32))
	if !ok {
		t.Fatal("pipeline token did not authenticate")
	}
	if principal.Role != RolePipeline {
		t.Fatalf("role = %q, want %q: the file contents must never choose the role", principal.Role, RolePipeline)
	}
	if principal.Actor.ID != "service:pipeline" || principal.Actor.Source != SourceService || !principal.Actor.Verified {
		t.Fatalf("actor = %+v, want a verified service actor for the pipeline role", principal.Actor)
	}
}

func TestIdentityAuthenticateResolvesEachRole(t *testing.T) {
	t.Parallel()

	credentials, err := LoadCredentials(identityFixture(t))
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	for role, token := range map[Role]string{
		RoleOperator: testOperatorToken,
		RolePipeline: testPipelineToken,
		RoleReadOnly: testReadOnlyToken,
	} {
		principal, ok := credentials.Authenticate(token)
		if !ok {
			t.Fatalf("role %s did not authenticate", role)
		}
		if principal.Role != role || !principal.Allows(actionForRole(role)) {
			t.Fatalf("role %s resolved to %+v", role, principal)
		}
	}
	for _, presented := range []string{"", "wrong", strings.Repeat("a", 32), testOperatorToken + "x"} {
		if _, ok := credentials.Authenticate(presented); ok {
			t.Fatalf("unusable token authenticated: %q", presented)
		}
	}
	var none *Credentials
	if _, ok := none.Authenticate(testOperatorToken); ok {
		t.Fatal("nil credentials authenticated a token")
	}
}

func actionForRole(role Role) Action {
	if role == RolePipeline {
		return ActionSubmit
	}
	return ActionRead
}

func TestIdentityLoadCredentialsRejectsDuplicateTokenValues(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	files := []CredentialFile{
		{Role: RoleOperator, Path: writeIdentityTokenFile(t, dir, "operator.token", testOperatorToken)},
		{Role: RolePipeline, Path: writeIdentityTokenFile(t, dir, "pipeline.token", testOperatorToken)},
		{Role: RoleReadOnly, Path: writeIdentityTokenFile(t, dir, "read-only.token", testReadOnlyToken)},
	}
	_, err := LoadCredentials(files)
	if err == nil {
		t.Fatal("duplicate token values accepted across roles")
	}
	if !strings.Contains(err.Error(), "duplicates the operator role") {
		t.Fatalf("error does not attribute the duplicate: %v", err)
	}
	if strings.Contains(err.Error(), testOperatorToken) {
		t.Fatalf("error leaked a token value: %v", err)
	}
	statuses := CheckCredentials(files)
	if len(statuses) != 3 || !statuses[0].Valid || statuses[1].Valid || !statuses[2].Valid {
		t.Fatalf("statuses = %+v", statuses)
	}
	if strings.Contains(statuses[1].Problem, testOperatorToken) {
		t.Fatalf("status leaked a token value: %q", statuses[1].Problem)
	}
}

func TestIdentityLoadCredentialsRejectsUnsafeTokenFiles(t *testing.T) {
	t.Parallel()

	validDir := t.TempDir()
	valid := writeIdentityTokenFile(t, validDir, "valid.token", testOperatorToken)

	groupReadable := filepath.Join(validDir, "group-readable.token")
	if err := os.WriteFile(groupReadable, []byte(testPipelineToken), 0o644); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(validDir, "symlink.token")
	if err := os.Symlink(valid, symlink); err != nil {
		t.Fatal(err)
	}
	short := writeIdentityTokenFile(t, validDir, "short.token", "too-short")
	badGrammar := writeIdentityTokenFile(t, validDir, "bad-grammar.token", strings.Repeat("a", 30)+",,")
	missing := filepath.Join(validDir, "missing.token")

	testCases := []struct {
		name   string
		files  []CredentialFile
		expect string
	}{
		{
			name: "relative path",
			files: []CredentialFile{
				{Role: RoleOperator, Path: "operator.token"},
			},
			expect: "must be absolute",
		},
		{
			name: "same path for two roles",
			files: []CredentialFile{
				{Role: RoleOperator, Path: valid},
				{Role: RolePipeline, Path: valid},
			},
			expect: "path duplicates the operator role",
		},
		{
			name: "group readable file",
			files: []CredentialFile{
				{Role: RoleOperator, Path: groupReadable},
			},
			expect: "readable outside its owner",
		},
		{
			name: "symlink",
			files: []CredentialFile{
				{Role: RoleOperator, Path: symlink},
			},
			expect: "regular file",
		},
		{
			name: "short token",
			files: []CredentialFile{
				{Role: RoleOperator, Path: short},
			},
			expect: "at least 32 characters",
		},
		{
			name: "non bearer grammar",
			files: []CredentialFile{
				{Role: RoleOperator, Path: badGrammar},
			},
			expect: "ASCII bearer token alphabet",
		},
		{
			name: "missing file",
			files: []CredentialFile{
				{Role: RoleOperator, Path: missing},
			},
			expect: "no such file",
		},
		{
			name: "unknown role",
			files: []CredentialFile{
				{Role: Role("admin"), Path: valid},
			},
			expect: "unknown role",
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := LoadCredentials(tc.files)
			if err == nil {
				t.Fatalf("%s accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.expect) {
				t.Fatalf("error %q does not mention %q", err, tc.expect)
			}
			for _, value := range []string{testOperatorToken, testPipelineToken, "too-short", strings.Repeat("a", 30)} {
				if strings.Contains(err.Error(), value) {
					t.Fatalf("error leaked token material: %v", err)
				}
			}
		})
	}
}

func TestIdentityLoadTokenFileTrimsOnlySurroundingWhitespace(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "padded.token")
	if err := os.WriteFile(path, []byte("\n\t"+testOperatorToken+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := LoadTokenFile(path)
	if err != nil {
		t.Fatalf("LoadTokenFile: %v", err)
	}
	if token != testOperatorToken {
		t.Fatalf("token = %q", token)
	}

	internalSpace := filepath.Join(dir, "spaced.token")
	if err := os.WriteFile(internalSpace, []byte(testOperatorToken[:16]+" "+testOperatorToken[16:]), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokenFile(internalSpace); err == nil {
		t.Fatal("a token with an embedded space was accepted")
	}
}

func TestIdentityCheckCredentialsReportsDisabledOrIncompleteSlots(t *testing.T) {
	t.Parallel()

	statuses := CheckCredentials(nil)
	if len(statuses) != 0 {
		t.Fatalf("empty credential set reported %d statuses", len(statuses))
	}
	files := identityFixture(t)
	statuses = CheckCredentials(files)
	if len(statuses) != 3 {
		t.Fatalf("statuses = %d, want 3", len(statuses))
	}
	for i, status := range statuses {
		if !status.Valid || status.Problem != "" {
			t.Fatalf("status %d = %+v", i, status)
		}
		if status.Path != files[i].Path {
			t.Fatalf("status %d path = %q, want %q", i, status.Path, files[i].Path)
		}
	}
}
