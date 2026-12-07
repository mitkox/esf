package factory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mitkox/esf/internal/forge"
)

// The publication-commit tests exercise the real host-side git flow against a
// local bare repository: fetch the captured baseline, apply the captured
// patch, prove the regenerated diff, create the deterministic commit and push
// the review branch. A wrapped runner observes argv and the child environment
// so the credential-separation contract is proven, not assumed.

type recordingGitRunner struct {
	mu   sync.Mutex
	args [][]string
	envs [][]string
}

func (r *recordingGitRunner) wrap(delegate gitCommandRunner) gitCommandRunner {
	return func(ctx context.Context, dir string, env []string, stdin []byte, args ...string) (gitResult, error) {
		r.mu.Lock()
		r.args = append(r.args, append([]string(nil), args...))
		r.envs = append(r.envs, append([]string(nil), env...))
		r.mu.Unlock()
		return delegate(ctx, dir, env, stdin, args...)
	}
}

// runPublicationGit runs one host git command for test fixture setup.
func runPublicationGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = dir
	command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return strings.TrimSpace(string(output))
}

// publicationTestRepository creates a bare provider repository with one base
// commit and returns its path and base commit sha.
func publicationTestRepository(t *testing.T) (barePath, baseSHA string) {
	return publicationTestRepositoryWithContent(t, "package service\n\nconst Version = \"old\"\n")
}

// publicationTestRepositoryWithContent creates the same fixture with a
// distinct base file so a patch for another tree cannot apply.
func publicationTestRepositoryWithContent(t *testing.T, content string) (barePath, baseSHA string) {
	t.Helper()
	root := t.TempDir()
	workPath := filepath.Join(root, "seed")
	barePath = filepath.Join(root, "provider.git")
	if err := os.MkdirAll(workPath, 0o700); err != nil {
		t.Fatal(err)
	}
	runPublicationGit(t, root, "init", "-q", "--bare", barePath)
	runPublicationGit(t, workPath, "init", "-q")
	runPublicationGit(t, workPath, "config", "user.name", "Seed")
	runPublicationGit(t, workPath, "config", "user.email", "seed@localhost")
	runPublicationGit(t, workPath, "config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(workPath, "service.go"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	runPublicationGit(t, workPath, "add", "-A")
	runPublicationGit(t, workPath, "commit", "-q", "-m", "base")
	runPublicationGit(t, workPath, "branch", "-M", "main")
	baseSHA = runPublicationGit(t, workPath, "rev-parse", "HEAD")
	runPublicationGit(t, workPath, "remote", "add", "origin", barePath)
	runPublicationGit(t, workPath, "push", "-q", "origin", "main")
	return barePath, baseSHA
}

// capturePublicationPatch produces the captured change exactly as the sandbox
// capture does and returns the patch bytes and their digest.
func capturePublicationPatch(t *testing.T, barePath, baseSHA string) ([]byte, string) {
	t.Helper()
	workPath := filepath.Join(t.TempDir(), "capture")
	runPublicationGit(t, filepath.Dir(workPath), "clone", "-q", barePath, workPath)
	runPublicationGit(t, workPath, "config", "user.name", "Agent")
	runPublicationGit(t, workPath, "config", "user.email", "agent@localhost")
	runPublicationGit(t, workPath, "config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(workPath, "service.go"), []byte("package service\n\nconst Version = \"new\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runPublicationGit(t, workPath, "add", "-A")
	command := exec.Command("git", "diff", "--cached", "--no-color", "--no-ext-diff", "--binary", baseSHA)
	command.Dir = workPath
	command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	exact, err := command.Output()
	if err != nil {
		t.Fatalf("capture patch: %v", err)
	}
	if len(exact) == 0 {
		t.Fatal("the captured patch is empty")
	}
	return exact, digestOfBytes(exact)
}

func writePublicationToken(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "forge-write.token")
	if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPublicationCommitAppliesAndPushesTheCapturedPatch(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	patch, patchDigest := capturePublicationPatch(t, barePath, baseSHA)
	const token = "ghp_publicationcredential0123456789abcdef"
	tokenPath := writePublicationToken(t, token)

	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{TokenFile: tokenPath})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	recorder := &recordingGitRunner{}
	committer.run = recorder.wrap(committer.run)

	request := PublicationCommitRequest{
		ChangeID:       "change-publish",
		RunID:          "run-publish",
		CloneURL:       barePath,
		BaseRevision:   baseSHA,
		Revision:       "main",
		BaseBranch:     "main",
		CapturedHead:   baseSHA,
		ArtifactDigest: patchDigest,
		Patch:          patch,
	}
	result, err := committer.PublishChangeCommit(context.Background(), request)
	if err != nil {
		t.Fatalf("PublishChangeCommit: %v", err)
	}
	if result.HeadSHA == "" || result.HeadSHA == baseSHA {
		t.Fatalf("published head = %q", result.HeadSHA)
	}
	if result.BaseSHA != baseSHA {
		t.Fatalf("published base = %q, want %q", result.BaseSHA, baseSHA)
	}
	if result.TreeDigest != patchDigest {
		t.Fatalf("published tree digest = %q, want %q", result.TreeDigest, patchDigest)
	}
	expectedBranch, err := forge.ReviewBranchName(request.ChangeID, result.HeadSHA)
	if err != nil {
		t.Fatalf("ReviewBranchName: %v", err)
	}
	if result.Branch != expectedBranch {
		t.Fatalf("published branch = %q, want %q", result.Branch, expectedBranch)
	}
	remoteHead := runPublicationGit(t, barePath, "rev-parse", "refs/heads/"+expectedBranch)
	if remoteHead != result.HeadSHA {
		t.Fatalf("provider branch head = %q, want %q", remoteHead, result.HeadSHA)
	}
	// The provider commit carries the fixed factory identity and the derived
	// deterministic message.
	author := runPublicationGit(t, barePath, "log", "-1", "--format=%an <%ae>", result.HeadSHA)
	if author != publicationCommitName+" <"+publicationCommitEmail+">" {
		t.Fatalf("publication author = %q", author)
	}
	message := runPublicationGit(t, barePath, "log", "-1", "--format=%B", result.HeadSHA)
	if !strings.Contains(message, "ESF change "+request.ChangeID) || !strings.Contains(message, "Artifact-Digest: "+patchDigest) {
		t.Fatalf("publication message does not derive from the change and artifact: %q", message)
	}
	// The published commit applies the captured change, not the sandbox head.
	content := runPublicationGit(t, barePath, "show", result.HeadSHA+":service.go")
	if !strings.Contains(content, `Version = "new"`) {
		t.Fatalf("published tree does not carry the change: %q", content)
	}

	// The credential never appears in an argv element; it reaches the git
	// child only through its environment.
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	for call, args := range recorder.args {
		for _, arg := range args {
			if strings.Contains(arg, token) {
				t.Fatalf("forge-write credential appeared in argv of %v", args)
			}
		}
		tokenInEnv := false
		for _, entry := range recorder.envs[call] {
			if strings.Contains(entry, token) {
				if !strings.HasPrefix(entry, "ESF_FORGE_WRITE_TOKEN=") {
					t.Fatalf("forge-write credential appeared in a non-askpass environment entry")
				}
				tokenInEnv = true
			}
		}
		if !tokenInEnv {
			t.Fatalf("git command did not receive the credential through the askpass environment")
		}
	}
}

func TestPublicationCommitIsDeterministicAcrossWorkspaces(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	patch, patchDigest := capturePublicationPatch(t, barePath, baseSHA)
	request := PublicationCommitRequest{
		ChangeID:       "change-deterministic",
		RunID:          "run-deterministic",
		CloneURL:       barePath,
		BaseRevision:   baseSHA,
		Revision:       "main",
		BaseBranch:     "main",
		ArtifactDigest: patchDigest,
		Patch:          patch,
	}
	var heads []string
	for attempt := 0; attempt < 2; attempt++ {
		committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
		if err != nil {
			t.Fatalf("NewGitPublicationCommitter: %v", err)
		}
		result, err := committer.PublishChangeCommit(context.Background(), request)
		if err != nil {
			t.Fatalf("publication attempt %d: %v", attempt, err)
		}
		heads = append(heads, result.HeadSHA)
	}
	if heads[0] != heads[1] {
		t.Fatalf("publication was not deterministic: %q then %q", heads[0], heads[1])
	}
	commitTime := publicationCommitTime(patchDigest)
	got := runPublicationGit(t, barePath, "log", "-1", "--format=%at", heads[0])
	if got != strconv.FormatInt(commitTime.Unix(), 10) {
		t.Fatalf("publication commit time = %q, want %d", got, commitTime.Unix())
	}
}

func TestPublicationCommitRefusesADifferentTree(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	patch, _ := capturePublicationPatch(t, barePath, baseSHA)
	// Remove the diff's index line: the patch still applies, but the
	// regenerated diff (which always carries the index line) is no longer the
	// captured artifact. The tree check must fail closed even though the patch
	// itself was accepted.
	stripped := []byte(removeIndexLine(string(patch)))
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	request := PublicationCommitRequest{
		ChangeID: "change-tamper", RunID: "run-tamper", CloneURL: barePath,
		BaseRevision: baseSHA, BaseBranch: "main",
		ArtifactDigest: digestOfBytes(stripped), Patch: stripped,
	}
	_, err = committer.PublishChangeCommit(context.Background(), request)
	if err == nil {
		t.Fatal("a publication whose tree does not match the artifact was accepted")
	}
	if !strings.Contains(err.Error(), "not the captured artifact") {
		t.Fatalf("mismatch error does not name the artifact check: %v", err)
	}
	branches := runPublicationGit(t, barePath, "for-each-ref", "--format=%(refname:short)", "refs/heads")
	if branches != "main" {
		t.Fatalf("a mismatched publication pushed a branch: %q", branches)
	}
}

func TestPublicationCommitRefusesAPatchThatDoesNotApply(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	patch, patchDigest := capturePublicationPatch(t, barePath, baseSHA)
	_, otherBase := publicationTestRepositoryWithContent(t, "package other\n\nconst Version = \"unrelated\"\n")
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	request := PublicationCommitRequest{
		ChangeID: "change-no-apply", RunID: "run-no-apply", CloneURL: barePath,
		BaseRevision: otherBase, BaseBranch: "main", ArtifactDigest: patchDigest, Patch: patch,
	}
	_, err = committer.PublishChangeCommit(context.Background(), request)
	if err == nil {
		t.Fatal("a patch for another base was applied")
	}
	_ = baseSHA
}

// removeIndexLine drops the git diff index line so applying the patch still
// works while regenerating the diff produces different bytes.
func removeIndexLine(patch string) string {
	lines := strings.SplitAfter(patch, "\n")
	filtered := lines[:0]
	for _, line := range lines {
		if strings.HasPrefix(line, "index ") {
			continue
		}
		filtered = append(filtered, line)
	}
	return strings.Join(filtered, "")
}

func TestPublicationCommitNeverLeaksTheWriteCredential(t *testing.T) {
	const token = "ghp_publicationleak0123456789abcdefghij"
	tokenPath := writePublicationToken(t, token)
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{TokenFile: tokenPath})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	// The remote does not exist: the failure diagnostic is the leak surface.
	missing := filepath.Join(t.TempDir(), "missing-provider.git")
	request := PublicationCommitRequest{
		ChangeID: "change-leak", RunID: "run-leak", CloneURL: missing,
		BaseRevision: strings.Repeat("a", 40), BaseBranch: "main",
		ArtifactDigest: digestOfBytes([]byte("x")), Patch: []byte("x"),
	}
	_, err = committer.PublishChangeCommit(context.Background(), request)
	if err == nil {
		t.Fatal("publication to a missing remote reported success")
	}
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), token[4:20]) {
		t.Fatalf("publication error leaked the forge-write credential: %v", err)
	}
}

func TestPublicationCommitRequestValidation(t *testing.T) {
	valid := PublicationCommitRequest{
		ChangeID: "change-1", RunID: "run-1", CloneURL: "https://github.com/acme/service",
		BaseRevision: strings.Repeat("a", 40), ArtifactDigest: digestOfBytes([]byte("diff")), Patch: []byte("diff"),
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("a valid request was refused: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*PublicationCommitRequest)
	}{
		{"no change", func(r *PublicationCommitRequest) { r.ChangeID = "" }},
		{"no run", func(r *PublicationCommitRequest) { r.RunID = "" }},
		{"no remote", func(r *PublicationCommitRequest) { r.CloneURL = "" }},
		{"credential in url", func(r *PublicationCommitRequest) { r.CloneURL = "https://user:token@github.com/acme/service" }},
		{"no base", func(r *PublicationCommitRequest) { r.BaseRevision = ""; r.Revision = "" }},
		{"bad digest", func(r *PublicationCommitRequest) { r.ArtifactDigest = "sha256:zz" }},
		{"empty patch", func(r *PublicationCommitRequest) { r.Patch = nil }},
		{"path escape", func(r *PublicationCommitRequest) { r.ChangeID = "../escape" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := valid
			tc.mutate(&request)
			if err := request.Validate(); err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
		})
	}
}
