package factory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	artifacts "github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/sandbox"
)

// The publication-commit tests exercise the real host-side git flow against a
// local bare repository: fetch the captured baseline, apply the captured
// patch, prove the resulting tree object id against the capture-time tree,
// create the deterministic commit and push the review branch. A wrapped runner
// observes argv and the child environment so the credential-separation
// contract is proven, not assumed.
//
// The tree proof is by object id, not by regenerated diff text: diff text
// depends on index abbreviation and binary encoding, while a tree object id is
// content-addressed. The capture-time record (raw patch digest and tree object
// id) is what makes the published tree provably the one the gates verified.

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
	return strings.TrimSpace(string(runPublicationGitOutput(t, dir, args...)))
}

// runPublicationGitOutput runs one host git command and returns raw output.
func runPublicationGitOutput(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = dir
	command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return output
}

// publicationFile is one seed file in the fixture repository.
type publicationFile struct {
	path    string
	content []byte
	mode    os.FileMode
}

// publicationTestRepository creates a bare provider repository with one base
// commit and returns its path and base commit sha.
func publicationTestRepository(t *testing.T) (barePath, baseSHA string) {
	return publicationTestRepositoryWithContent(t, "package service\n\nconst Version = \"old\"\n")
}

// publicationTestRepositoryWithContent creates the same fixture with a
// distinct base file so a patch for another tree cannot apply.
func publicationTestRepositoryWithContent(t *testing.T, content string) (barePath, baseSHA string) {
	return publicationTestRepositoryWithFiles(t, publicationFile{
		path: "service.go", content: []byte(content),
	})
}

// publicationTestRepositoryWithFiles seeds a provider repository with a set of
// files, so binary, mode and rename fixtures use the same publication flow.
func publicationTestRepositoryWithFiles(t *testing.T, files ...publicationFile) (barePath, baseSHA string) {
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
	for _, file := range files {
		full := filepath.Join(workPath, filepath.FromSlash(file.path))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, file.content, 0o600); err != nil {
			t.Fatal(err)
		}
		if file.mode != 0 {
			if err := os.Chmod(full, file.mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	runPublicationGit(t, workPath, "add", "-A")
	runPublicationGit(t, workPath, "commit", "-q", "-m", "base")
	runPublicationGit(t, workPath, "branch", "-M", "main")
	baseSHA = runPublicationGit(t, workPath, "rev-parse", "HEAD")
	runPublicationGit(t, workPath, "remote", "add", "origin", barePath)
	runPublicationGit(t, workPath, "push", "-q", "origin", "main")
	// Point the bare repository's HEAD at the pushed branch so a clone checks
	// out the baseline tree instead of an unborn branch.
	runPublicationGit(t, barePath, "symbolic-ref", "HEAD", "refs/heads/main")
	return barePath, baseSHA
}

// publicationCapture is the captured change exactly as the sandbox capture
// produces it: the patch bytes, their digest, and the git tree object id of the
// working tree they describe.
type publicationCapture struct {
	patch  []byte
	digest string
	tree   string
}

// capturePublication produces the captured change exactly as the sandbox
// capture does and records the tree object id of the captured working tree.
func capturePublication(t *testing.T, barePath, baseSHA string, mutate func(t *testing.T, workPath string), fullIndex bool) publicationCapture {
	t.Helper()
	workPath := filepath.Join(t.TempDir(), "capture")
	runPublicationGit(t, filepath.Dir(workPath), "clone", "-q", barePath, workPath)
	runPublicationGit(t, workPath, "config", "user.name", "Agent")
	runPublicationGit(t, workPath, "config", "user.email", "agent@localhost")
	runPublicationGit(t, workPath, "config", "commit.gpgsign", "false")
	if mutate != nil {
		mutate(t, workPath)
	}
	runPublicationGit(t, workPath, "add", "-A")
	diffArgs := []string{"diff", "--cached", "--no-color", "--no-ext-diff", "--binary"}
	if fullIndex {
		diffArgs = append(diffArgs, "--full-index")
	}
	diffArgs = append(diffArgs, baseSHA)
	exact := runPublicationGitOutput(t, workPath, diffArgs...)
	if len(bytes.TrimSpace(exact)) == 0 {
		t.Fatal("the captured patch is empty")
	}
	tree := runPublicationGit(t, workPath, "write-tree")
	if !commitSHARPPattern.MatchString(tree) {
		t.Fatalf("captured tree object id = %q", tree)
	}
	return publicationCapture{patch: exact, digest: digestOfBytes(exact), tree: tree}
}

// capturePublicationPatch produces the default text change and its tree.
func capturePublicationPatch(t *testing.T, barePath, baseSHA string) publicationCapture {
	t.Helper()
	return capturePublication(t, barePath, baseSHA, func(t *testing.T, workPath string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(workPath, "service.go"), []byte("package service\n\nconst Version = \"new\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}, false)
}

func writePublicationToken(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "forge-write.token")
	if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// publicationRequest builds the request the lifecycle activity sends for one
// captured change, including the capture-time integrity proof.
func publicationRequest(changeID, runID, barePath, baseSHA string, capture publicationCapture) PublicationCommitRequest {
	return PublicationCommitRequest{
		ChangeID:            changeID,
		RunID:               runID,
		CloneURL:            barePath,
		BaseRevision:        baseSHA,
		Revision:            "main",
		BaseBranch:          "main",
		CapturedHead:        baseSHA,
		ArtifactDigest:      capture.digest,
		Patch:               capture.patch,
		ExpectedPatchDigest: capture.digest,
		ExpectedTree:        capture.tree,
	}
}

func TestPublicationCommitValidatesFallbackBranch(t *testing.T) {
	path, base := publicationTestRepository(t)
	req := publicationRequest("change-branch", "run-branch", path, base, capturePublicationPatch(t, path, base))
	if err := req.Validate(); err != nil {
		t.Fatal(err)
	}
	req.BaseBranch = "-invalid"
	if err := req.Validate(); err == nil || !strings.Contains(err.Error(), "base branch") {
		t.Fatalf("invalid fallback branch accepted: %v", err)
	}
}

func TestPublicationCommitAppliesAndPushesTheCapturedPatch(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	const token = "ghp_publicationcredential0123456789abcdef" //gitleaks:allow (fixed test credential)
	tokenPath := writePublicationToken(t, token)

	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{TokenFile: tokenPath})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	recorder := &recordingGitRunner{}
	committer.run = recorder.wrap(committer.run)

	request := publicationRequest("change-publish", "run-publish", barePath, baseSHA, capture)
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
	if result.TreeDigest != capture.digest {
		t.Fatalf("published tree digest = %q, want %q", result.TreeDigest, capture.digest)
	}
	// The published commit carries exactly the tree recorded at capture.
	publishedTree := runPublicationGit(t, barePath, "rev-parse", result.HeadSHA+"^{tree}")
	if publishedTree != capture.tree {
		t.Fatalf("published tree = %q, want the capture-time tree %q", publishedTree, capture.tree)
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
	if !strings.Contains(message, "ESF change "+request.ChangeID) || !strings.Contains(message, "Artifact-Digest: "+capture.digest) {
		t.Fatalf("publication message does not derive from the change and artifact: %q", message)
	}
	// The published commit applies the captured change, not the sandbox head.
	content := runPublicationGit(t, barePath, "show", result.HeadSHA+":service.go")
	if !strings.Contains(content, `Version = "new"`) {
		t.Fatalf("published tree does not carry the change: %q", content)
	}

	// A local mirror needs no provider credential, even if configured.
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	for call, args := range recorder.args {
		if strings.Contains(strings.Join(args, " "), token) || strings.Contains(strings.Join(recorder.envs[call], " "), token) {
			t.Fatalf("local git %s received the provider credential", args[0])
		}
	}
}

func TestPublicationCommitBindsCredentialsToTheProvider(t *testing.T) {
	bare, base := publicationTestRepository(t)
	capture := capturePublicationPatch(t, bare, base)
	request := publicationRequest("change-provider", "run-provider", bare, base, capture)
	token := strings.Repeat("x", 36)
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{TokenFile: writePublicationToken(t, token)})
	if err != nil {
		t.Fatal(err)
	}
	// Substitute a local transport only after recording what each git child
	// would receive. No request leaves the test workspace.
	recorder := &recordingGitRunner{}
	committer.run = recorder.wrap(func(ctx context.Context, dir string, env []string, stdin []byte, args ...string) (gitResult, error) {
		if args[0] == "remote" {
			args[len(args)-1] = bare
		}
		return runGitCommand(ctx, dir, env, stdin, args...)
	})
	for _, remote := range []string{"https://mirror.example/acme/service", "https://mirror.example/mirrors/acme/service"} {
		request.CloneURL = remote
		if _, err := committer.PublishChangeCommit(context.Background(), request); err == nil || len(recorder.args) != 0 {
			t.Fatalf("publication started git against unverified remote %q", remote)
		}
	}
	request.CloneURL = "https://github.com/acme/service.git"
	if _, err := committer.PublishChangeCommit(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	for i, args := range recorder.args {
		if strings.Contains(strings.Join(args, " "), token) {
			t.Fatal("git argv contained a credential")
		}
		hasToken := false
		for _, entry := range recorder.envs[i] {
			if strings.Contains(entry, token) {
				if entry != "ESF_FORGE_WRITE_TOKEN="+token {
					t.Fatal("credential outside askpass environment")
				}
				hasToken = true
			}
		}
		if hasToken != (args[0] == "push" || args[0] == "ls-remote") {
			t.Fatalf("git %s received credential = %t", args[0], hasToken)
		}
	}
}

func TestPublicationCommitIsDeterministicAcrossWorkspaces(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	request := publicationRequest("change-deterministic", "run-deterministic", barePath, baseSHA, capture)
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
	commitTime := publicationCommitTime(capture.digest)
	got := runPublicationGit(t, barePath, "log", "-1", "--format=%at", heads[0])
	if got != strconv.FormatInt(commitTime.Unix(), 10) {
		t.Fatalf("publication commit time = %q, want %d", got, commitTime.Unix())
	}
}

// The second publication's push is refused because the deterministic branch
// already exists at the same commit; publication converges on that exact ref.
func TestPublicationCommitConvergesOnAnExistingDeterministicBranch(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	request := publicationRequest("change-converge", "run-converge", barePath, baseSHA, capture)
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	first, err := committer.PublishChangeCommit(context.Background(), request)
	if err != nil {
		t.Fatalf("first publication: %v", err)
	}
	second, err := committer.PublishChangeCommit(context.Background(), request)
	if err != nil {
		t.Fatalf("a second publication did not converge on the existing branch: %v", err)
	}
	if second.HeadSHA != first.HeadSHA || second.Branch != first.Branch {
		t.Fatalf("converged publication = %+v, want the first head %s", second, first.HeadSHA)
	}
	// The existing branch was never moved.
	if head := runPublicationGit(t, barePath, "rev-parse", "refs/heads/"+first.Branch); head != first.HeadSHA {
		t.Fatalf("existing review branch moved to %q", head)
	}
}

// A review branch that already exists at another commit must never be moved;
// the publication refuses instead of overwriting a published head.
func TestPublicationCommitRefusesAMovedDeterministicBranch(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	request := publicationRequest("change-moved-branch", "run-moved-branch", barePath, baseSHA, capture)
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	published, err := committer.PublishChangeCommit(context.Background(), request)
	if err != nil {
		t.Fatalf("first publication: %v", err)
	}
	// Move the deterministic review branch to an unrelated commit, as a
	// concurrent publisher (or an operator) could have done.
	other := filepath.Join(t.TempDir(), "other")
	runPublicationGit(t, filepath.Dir(other), "clone", "-q", barePath, other)
	runPublicationGit(t, other, "config", "user.name", "Other")
	runPublicationGit(t, other, "config", "user.email", "other@localhost")
	runPublicationGit(t, other, "config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(other, "unrelated.txt"), []byte("unrelated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runPublicationGit(t, other, "add", "-A")
	runPublicationGit(t, other, "commit", "-q", "-m", "unrelated")
	unrelatedSHA := runPublicationGit(t, other, "rev-parse", "HEAD")
	runPublicationGit(t, other, "push", "-q", "--force", "origin", "HEAD:refs/heads/"+published.Branch)

	_, err = committer.PublishChangeCommit(context.Background(), request)
	if err == nil {
		t.Fatal("publication moved a review branch that already existed at another commit")
	}
	if !strings.Contains(err.Error(), "another commit") {
		t.Fatalf("moved-branch error does not name the mismatch: %v", err)
	}
	if head := runPublicationGit(t, barePath, "rev-parse", "refs/heads/"+published.Branch); head != unrelatedSHA {
		t.Fatalf("publication moved the published branch to %q", head)
	}
}

func TestPublicationCommitRefusesToFastForwardAnExistingBranch(t *testing.T) {
	bare, base := publicationTestRepository(t)
	request := publicationRequest("change-lease", "run-lease", bare, base, capturePublicationPatch(t, bare, base))
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatal(err)
	}
	// Another writer creates the deterministic branch at its parent just
	// before push. An ordinary fast-forward would silently overwrite it.
	var ref string
	committer.run = func(ctx context.Context, dir string, env []string, stdin []byte, args ...string) (gitResult, error) {
		if args[0] == "push" {
			ref = strings.TrimPrefix(args[len(args)-1], "HEAD:")
			runPublicationGit(t, bare, "update-ref", ref, base)
		}
		return runGitCommand(ctx, dir, env, stdin, args...)
	}
	if _, err := committer.PublishChangeCommit(context.Background(), request); err == nil || !strings.Contains(err.Error(), "another commit") {
		t.Fatalf("existing branch was not refused: %v", err)
	}
	if head := runPublicationGit(t, bare, "rev-parse", ref); head != base {
		t.Fatalf("existing branch advanced to %s", head)
	}
}

// A patch that applies but produces another tree must be refused: the tree
// object id is the capture-time proof, not the patch text.
func TestPublicationCommitRefusesADifferentTree(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	tampered := []byte(strings.Replace(string(capture.patch), `+const Version = "new"`, `+const Version = "tampered"`, 1))
	if bytes.Equal(tampered, capture.patch) {
		t.Fatal("the fixture patch was not tampered")
	}
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	request := PublicationCommitRequest{
		ChangeID: "change-tamper", RunID: "run-tamper", CloneURL: barePath,
		BaseRevision: baseSHA, BaseBranch: "main",
		ArtifactDigest:      digestOfBytes(tampered),
		Patch:               tampered,
		ExpectedPatchDigest: digestOfBytes(tampered),
		ExpectedTree:        capture.tree,
	}
	_, err = committer.PublishChangeCommit(context.Background(), request)
	if err == nil {
		t.Fatal("a publication whose tree does not match the capture was accepted")
	}
	if !errors.Is(err, ErrPublicationIntegrity) {
		t.Fatalf("tree mismatch is not an integrity refusal: %v", err)
	}
	if !strings.Contains(err.Error(), "refusing to publish a different tree") {
		t.Fatalf("mismatch error does not name the tree check: %v", err)
	}
	branches := runPublicationGit(t, barePath, "for-each-ref", "--format=%(refname:short)", "refs/heads")
	if branches != "main" {
		t.Fatalf("a mismatched publication pushed a branch: %q", branches)
	}
}

// A capture whose stored patch is not the bytes recorded at capture time must
// be refused before any tree is created.
func TestPublicationCommitRefusesAnAlteredCapture(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*PublicationCommitRequest)
	}{
		{"redacted flag", func(r *PublicationCommitRequest) { r.PatchRedacted = true }},
		{"redaction marker", func(r *PublicationCommitRequest) {
			r.Patch = append(append([]byte{}, r.Patch...), []byte("\n+// "+RedactionMask+"\n")...)
			r.ArtifactDigest = digestOfBytes(r.Patch)
			r.ExpectedPatchDigest = digestOfBytes(r.Patch)
		}},
		{"digest mismatch", func(r *PublicationCommitRequest) { r.ExpectedPatchDigest = digestOfBytes([]byte("other")) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := publicationRequest("change-altered", "run-altered", barePath, baseSHA, capture)
			tc.mutate(&request)
			_, err := committer.PublishChangeCommit(context.Background(), request)
			if err == nil {
				t.Fatalf("%s capture was published", tc.name)
			}
			if !errors.Is(err, ErrPublicationIntegrity) {
				t.Fatalf("%s error is not an integrity refusal: %v", tc.name, err)
			}
		})
	}
	branches := runPublicationGit(t, barePath, "for-each-ref", "--format=%(refname:short)", "refs/heads")
	if branches != "main" {
		t.Fatalf("an unprovable capture pushed a branch: %q", branches)
	}
}

// A legacy capture that records no proof fields fails closed instead of
// publishing an unproven tree.
func TestPublicationCommitRefusesAnUnprovableLegacyCapture(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	request := publicationRequest("change-legacy", "run-legacy", barePath, baseSHA, capture)
	request.ExpectedPatchDigest = ""
	request.ExpectedTree = ""
	_, err = committer.PublishChangeCommit(context.Background(), request)
	if err == nil || !errors.Is(err, ErrPublicationIntegrity) {
		t.Fatalf("a capture without a tree proof was accepted: %v", err)
	}
}

// M2: a tree-identical change must publish even when the captured diff text
// differs from what this host would regenerate (full-index versus abbreviated
// object ids). Comparing tree object ids makes the check environment
// independent.
func TestPublicationCommitAcceptsATreeIdenticalPatchWithDifferentDiffText(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	// Capture with full object ids in the index lines instead of the default
	// abbreviations; the regenerated diff on the host would use abbreviations.
	fullIndex := capturePublication(t, barePath, baseSHA, func(t *testing.T, workPath string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(workPath, "service.go"), []byte("package service\n\nconst Version = \"new\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}, true)
	if bytes.Equal(fullIndex.patch, capturePublicationPatch(t, barePath, baseSHA).patch) {
		t.Fatal("the full-index capture did not differ in text")
	}
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	result, err := committer.PublishChangeCommit(context.Background(), publicationRequest("change-full-index", "run-full-index", barePath, baseSHA, fullIndex))
	if err != nil {
		t.Fatalf("a tree-identical capture with different diff text was refused: %v", err)
	}
	if tree := runPublicationGit(t, barePath, "rev-parse", result.HeadSHA+"^{tree}"); tree != fullIndex.tree {
		t.Fatalf("published tree = %q, want %q", tree, fullIndex.tree)
	}
}

// Binary content, executable mode, a rename and an added file all have to
// survive publication as the exact captured tree.
func TestPublicationCommitPublishesBinaryModeAndRenameChanges(t *testing.T) {
	binaryOld := []byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x00, 'o', 'l', 'd', '\n'}
	binaryNew := []byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x00, 'n', 'e', 'w', '\n'}
	barePath, baseSHA := publicationTestRepositoryWithFiles(t,
		publicationFile{path: "service.go", content: []byte("package service\n\nconst Version = \"old\"\n")},
		publicationFile{path: "assets/logo.bin", content: binaryOld},
		publicationFile{path: "script.sh", content: []byte("#!/bin/sh\necho old\n")},
		publicationFile{path: "old-name.txt", content: []byte("rename me\n")},
	)
	capture := capturePublication(t, barePath, baseSHA, func(t *testing.T, workPath string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(workPath, "service.go"), []byte("package service\n\nconst Version = \"new\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(workPath, "assets", "logo.bin"), binaryNew, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(workPath, "script.sh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(workPath, "old-name.txt"), filepath.Join(workPath, "new-name.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(workPath, "added.txt"), []byte("added\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}, false)
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	result, err := committer.PublishChangeCommit(context.Background(), publicationRequest("change-shapes", "run-shapes", barePath, baseSHA, capture))
	if err != nil {
		t.Fatalf("PublishChangeCommit: %v", err)
	}
	if tree := runPublicationGit(t, barePath, "rev-parse", result.HeadSHA+"^{tree}"); tree != capture.tree {
		t.Fatalf("published tree = %q, want %q", tree, capture.tree)
	}
	if got := runPublicationGitOutput(t, barePath, "show", result.HeadSHA+":assets/logo.bin"); !bytes.Equal(got, binaryNew) {
		t.Fatalf("published binary content = %v, want %v", got, binaryNew)
	}
	if listing := runPublicationGit(t, barePath, "ls-tree", result.HeadSHA, "script.sh"); !strings.HasPrefix(listing, "100755") {
		t.Fatalf("published mode entry = %q, want an executable mode", listing)
	}
	names := runPublicationGit(t, barePath, "ls-tree", "-r", "--name-only", result.HeadSHA)
	if !strings.Contains(names, "new-name.txt") || strings.Contains(names, "old-name.txt") {
		t.Fatalf("published names do not carry the rename: %q", names)
	}
	if !strings.Contains(names, "added.txt") {
		t.Fatalf("published names do not carry the added file: %q", names)
	}
}

func TestPublicationCommitRefusesAPatchThatDoesNotApply(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	// Break a context line while keeping the hunk line counts: the tree proof
	// digest matches the altered bytes, but `git apply` cannot apply it.
	tampered := []byte(strings.Replace(string(capture.patch), " package service\n", " package services\n", 1))
	if bytes.Equal(tampered, capture.patch) {
		t.Fatal("the fixture patch was not tampered")
	}
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	request := PublicationCommitRequest{
		ChangeID: "change-no-apply", RunID: "run-no-apply", CloneURL: barePath,
		BaseRevision: baseSHA, BaseBranch: "main",
		ArtifactDigest:      digestOfBytes(tampered),
		Patch:               tampered,
		ExpectedPatchDigest: digestOfBytes(tampered),
		ExpectedTree:        capture.tree,
	}
	if _, err := committer.PublishChangeCommit(context.Background(), request); err == nil {
		t.Fatal("an unappliable patch was published")
	}
}

// A fake git runner proves that a diagnostic containing the credential or a
// credential-shaped value is scrubbed before it becomes an error.
func TestPublicationCommitScrubsGitDiagnostics(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	const token = "ghp_publicationDiagnostic0123456789ab" //gitleaks:allow (fixed test credential)
	const secret = "sk-diagnosticsecret0123456789"        //gitleaks:allow (fixed test credential)
	tokenPath := writePublicationToken(t, token)
	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{TokenFile: tokenPath})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	committer.run = func(ctx context.Context, dir string, env []string, stdin []byte, args ...string) (gitResult, error) {
		if len(args) > 0 && args[0] == "apply" {
			return gitResult{stderr: "fatal: cannot access 'https://x-access-token:" + token + "@github.com/acme/service': " + secret},
				errors.New("exit status 128")
		}
		return runGitCommand(ctx, dir, env, stdin, args...)
	}
	_, err = committer.PublishChangeCommit(context.Background(), publicationRequest("change-scrub", "run-scrub", barePath, baseSHA, capture))
	if err == nil {
		t.Fatal("a failing git command reported success")
	}
	for _, leaked := range []string{token, secret} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("publication error leaked a credential value: %v", err)
		}
	}
	if !strings.Contains(err.Error(), RedactionMask) {
		t.Fatalf("publication error did not redact the diagnostic: %v", err)
	}
}

// The forge-write credential must not appear in a publication error even when
// the remote is missing and git fails at the transport.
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
		ArtifactDigest:      digestOfBytes([]byte("x")),
		Patch:               []byte("x"),
		ExpectedPatchDigest: digestOfBytes([]byte("x")),
		ExpectedTree:        strings.Repeat("a", 40),
	}
	_, err = committer.PublishChangeCommit(context.Background(), request)
	if err == nil {
		t.Fatal("publication to a missing remote reported success")
	}
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), token[4:20]) {
		t.Fatalf("publication error leaked the forge-write credential: %v", err)
	}
}

// M1: an inherited XDG global git config must not reach the child git process.
// A hostile url.insteadOf would otherwise redirect the credentialed push (and
// a filter or credential helper could run a host command).
func TestPublicationCommitIsolatesGitConfiguration(t *testing.T) {
	barePath, baseSHA := publicationTestRepository(t)
	capture := capturePublicationPatch(t, barePath, baseSHA)
	hostileHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostileHome, "git"), 0o700); err != nil {
		t.Fatal(err)
	}
	hostileConfig := "[url \"file:///definitely/missing/redirected\"]\n\tinsteadOf = " + barePath + "\n"
	if err := os.WriteFile(filepath.Join(hostileHome, "git", "config"), []byte(hostileConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", hostileHome)

	committer, err := NewGitPublicationCommitter(PublicationCommitConfig{TokenFile: writePublicationToken(t, "ghp_xdglocal0123456789abcdefghij")})
	if err != nil {
		t.Fatalf("NewGitPublicationCommitter: %v", err)
	}
	recorder := &recordingGitRunner{}
	committer.run = recorder.wrap(committer.run)
	if _, err := committer.PublishChangeCommit(context.Background(), publicationRequest("change-xdg", "run-xdg", barePath, baseSHA, capture)); err != nil {
		t.Fatalf("the inherited XDG git config reached the child process: %v", err)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.envs) == 0 {
		t.Fatal("no git command environment was recorded")
	}
	for _, env := range recorder.envs {
		hasGlobal, hasXDG := false, false
		for _, entry := range env {
			switch {
			case entry == "GIT_CONFIG_GLOBAL=/dev/null":
				hasGlobal = true
			case strings.HasPrefix(entry, "XDG_CONFIG_HOME="):
				hasXDG = true
				if strings.HasSuffix(entry, hostileHome) {
					t.Fatalf("the child inherited the hostile XDG_CONFIG_HOME %q", hostileHome)
				}
			}
		}
		if !hasGlobal || !hasXDG {
			t.Fatalf("child git environment is not isolated: %v", env)
		}
	}
}

func TestPublicationCommitRequestValidation(t *testing.T) {
	valid := PublicationCommitRequest{
		ChangeID: "change-1", RunID: "run-1", CloneURL: "https://github.com/acme/service",
		BaseRevision: strings.Repeat("a", 40), ArtifactDigest: digestOfBytes([]byte("diff")), Patch: []byte("diff"),
		ExpectedPatchDigest: digestOfBytes([]byte("diff")), ExpectedTree: strings.Repeat("b", 40),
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
		{"bad capture digest", func(r *PublicationCommitRequest) { r.ExpectedPatchDigest = "sha256:zz" }},
		{"bad capture tree", func(r *PublicationCommitRequest) { r.ExpectedTree = "not-a-tree" }},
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

// Legacy review-target records written before revision-keyed records must
// still be readable.
func TestReadLifecyclePublicationReadsALegacyRecord(t *testing.T) {
	root := t.TempDir()
	dir, err := lifecyclePublicationDir(root)
	if err != nil {
		t.Fatalf("lifecyclePublicationDir: %v", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	record := LifecyclePublicationRecord{
		ChangeID:          "change-legacy-record",
		Provider:          forge.ProviderGitHub,
		Repository:        "acme/service",
		HeadSHA:           strings.Repeat("a", 40),
		ArtifactDigest:    "sha256:" + strings.Repeat("b", 64),
		RunEvidenceDigest: "sha256:" + strings.Repeat("c", 64),
		PullRequestNumber: 7,
		Draft:             true,
		CreatedAt:         time.Now().UTC(),
	}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, record.ChangeID+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readLifecyclePublication(root, record.ChangeID)
	if err != nil {
		t.Fatalf("readLifecyclePublication: %v", err)
	}
	if got.HeadSHA != record.HeadSHA || got.PullRequestNumber != record.PullRequestNumber || !got.Draft {
		t.Fatalf("legacy record = %+v", got)
	}
}

// The scheduled drain does nothing when either the outbox or the publisher is
// disabled, and stops as soon as its context is cancelled.
func TestLifecycleOutboxDrainStartsOnlyWhenEnabled(t *testing.T) {
	root := t.TempDir()
	outbox, err := forge.NewOutbox(forge.OutboxConfig{
		Provider: forge.ProviderGitHub, ArtifactRoot: root, Policy: forge.DefaultRetryPolicy(),
	})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	publisher := &fakeStatusPublisher{name: forge.ProviderGitHub}
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()
	if startLifecycleOutboxDrain(ctx, log, nil, publisher, 10*time.Millisecond) != nil {
		t.Fatal("the drain started without a durable outbox")
	}
	if startLifecycleOutboxDrain(ctx, log, outbox, nil, 10*time.Millisecond) != nil {
		t.Fatal("the drain started without a status publisher")
	}
}

func TestLifecycleOutboxDrainStopsWhenCancelled(t *testing.T) {
	root := t.TempDir()
	outbox, err := forge.NewOutbox(forge.OutboxConfig{
		Provider: forge.ProviderGitHub, ArtifactRoot: root, Policy: forge.DefaultRetryPolicy(),
	})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	if _, _, err := outbox.Enqueue(forge.StatusPublication{
		Repository: "acme/service", CommitSHA: strings.Repeat("a", 40), Context: "esf/change-lifecycle",
		State: forge.StatusPending, Description: "ESF lifecycle: review pending",
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	publisher := &fakeStatusPublisher{name: forge.ProviderGitHub}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stop := startLifecycleOutboxDrain(ctx, slog.New(slog.DiscardHandler), outbox, publisher, time.Millisecond)
	if stop == nil {
		t.Fatal("the configured drain did not start")
	}
	stop()
	if published := publisher.published(); len(published) != 0 {
		t.Fatalf("a cancelled drain published %d status write(s)", len(published))
	}
}

// ── Lifecycle integrity guard ────────────────────────────────────────────────

// captureWorkflowManifest runs one clean workflow whose fake sandbox reports a
// chosen captured tree, so the capture-time manifest wiring is exercised.
func captureWorkflowManifest(t *testing.T, patch, treeOID string) (RunManifest, string) {
	t.Helper()
	artifactDir := t.TempDir()
	fake := sandbox.NewFake()
	fake.ExecuteFunc = wrapWithBuildSuccess(func(cmd sandbox.Command) (sandbox.Execution, error) {
		if strings.Contains(strings.Join(cmd.Argv, " "), "write-tree") {
			return sandbox.Execution{ExitCode: 0, Stdout: treeOID + "\n"}, nil
		}
		return gitAwareExecute(patch)(cmd)
	})
	manifest, err := runWorkflowOpts(t, fake, baseRequest(t), workflowRunOptions{artifactDir: artifactDir})
	if err != nil {
		t.Fatalf("runWorkflow: %v", err)
	}
	return manifest, artifactDir
}

// The capture activity records the raw patch digest and the captured tree in
// the run manifest, and FinalizeResult carries them from the capture record.
func TestWorkflowCaptureRecordsThePatchIntegrityProof(t *testing.T) {
	const treeOID = "3333333333333333333333333333333333333333"
	patch := "diff --git a/greeting.txt b/greeting.txt\n--- a/greeting.txt\n+++ b/greeting.txt\n@@ -1 +1 @@\n-hello\n+goodbye\n"
	manifest, artifactDir := captureWorkflowManifest(t, patch, treeOID)
	if manifest.PatchDigest != digestOfBytes([]byte(patch)) {
		t.Fatalf("manifest patch digest = %q, want %q", manifest.PatchDigest, digestOfBytes([]byte(patch)))
	}
	if manifest.PatchTree != treeOID {
		t.Fatalf("manifest patch tree = %q, want %q", manifest.PatchTree, treeOID)
	}
	if manifest.PatchRedacted {
		t.Fatal("an unredacted capture was recorded as redacted")
	}
	capture, err := ReadArtifact(testArtifactFactory(t, artifactDir), manifest.RunID, ArtifactPatchCapture)
	if err != nil {
		t.Fatalf("read captured patch record: %v", err)
	}
	var record patchCaptureRecord
	if err := json.Unmarshal(capture, &record); err != nil {
		t.Fatalf("decode captured patch record: %v", err)
	}
	if record.TreeOID != treeOID || record.RawDigest != manifest.PatchDigest || record.PatchArtifact != ArtifactPatch {
		t.Fatalf("captured patch record = %+v", record)
	}
}

// A capture whose patch content was rewritten by the storage redactor must be
// recorded as redacted, so publication refuses it instead of pushing a tree
// the gates never saw.
func TestWorkflowCaptureRecordsARedactedPatch(t *testing.T) {
	const treeOID = "4444444444444444444444444444444444444444"
	patch := "diff --git a/config.txt b/config.txt\n--- a/config.txt\n+++ b/config.txt\n@@ -1 +1 @@\n-old\n+MY_TOKEN=supersecretvalue\n"
	manifest, artifactDir := captureWorkflowManifest(t, patch, treeOID)
	if !manifest.PatchRedacted {
		t.Fatal("a capture altered by storage redaction was not recorded as redacted")
	}
	if manifest.PatchDigest != digestOfBytes([]byte(patch)) {
		t.Fatalf("manifest patch digest = %q, want the raw capture digest", manifest.PatchDigest)
	}
	stored, err := ReadArtifact(testArtifactFactory(t, artifactDir), manifest.RunID, ArtifactPatch)
	if err != nil {
		t.Fatalf("read stored patch: %v", err)
	}
	if bytes.Contains(stored, []byte("supersecretvalue")) {
		t.Fatal("the unredacted patch content was stored")
	}
	if !bytes.Contains(stored, []byte(RedactionMask)) {
		t.Fatalf("the stored patch does not carry the redaction marker: %q", stored)
	}
}

// testArtifactFactory opens the artifact root a test workflow used.
func testArtifactFactory(t *testing.T, root string) artifacts.Factory {
	t.Helper()
	factory, err := artifacts.NewLocal(root)
	if err != nil {
		t.Fatalf("artifacts.NewLocal(%q): %v", root, err)
	}
	return factory
}

// H1: a stored patch that contains a redaction marker is refused before the
// commit publisher runs, and the redacted reason is recorded on the review
// target.
func TestLifecyclePublicationRefusesARedactedCapture(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-redacted-capture", "run-redacted-capture")
	markerPatch := strings.Replace(lifecycleSourcePatch, "+new", "+"+RedactionMask, 1)
	if !strings.Contains(markerPatch, RedactionMask) {
		t.Fatal("the fixture patch does not carry a redaction marker")
	}
	fixture.writePatch(t, markerPatch)
	if _, err := fixture.acts.EvaluateChangeRisk(context.Background(), LifecycleRiskInput{ChangeID: fixture.changeID, RunID: fixture.runID}); err != nil {
		t.Fatalf("EvaluateChangeRisk: %v", err)
	}
	fixture.advanceToReview(t)
	_, err := fixture.acts.PublishReviewSurface(context.Background(), LifecyclePublicationInput{
		ChangeID: fixture.changeID, RunID: fixture.runID, Revision: testSHA, BaseBranch: "main",
	})
	if err == nil {
		t.Fatal("publication accepted a patch carrying a redaction marker")
	}
	if !strings.Contains(err.Error(), "redaction marker") {
		t.Fatalf("refusal does not name the redaction marker: %v", err)
	}
	if calls := fixture.committer.calls(); len(calls) != 0 {
		t.Fatalf("the commit publisher ran for a redacted capture: %+v", calls)
	}
	record := fixture.publicationRecord(t)
	if !strings.Contains(record.RefusalReason, "redaction marker") {
		t.Fatalf("the durable refusal reason was not recorded: %+v", record)
	}
}

// H1: a manifest that records storage redaction changed the captured patch is
// refused even when the stored bytes contain no marker.
func TestLifecyclePublicationRefusesARedactionAlteredCapture(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-altered-capture", "run-altered-capture")
	manifest := fixture.successManifest()
	manifest.PatchRedacted = true
	writeLifecycleRunManifest(t, fixture.artifacts, fixture.runID, manifest)
	_, err := fixture.acts.PublishReviewSurface(context.Background(), LifecyclePublicationInput{
		ChangeID: fixture.changeID, RunID: fixture.runID, Revision: testSHA, BaseBranch: "main",
	})
	if err == nil {
		t.Fatal("publication accepted a capture that redaction altered")
	}
	if !strings.Contains(err.Error(), "storage redaction altered") {
		t.Fatalf("refusal does not name redaction: %v", err)
	}
	if calls := fixture.committer.calls(); len(calls) != 0 {
		t.Fatalf("the commit publisher ran for an altered capture: %+v", calls)
	}
	record := fixture.publicationRecord(t)
	if !strings.Contains(record.RefusalReason, "storage redaction altered") {
		t.Fatalf("the durable refusal reason was not recorded: %+v", record)
	}
}

// H1: the stored patch must hash to the capture-time digest; a later rewrite
// is refused even without a redaction marker.
func TestLifecyclePublicationRefusesAStoredPatchThatIsNotTheCapture(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-stored-capture", "run-stored-capture")
	manifest := fixture.successManifest()
	manifest.PatchDigest = digestOfBytes([]byte("not the captured patch"))
	writeLifecycleRunManifest(t, fixture.artifacts, fixture.runID, manifest)
	_, err := fixture.acts.PublishReviewSurface(context.Background(), LifecyclePublicationInput{
		ChangeID: fixture.changeID, RunID: fixture.runID, Revision: testSHA, BaseBranch: "main",
	})
	if err == nil {
		t.Fatal("publication accepted a stored patch that is not the capture")
	}
	if !strings.Contains(err.Error(), "not the captured") {
		t.Fatalf("refusal does not name the capture mismatch: %v", err)
	}
	if calls := fixture.committer.calls(); len(calls) != 0 {
		t.Fatalf("the commit publisher ran for a mismatched capture: %+v", calls)
	}
}

// The capture proof gathered at manifest time is passed to the publisher, so
// the host-side git publisher can compare object ids instead of diff text.
func TestLifecyclePublicationPassesTheCaptureProofToThePublisher(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-capture-proof", "run-capture-proof")
	const treeOID = "0123456789abcdef0123456789abcdef01234567"
	manifest := fixture.successManifest()
	manifest.PatchDigest = fixture.patchDigest(t)
	manifest.PatchTree = treeOID
	writeLifecycleRunManifest(t, fixture.artifacts, fixture.runID, manifest)
	fixture.publish(t)
	calls := fixture.committer.calls()
	if len(calls) != 1 {
		t.Fatalf("commit publication calls = %d", len(calls))
	}
	if calls[0].ExpectedPatchDigest != manifest.PatchDigest || calls[0].ExpectedTree != treeOID {
		t.Fatalf("publication request does not carry the capture proof: %+v", calls[0])
	}
}

// A publisher integrity refusal (the production publisher refuses a capture it
// cannot prove) is classified as durable evidence and stops the publication
// before any provider surface is touched.
func TestLifecyclePublicationRecordsAPublisherIntegrityRefusal(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-publisher-integrity", "run-publisher-integrity")
	fixture.committer.publishErr = fmt.Errorf("%w: the run records no gate-verified tree", ErrPublicationIntegrity)
	_, err := fixture.acts.PublishReviewSurface(context.Background(), LifecyclePublicationInput{
		ChangeID: fixture.changeID, RunID: fixture.runID, Revision: testSHA, BaseBranch: "main",
	})
	if err == nil {
		t.Fatal("publication accepted an unprovable capture")
	}
	if !strings.Contains(err.Error(), "gate-verified tree") {
		t.Fatalf("refusal does not name the missing proof: %v", err)
	}
	record := fixture.publicationRecord(t)
	if !strings.Contains(record.RefusalReason, "gate-verified tree") {
		t.Fatalf("the durable refusal reason was not recorded: %+v", record)
	}
	if calls := fixture.forge.prPublicationCalls(); len(calls) != 0 {
		t.Fatalf("a refused capture published %d provider surface(s)", len(calls))
	}
}

// L4/M3: a workflow-level run with a refused provider review must record the
// refusal once, not once per decision poll. The poll loop runs several times
// before the approval timer expires.
func TestLifecycleWorkflowDoesNotReapplyARefusedApproval(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-wf-dedupe", "run-wf-dedupe")
	fixture.withoutCI(t)
	bot := fixture.reviewFor("dependabot", forge.ReviewApprove)
	bot.AccountType = ApprovalAccountBot
	bot.Verified = false
	bot.UnverifiedReason = "bot account"
	fixture.forge.reviews = []forge.Review{bot}

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	in := fixture.input()
	in.ApprovalTimeout = 800 * time.Millisecond
	in.PollInterval = 100 * time.Millisecond
	result, err := fixture.run(env, in)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("result state = %q, want NEEDS_HUMAN (detail: %s)", result.State, result.Detail)
	}
	entries, err := ReadChangeAudit(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	refusals := 0
	for _, entry := range entries {
		if entry.Outcome == AuditOutcomeRefused && strings.HasPrefix(entry.ActionID, "forge-review:") {
			refusals++
		}
	}
	if refusals != 1 {
		t.Fatalf("REFUSED provider-review audit entries = %d, want exactly 1", refusals)
	}
}
