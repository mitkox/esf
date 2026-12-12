package factory

// Host-side publication of the captured change.
//
// The sandbox owns implementation and verification, but its clone is
// disposable: the commit named by the run manifest (ResultingSHA) exists only
// inside that clone, and the agent may not have committed at all. A provider
// branch or pull request can only name a commit the provider already has, so
// publication builds the review commit on the host:
//
//  1. fetch the captured baseline revision from the mapped remote,
//  2. apply the captured changes.patch in a temporary workspace,
//  3. prove the resulting tree object id and the stored patch digest are the
//     capture-time facts the deterministic gates verified (any mismatch fails
//     closed), and
//  4. create one deterministic, factory-authored commit, and
//  5. push the deterministic review branch with the forge-write credential.
//
// The forge-write credential is read from its owner-only file and reaches only
// the git child process environment, through an askpass helper. It is never an
// argv element, a clone URL component, a workflow payload, an activity result,
// evidence or an error message.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/forge"
)

const (
	// publicationCommitName and publicationCommitEmail are the fixed identity
	// of a factory-authored publication commit. A deterministic commit keeps a
	// retried publication converged on one head.
	publicationCommitName  = "ESF Factory"
	publicationCommitEmail = "factory@localhost"
	// publicationDefaultTimeout bounds one publication step.
	publicationDefaultTimeout = 2 * time.Minute
	// publicationCommandOutputBytes caps one git command's captured output.
	publicationCommandOutputBytes = 64 << 20
	// publicationGitErrorBytes bounds the diagnostic copied into an error.
	publicationGitErrorBytes = 600
	// publicationCommitEpoch anchors the deterministic commit timestamp.
	publicationCommitEpochUnix = 946684800 // 2000-01-01T00:00:00Z
	// publicationCommitTimeRange spreads deterministic timestamps over 20
	// years so two artifacts do not share a commit time by construction.
	publicationCommitTimeRange = 20 * 365 * 24 * 60 * 60
)

// LifecycleCommitPublisher publishes the run's captured change as a commit the
// provider can see. It is required whenever a forge adapter is configured; a
// lifecycle that cannot publish a real commit fails closed instead of naming a
// sandbox-only head.
type LifecycleCommitPublisher interface {
	PublishChangeCommit(ctx context.Context, request PublicationCommitRequest) (PublicationCommitResult, error)
}

// ErrPublicationIntegrity reports a captured change that cannot be proven to be
// the tree the deterministic gates verified. Publication fails closed instead
// of pushing a tree that only approximates what was approved; the caller
// records the redacted reason and ends the change in NEEDS_HUMAN.
var ErrPublicationIntegrity = errors.New("lifecycle publication: the captured patch cannot be published as the gate-verified tree")

// PublicationCommitRequest is one host-side publication of a captured change.
//
// BaseRevision is the exact revision the captured patch was generated against
// (the run manifest's baseline). Revision is the operator-mapped revision and
// is used as a fetch fallback and recorded as evidence.
type PublicationCommitRequest struct {
	ChangeID     string `json:"change_id"`
	RunID        string `json:"run_id"`
	CloneURL     string `json:"clone_url"`
	BaseRevision string `json:"base_revision,omitempty"`
	Revision     string `json:"revision,omitempty"`
	BaseBranch   string `json:"base_branch,omitempty"`
	// CapturedHead is the sandbox head the manifest recorded. It is evidence
	// only; the published head is the commit this publisher creates.
	CapturedHead   string `json:"captured_head,omitempty"`
	ArtifactDigest string `json:"artifact_digest"`
	// PatchArtifact is the store-relative artifact name, for example
	// changes.patch.
	PatchArtifact string `json:"patch_artifact,omitempty"`
	// Patch is the captured patch content. It is supplied by the activity and
	// never becomes part of workflow history.
	Patch []byte `json:"-"`
	// ExpectedPatchDigest is the sha256 of the patch as the sandbox captured
	// it, before storage redaction. The stored artifact must hash to it; a
	// capture whose stored form was altered cannot be published.
	ExpectedPatchDigest string `json:"expected_patch_digest"`
	// ExpectedTree is the git tree object id recorded at capture. The tree the
	// applied patch produces must be this object; comparing object ids proves
	// tree identity independently of diff text formatting.
	ExpectedTree string `json:"expected_tree"`
	// PatchRedacted reports that storage redaction changed the captured patch.
	// Such a capture can never be proven identical to what the gates verified.
	PatchRedacted bool `json:"patch_redacted,omitempty"`
}

// Validate rejects a publication request that cannot produce one deterministic
// commit.
func (r PublicationCommitRequest) Validate() error {
	var problems []string
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		problems = append(problems, strings.TrimPrefix(err.Error(), "lifecycle action: "))
	}
	if err := validateLifecyclePathSegment("run id", r.RunID); err != nil {
		problems = append(problems, strings.TrimPrefix(err.Error(), "lifecycle action: "))
	}
	if err := validatePublicationCloneURL(r.CloneURL); err != nil {
		problems = append(problems, err.Error())
	}
	base := firstNonEmptyTrimmed(r.BaseRevision, r.Revision)
	if base == "" {
		problems = append(problems, "a base revision or mapped revision is required")
	}
	for field, value := range map[string]string{"base revision": r.BaseRevision, "revision": r.Revision, "base branch": r.BaseBranch} {
		if value != "" {
			if _, err := forge.ValidateSelectorValue(field, value); err != nil {
				problems = append(problems, err.Error())
			}
		}
	}
	if _, err := forge.ValidateSelectorValue("patch artifact", firstNonEmptyTrimmed(r.PatchArtifact, ArtifactPatch)); err != nil {
		problems = append(problems, err.Error())
	}
	if !lifecycleDigestPattern.MatchString(strings.TrimSpace(r.ArtifactDigest)) {
		problems = append(problems, "artifact digest must be a sha256:<hex> digest")
	}
	if !lifecycleDigestPattern.MatchString(strings.TrimSpace(r.ExpectedPatchDigest)) {
		problems = append(problems, "the gate-verified patch digest must be a sha256:<hex> digest")
	}
	if !commitSHARPPattern.MatchString(strings.TrimSpace(r.ExpectedTree)) {
		problems = append(problems, "the gate-verified tree must be a git object id")
	}
	if len(bytes.TrimSpace(r.Patch)) == 0 {
		problems = append(problems, "the captured patch is empty; there is no change to publish")
	}
	if len(problems) > 0 {
		return fmt.Errorf("lifecycle publication: %s", strings.Join(problems, "; "))
	}
	return nil
}

// validateCaptureProof rejects a request that cannot be proven to be the
// capture the deterministic gates verified. It runs before the general request
// validation so the failure is classified as an integrity refusal, which the
// lifecycle records durably before ending the change in NEEDS_HUMAN.
func (r PublicationCommitRequest) validateCaptureProof() error {
	switch {
	case r.PatchRedacted:
		return fmt.Errorf("%w: storage redaction changed the captured patch", ErrPublicationIntegrity)
	case bytes.Contains(r.Patch, []byte(RedactionMask)):
		return fmt.Errorf("%w: the stored patch contains a redaction marker", ErrPublicationIntegrity)
	case strings.TrimSpace(r.ExpectedPatchDigest) == "":
		return fmt.Errorf("%w: the run records no gate-verified patch digest", ErrPublicationIntegrity)
	case strings.TrimSpace(r.ExpectedTree) == "":
		return fmt.Errorf("%w: the run records no gate-verified tree", ErrPublicationIntegrity)
	}
	return nil
}

// validatePublicationCloneURL accepts an absolute provider repository URL or a
// local path/file URL. An http(s) URL must not embed a credential: the
// credential is supplied separately through the owner-only forge-write file.
func validatePublicationCloneURL(value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return errors.New("a repository clone url is required")
	}
	if trimmed != value {
		return errors.New("the repository clone url must not have surrounding whitespace")
	}
	if strings.ContainsAny(trimmed, "\x00\r\n\t") {
		return errors.New("the repository clone url must not contain control characters")
	}
	if len(trimmed) > 2048 {
		return errors.New("the repository clone url is unreasonably long")
	}
	if forge.IsLocalClonePath(trimmed) {
		return nil
	}
	if _, _, ok := forge.ParseProviderCloneURL(trimmed); ok {
		return nil
	}
	return errors.New("the repository clone url is not an absolute provider URL or local path")
}

// PublicationCommitResult is the provider-visible review commit.
type PublicationCommitResult struct {
	// Branch is the deterministic review branch the commit was pushed to.
	Branch string `json:"branch"`
	// HeadSHA is the published commit every later stage binds to.
	HeadSHA string `json:"head_sha"`
	// BaseSHA is the commit the captured patch was applied to.
	BaseSHA string `json:"base_sha"`
	// TreeDigest is the captured artifact digest, returned only after the
	// published tree object id and the stored patch were proven against it.
	TreeDigest string `json:"tree_digest"`
}

// Validate checks that a publication result can address one review head.
func (r PublicationCommitResult) Validate() error {
	if _, err := forge.ValidateSelectorValue("branch", r.Branch); err != nil {
		return err
	}
	if !commitSHARPPattern.MatchString(strings.TrimSpace(r.HeadSHA)) {
		return errors.New("the published head must be a commit sha")
	}
	if !commitSHARPPattern.MatchString(strings.TrimSpace(r.BaseSHA)) {
		return errors.New("the publication base must be a commit sha")
	}
	if !lifecycleDigestPattern.MatchString(strings.TrimSpace(r.TreeDigest)) {
		return errors.New("the published tree digest must be a sha256:<hex> digest")
	}
	return nil
}

// PublicationCommitConfig wires the git publication workspace.
type PublicationCommitConfig struct {
	// APIBaseURL binds the write credential to the configured provider host.
	// Empty selects public GitHub.
	APIBaseURL string
	// TokenFile is the absolute owner-only forge-write credential file. Empty
	// means the remote needs no credential (local test repositories).
	TokenFile string
	// TempRoot places temporary workspaces. Empty uses the system temp dir.
	TempRoot string
	// RequestTimeout bounds one publication. Zero selects the default.
	RequestTimeout time.Duration
}

// gitResult is one bounded git command result.
type gitResult struct {
	stdout string
	stderr string
}

// gitCommandRunner is the one seam a test can wrap to observe argv and the
// child environment without changing the behavior under test.
type gitCommandRunner func(ctx context.Context, dir string, env []string, stdin []byte, args ...string) (gitResult, error)

// GitPublicationCommitter is the production host-side publisher.
type GitPublicationCommitter struct {
	providerHost string
	tokenFile    string
	tempRoot     string
	timeout      time.Duration
	redactor     *Redactor
	run          gitCommandRunner
}

// NewGitPublicationCommitter validates the publication configuration. A
// configured credential file is read only when a publication runs, so a
// rotation between publications takes effect without a restart.
func NewGitPublicationCommitter(cfg PublicationCommitConfig) (*GitPublicationCommitter, error) {
	timeout := cfg.RequestTimeout
	if timeout == 0 {
		timeout = publicationDefaultTimeout
	}
	if timeout < 0 || timeout > 30*time.Minute {
		return nil, errors.New("lifecycle publication: request timeout must be between 0 and 30m")
	}
	providerHost, err := forge.ProviderRepositoryHost(cfg.APIBaseURL)
	if err != nil {
		return nil, err
	}
	committer := &GitPublicationCommitter{
		providerHost: providerHost,
		tokenFile:    strings.TrimSpace(cfg.TokenFile),
		tempRoot:     strings.TrimSpace(cfg.TempRoot),
		timeout:      timeout,
		redactor:     NewRedactor(),
		run:          runGitCommand,
	}
	return committer, nil
}

// PublishChangeCommit fetches the captured baseline, applies the captured
// patch, verifies the applied tree object id against the capture-time tree,
// commits deterministically and pushes the deterministic review branch.
func (c *GitPublicationCommitter) PublishChangeCommit(ctx context.Context, request PublicationCommitRequest) (PublicationCommitResult, error) {
	if err := request.validateCaptureProof(); err != nil {
		return PublicationCommitResult{}, err
	}
	if err := request.Validate(); err != nil {
		return PublicationCommitResult{}, err
	}
	if got := digestOfBytes(request.Patch); got != request.ArtifactDigest {
		return PublicationCommitResult{}, fmt.Errorf(
			"lifecycle publication: the captured patch is %s, not the recorded artifact %s", got, request.ArtifactDigest)
	}
	if got := digestOfBytes(request.Patch); got != strings.TrimSpace(request.ExpectedPatchDigest) {
		return PublicationCommitResult{}, fmt.Errorf(
			"%w: the stored patch is %s, not the capture %s", ErrPublicationIntegrity, got, request.ExpectedPatchDigest)
	}
	if c == nil || c.run == nil {
		return PublicationCommitResult{}, errors.New("lifecycle publication: the commit publisher is not configured")
	}
	var token string
	if !forge.IsLocalClonePath(request.CloneURL) {
		if _, err := forge.ResolveRepositoryIdentity(request.CloneURL, "", c.providerHost); err != nil {
			return PublicationCommitResult{}, err
		}
		if strings.HasPrefix(request.CloneURL, "https://") || strings.HasPrefix(request.CloneURL, "http://") {
			var err error
			token, err = c.loadToken()
			if err != nil {
				return PublicationCommitResult{}, err
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	workDir, err := os.MkdirTemp(c.tempRoot, "esf-publication-")
	if err != nil {
		return PublicationCommitResult{}, fmt.Errorf("lifecycle publication: create workspace: %w", err)
	}
	defer os.RemoveAll(workDir)

	repoDir := filepath.Join(workDir, "repository")
	hooksDir := filepath.Join(workDir, "hooks")
	patchPath := filepath.Join(workDir, "captured.patch")
	for _, dir := range []string{repoDir, hooksDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return PublicationCommitResult{}, fmt.Errorf("lifecycle publication: create workspace directory: %w", err)
		}
	}
	if err := os.WriteFile(patchPath, request.Patch, 0o600); err != nil {
		return PublicationCommitResult{}, fmt.Errorf("lifecycle publication: write captured patch: %w", err)
	}
	env, askpass, err := c.gitEnvironment(workDir, token)
	if err != nil {
		return PublicationCommitResult{}, err
	}
	if askpass != "" {
		defer os.Remove(askpass)
	}

	git := func(stdin []byte, args ...string) (string, error) {
		commandEnv := env
		if askpass != "" && (args[0] == "push" || args[0] == "ls-remote") {
			commandEnv = append(env, "GIT_ASKPASS="+askpass, "ESF_FORGE_GIT_USERNAME=x-access-token", "ESF_FORGE_WRITE_TOKEN="+token)
		}
		result, runErr := c.run(ctx, repoDir, commandEnv, stdin, args...)
		if runErr != nil {
			detail := c.scrub(token, strings.TrimSpace(result.stderr))
			if detail == "" {
				detail = c.scrub(token, strings.TrimSpace(runErr.Error()))
			}
			return "", fmt.Errorf("lifecycle publication: git %s: %s", args[0], truncateForError(detail, publicationGitErrorBytes))
		}
		return result.stdout, nil
	}

	if _, err := git(nil, "init", "-q", "."); err != nil {
		return PublicationCommitResult{}, err
	}
	for _, config := range [][2]string{
		{"core.hooksPath", hooksDir},
		{"http.followRedirects", "false"},
		{"core.autocrlf", "false"},
		{"commit.gpgsign", "false"},
		{"user.name", publicationCommitName},
		{"user.email", publicationCommitEmail},
	} {
		if _, err := git(nil, "config", config[0], config[1]); err != nil {
			return PublicationCommitResult{}, err
		}
	}
	if _, err := git(nil, "remote", "add", "origin", request.CloneURL); err != nil {
		return PublicationCommitResult{}, err
	}

	baseRevision := firstNonEmptyTrimmed(request.BaseRevision, request.Revision, request.BaseBranch)
	if err := c.fetchBase(git, request, baseRevision); err != nil {
		return PublicationCommitResult{}, err
	}
	baseSHA, err := git(nil, "rev-parse", "HEAD")
	if err != nil {
		return PublicationCommitResult{}, err
	}
	baseSHA = strings.TrimSpace(baseSHA)
	if !commitSHARPPattern.MatchString(baseSHA) {
		return PublicationCommitResult{}, errors.New("lifecycle publication: the fetched base is not a commit")
	}

	if _, err := git(nil, "apply", "--index", "--whitespace=nowarn", patchPath); err != nil {
		return PublicationCommitResult{}, err
	}
	if _, err := git(nil, "add", "-A"); err != nil {
		return PublicationCommitResult{}, err
	}
	// Prove tree identity by object id, not by regenerated diff text: the index
	// abbreviation and binary encoding depend on the environment, while a tree
	// object id is content-addressed. A tree-identical change therefore
	// publishes on any host, and an altered tree can never publish.
	treeOutput, err := git(nil, "write-tree")
	if err != nil {
		return PublicationCommitResult{}, err
	}
	treeOID := strings.TrimSpace(treeOutput)
	if !commitSHARPPattern.MatchString(treeOID) {
		return PublicationCommitResult{}, errors.New("lifecycle publication: git returned no tree object id")
	}
	if treeOID != strings.TrimSpace(request.ExpectedTree) {
		return PublicationCommitResult{}, fmt.Errorf(
			"%w: the applied change is tree %s, not the gate-verified tree %s; refusing to publish a different tree",
			ErrPublicationIntegrity, treeOID, request.ExpectedTree)
	}
	treeDigest := request.ArtifactDigest

	commitTime := publicationCommitTime(request.ArtifactDigest)
	date := fmt.Sprintf("@%d +0000", commitTime.Unix())
	commitEnv := append(append([]string{}, env...),
		"GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
	result, runErr := c.run(ctx, repoDir, commitEnv, []byte(publicationCommitMessage(request)),
		"commit", "-q", "--no-verify", "-F", "-")
	if runErr != nil {
		return PublicationCommitResult{}, fmt.Errorf("lifecycle publication: git commit: %s",
			truncateForError(c.scrub(token, strings.TrimSpace(result.stderr)), publicationGitErrorBytes))
	}
	head, err := git(nil, "rev-parse", "HEAD")
	if err != nil {
		return PublicationCommitResult{}, err
	}
	head = strings.TrimSpace(head)
	if !commitSHARPPattern.MatchString(head) {
		return PublicationCommitResult{}, errors.New("lifecycle publication: git produced no commit sha")
	}
	branch, err := forge.ReviewBranchName(request.ChangeID, head)
	if err != nil {
		return PublicationCommitResult{}, fmt.Errorf("lifecycle publication: derive review branch: %w", err)
	}

	ref := "refs/heads/" + branch
	// An empty lease requires the ref to be absent, even for an otherwise
	// valid fast-forward. A lost push response or concurrent creation at
	// this exact head converges only after the same remote readback.
	_, pushErr := git(nil, "push", "--porcelain", "--no-verify", "--force-with-lease="+ref+":", "origin", "HEAD:"+ref)
	if err := c.requireRemoteHead(git, ref, head); err != nil {
		return PublicationCommitResult{}, errors.Join(err, pushErr)
	}
	return PublicationCommitResult{Branch: branch, HeadSHA: head, BaseSHA: baseSHA, TreeDigest: treeDigest}, nil
}

// fetchBase fetches the exact captured baseline. When the server cannot serve
// the resolved commit directly, the configured base branch is fetched and the
// commit must already be present: a publication never invents a base.
func (c *GitPublicationCommitter) fetchBase(git func([]byte, ...string) (string, error), request PublicationCommitRequest, baseRevision string) error {
	if _, err := git(nil, "fetch", "--no-tags", "--depth", "1", "origin", baseRevision); err == nil {
		if _, err := git(nil, "checkout", "-q", "--detach", "FETCH_HEAD"); err != nil {
			return err
		}
		return nil
	}
	branch := strings.TrimSpace(request.BaseBranch)
	if branch == "" || branch == baseRevision {
		return fmt.Errorf("lifecycle publication: git fetch: the captured base revision could not be fetched")
	}
	if _, err := git(nil, "fetch", "--no-tags", "--depth", "1", "origin", branch); err != nil {
		return fmt.Errorf("lifecycle publication: git fetch: the configured base branch could not be fetched")
	}
	if _, err := git(nil, "cat-file", "-e", baseRevision+"^{commit}"); err != nil {
		return fmt.Errorf("lifecycle publication: the captured base revision is not reachable from the configured base branch")
	}
	if _, err := git(nil, "checkout", "-q", "--detach", baseRevision); err != nil {
		return err
	}
	return nil
}

// requireRemoteHead proves the provider branch points at the published head.
func (c *GitPublicationCommitter) requireRemoteHead(git func([]byte, ...string) (string, error), ref, head string) error {
	out, err := git(nil, "ls-remote", "origin", ref)
	if err != nil {
		return err
	}
	fields := strings.Fields(out)
	if len(fields) != 2 || fields[1] != ref {
		return fmt.Errorf("lifecycle publication: the provider did not report branch %s", ref)
	}
	if !strings.EqualFold(fields[0], head) {
		return fmt.Errorf("lifecycle publication: the review branch %s is at another commit", ref)
	}
	return nil
}

// loadToken reads the forge-write credential from its owner-only file.
func (c *GitPublicationCommitter) loadToken() (string, error) {
	if strings.TrimSpace(c.tokenFile) == "" {
		return "", nil
	}
	token, err := forge.LoadGitHubWriteToken(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("lifecycle publication: read the forge-write credential: %w", err)
	}
	return token, nil
}

// gitEnvironment isolates the child git process: ambient GIT_* variables and
// the operator's global configuration cannot redirect the publication. The
// credential reaches the child only through its environment, used by an
// askpass helper.
func (c *GitPublicationCommitter) gitEnvironment(workDir, token string) (env []string, askpass string, err error) {
	env = make([]string, 0, len(os.Environ())+12)
	for _, entry := range os.Environ() {
		name := entry
		if index := strings.IndexByte(entry, '='); index >= 0 {
			name = entry[:index]
		}
		if strings.HasPrefix(name, "GIT_") || name == "HOME" || name == "XDG_CONFIG_HOME" ||
			name == "ESF_FORGE_WRITE_TOKEN" || name == "ESF_FORGE_GIT_USERNAME" {
			continue
		}
		env = append(env, entry)
	}
	// Isolate every configuration source: the system config is disabled, the
	// global config is pinned to /dev/null, and XDG_CONFIG_HOME points at a
	// fresh directory. An inherited global url.insteadOf, filter, diff driver
	// or credential helper can therefore neither redirect the credentialed
	// push nor run a host command.
	configHome := filepath.Join(workDir, "xdg-config")
	if err := os.MkdirAll(configHome, 0o700); err != nil {
		return nil, "", fmt.Errorf("lifecycle publication: create config home: %w", err)
	}
	env = append(env,
		"HOME="+workDir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"XDG_CONFIG_HOME="+configHome,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME="+publicationCommitName,
		"GIT_AUTHOR_EMAIL="+publicationCommitEmail,
		"GIT_COMMITTER_NAME="+publicationCommitName,
		"GIT_COMMITTER_EMAIL="+publicationCommitEmail,
	)
	if token == "" {
		return env, "", nil
	}
	askpass = filepath.Join(workDir, "askpass.sh")
	script := "#!/bin/sh\ncase \"$1\" in\n  *sername*) printf '%s\\n' \"${ESF_FORGE_GIT_USERNAME:-x-access-token}\" ;;\n  *) printf '%s\\n' \"$ESF_FORGE_WRITE_TOKEN\" ;;\nesac\n"
	if err := os.WriteFile(askpass, []byte(script), 0o700); err != nil {
		return nil, "", fmt.Errorf("lifecycle publication: write askpass helper: %w", err)
	}
	return env, askpass, nil
}

// scrub removes the forge-write credential and every known credential pattern
// from a diagnostic before it can reach an error, a durable record or a log.
func (c *GitPublicationCommitter) scrub(token, text string) string {
	if token != "" {
		text = strings.ReplaceAll(text, token, RedactionMask)
	}
	if c.redactor != nil {
		text = c.redactor.Redact(text)
	}
	return text
}

// publicationCommitMessage derives the deterministic commit message from the
// change, run and artifact digest.
func publicationCommitMessage(request PublicationCommitRequest) string {
	return "ESF change " + request.ChangeID + "\n\n" +
		"Run: " + request.RunID + "\n" +
		"Artifact-Digest: " + request.ArtifactDigest + "\n" +
		"Captured-Head: " + firstNonEmptyTrimmed(request.CapturedHead, "none") + "\n" +
		"Change-Id: " + request.ChangeID + "\n"
}

// publicationCommitTime derives the fixed commit timestamp from the artifact
// digest. The same artifact always produces the same commit identity, so a
// retried publication converges on one head.
func publicationCommitTime(artifactDigest string) time.Time {
	encoded := strings.TrimPrefix(strings.TrimSpace(artifactDigest), "sha256:")
	raw, err := hex.DecodeString(encoded)
	if err != nil || len(raw) < 4 {
		return time.Unix(publicationCommitEpochUnix, 0).UTC()
	}
	offset := int64(binary.BigEndian.Uint32(raw[:4])) % int64(publicationCommitTimeRange)
	return time.Unix(publicationCommitEpochUnix+offset, 0).UTC()
}

// runGitCommand runs one git command in the publication workspace. Output is
// bounded; the caller redacts before the result becomes an error.
func runGitCommand(ctx context.Context, dir string, env []string, stdin []byte, args ...string) (gitResult, error) {
	command := exec.CommandContext(ctx, "git", args...)
	command.Dir = dir
	command.Env = env
	if stdin != nil {
		command.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr limitedWriter
	stdout.limit = publicationCommandOutputBytes
	stderr.limit = publicationCommandOutputBytes
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	result := gitResult{stdout: stdout.String(), stderr: stderr.String()}
	if err != nil {
		return result, fmt.Errorf("%w", err)
	}
	if stdout.overflow || stderr.overflow {
		return result, errors.New("git command output exceeded the publication bound")
	}
	return result, nil
}

// limitedWriter keeps a bounded command log without allocating without limit.
type limitedWriter struct {
	buffer   bytes.Buffer
	limit    int
	overflow bool
}

func (w *limitedWriter) Write(data []byte) (int, error) {
	if w.buffer.Len()+len(data) > w.limit {
		remaining := w.limit - w.buffer.Len()
		if remaining > 0 {
			w.buffer.Write(data[:remaining])
		}
		w.overflow = true
		return len(data), nil
	}
	return w.buffer.Write(data)
}

func (w *limitedWriter) String() string { return w.buffer.String() }

// commitSHARPPattern matches a git object id. sha1 is the provider commit
// identity; sha256 repositories are accepted for future compatibility.
var commitSHARPPattern = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
