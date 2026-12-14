// Package repository prepares a repository inside a sandbox.
//
// Two source kinds are supported:
//
//   - SourceRemote clones a git URL. The URL must pass operator validation.
//   - SourceLocal packs a repository that exists on the FACTORY HOST into a git
//     bundle, pushes the bundle into the sandbox, and clones from it. This is
//     how the end-to-end acceptance test runs entirely offline and without
//     touching any real remote repository.
//
// Packing a host repository into a bundle does not execute repository code, so
// the "the host must not run untrusted repository code" rule still holds.
//
// Nothing in this package pushes, creates a branch on a remote, or opens a pull
// request.
package repository

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

// Kind identifies where a repository comes from.
type Kind string

const (
	// SourceRemote clones over the network from a git URL.
	SourceRemote Kind = "remote"
	// SourceLocal packs a host-side repository into the sandbox.
	SourceLocal Kind = "local"
)

// ErrRepositoryRejected reports a repository the operator policy disallows.
var ErrRepositoryRejected = errors.New("repository: rejected by policy")

// ErrProjectionRejected reports a V2 source projection the operator policy
// disallows or a source that cannot be projected safely. A projection reads
// only regular files from one pinned commit and never checks out a worktree,
// follows a submodule, fetches a remote or exposes Git history.
var ErrProjectionRejected = errors.New("repository: projection rejected")

// Request identifies the repository and revision to prepare.
type Request struct {
	// Kind selects the source. Empty means SourceRemote.
	Kind Kind
	// URL is the git URL for SourceRemote.
	URL string
	// LocalPath is a host path for SourceLocal.
	LocalPath string
	// Revision is the exact revision to check out. Required: a run must be
	// reproducible, so "whatever HEAD happens to be" is not acceptable.
	Revision string
	// DestDir is the absolute in-sandbox directory to clone into.
	DestDir string
}

// Baseline records exactly what the agent started from.
type Baseline struct {
	Kind           Kind              `json:"kind"`
	Source         string            `json:"source"`
	RequestedRev   string            `json:"requested_revision"`
	SHA            string            `json:"sha"`
	Branch         string            `json:"branch,omitempty"`
	Status         string            `json:"status_porcelain"`
	LockfileHashes map[string]string `json:"lockfile_hashes,omitempty"`
	PreparedAt     time.Time         `json:"prepared_at"`
}

// Provider prepares repositories.
type Provider struct {
	allowed    []string
	localPaths []string
	log        *slog.Logger
	// runHostCommand allows tests to replace host-side git invocation.
	runHostCommand func(ctx context.Context, dir string, argv ...string) (string, error)
	// runProjectCommand runs the hardened Git plumbing used to project a
	// pinned tree. It is separate from runHostCommand so V1 host operations keep
	// their existing signal.
	runProjectCommand func(ctx context.Context, dir string, argv ...string) (string, error)
}

// Option customizes a Provider.
type Option func(*Provider)

// WithLocalPaths registers exact, canonical host repository directories. An
// empty list disables local sources. These paths and their Git metadata must
// be controlled by the operator, not by task submitters.
func WithLocalPaths(paths []string) Option {
	return func(p *Provider) { p.localPaths = append([]string(nil), paths...) }
}

// WithLogger sets the structured logger.
func WithLogger(log *slog.Logger) Option {
	return func(p *Provider) {
		if log != nil {
			p.log = log
		}
	}
}

// New creates a repository provider.
//
// allowed is the operator-controlled allowlist of git URL prefixes (for
// example "https://github.com/my-org/"). It may be empty, which disallows all
// remote repositories. Local repositories require WithLocalPaths.
func New(allowed []string, opts ...Option) *Provider {
	p := &Provider{
		allowed: append([]string(nil), allowed...),
		log:     slog.New(slog.DiscardHandler),
	}
	for _, opt := range opts {
		opt(p)
	}
	p.runHostCommand = runGitHost
	p.runProjectCommand = runGitProjection
	return p
}

// Allowed returns the configured remote allowlist.
func (p *Provider) Allowed() []string { return append([]string(nil), p.allowed...) }

// Validate checks a request against operator repository policy without touching
// a sandbox.
//
// It exists so the factory can reject a disallowed repository BEFORE any
// sandbox is created, and so the same rule is enforced at every entry point.
func (p *Provider) Validate(req Request) error {
	if err := req.validate(p.allowed); err != nil {
		return err
	}
	if req.Kind == SourceLocal {
		return validateLocalPath(req.LocalPath, p.localPaths)
	}
	return nil
}

// Prepare clones the repository into the sandbox and records the baseline.
func (p *Provider) Prepare(ctx context.Context, sb sandbox.Sandbox, req Request) (Baseline, error) {
	if err := p.Validate(req); err != nil {
		return Baseline{}, err
	}
	dest := req.DestDir
	if dest == "" {
		dest = "/workspace/repository"
	}

	switch req.Kind {
	case SourceRemote:
		return p.prepareRemote(ctx, sb, req, dest)
	case SourceLocal:
		return p.prepareLocal(ctx, sb, req, dest)
	default:
		return Baseline{}, fmt.Errorf("repository: unknown source kind %q", req.Kind)
	}
}

func (p *Provider) prepareRemote(ctx context.Context, sb sandbox.Sandbox, req Request, dest string) (Baseline, error) {
	steps := []sandbox.Command{
		{Argv: []string{"mkdir", "-p", path.Dir(dest)}, Description: "create workspace"},
		{
			// --no-tags and a single branch keep the clone small and fast, which
			// matters because the base image has ~900 MiB of disk.
			Argv:        []string{"git", "clone", "--no-tags", "--recurse-submodules", req.URL, dest},
			Timeout:     10 * time.Minute,
			Description: "clone repository",
		},
	}
	if err := runAll(ctx, sb, steps); err != nil {
		return Baseline{}, err
	}

	return p.checkout(ctx, sb, Baseline{
		Kind:         SourceRemote,
		Source:       req.URL,
		RequestedRev: req.Revision,
	}, dest)
}

func (p *Provider) prepareLocal(ctx context.Context, sb sandbox.Sandbox, req Request, dest string) (Baseline, error) {
	// Recheck at the host-read boundary, even when admission already validated
	// the request. Workflow history and direct activity calls are not authority.
	if err := validateLocalPath(req.LocalPath, p.localPaths); err != nil {
		return Baseline{}, err
	}
	absPath, err := os.Stat(req.LocalPath)
	if err != nil {
		return Baseline{}, fmt.Errorf("repository: local path %q: %w", req.LocalPath, err)
	}
	if !absPath.IsDir() {
		return Baseline{}, fmt.Errorf("repository: local path %q is not a directory", req.LocalPath)
	}

	if err := p.validateLocalGitRoot(ctx, req.LocalPath); err != nil {
		return Baseline{}, err
	}

	// Pack on the host. `git bundle` is a transport, not a code path: it reads
	// objects and writes a file.
	bundlePath, err := os.CreateTemp("", "factory-repo-*.bundle")
	if err != nil {
		return Baseline{}, fmt.Errorf("repository: create temporary bundle: %w", err)
	}
	bundleName := bundlePath.Name()
	if err := bundlePath.Close(); err != nil {
		return Baseline{}, err
	}
	defer os.Remove(bundleName)

	if _, err := p.runHostCommand(ctx, req.LocalPath, "bundle", "create", bundleName, "--all"); err != nil {
		return Baseline{}, fmt.Errorf("repository: bundle local repository: %w", err)
	}
	bundleBytes, err := os.ReadFile(bundleName)
	if err != nil {
		return Baseline{}, fmt.Errorf("repository: read bundle: %w", err)
	}

	const sandboxBundle = "/workspace/.factory/repository.bundle"
	if err := sb.WriteFile(ctx, sandboxBundle, bundleBytes); err != nil {
		return Baseline{}, fmt.Errorf("repository: push bundle into sandbox: %w", err)
	}

	steps := []sandbox.Command{
		{Argv: []string{"mkdir", "-p", path.Dir(dest)}, Description: "create workspace"},
		{
			Argv:        []string{"git", "clone", "--no-tags", sandboxBundle, dest},
			Timeout:     5 * time.Minute,
			Description: "clone from bundle",
		},
		{
			// The bundle remote is a temporary artifact; drop it so the agent
			// cannot accidentally fetch or push through it.
			Argv:        []string{"git", "-C", dest, "remote", "remove", "origin"},
			Description: "remove bundle remote",
		},
	}
	if err := runAll(ctx, sb, steps); err != nil {
		return Baseline{}, err
	}

	return p.checkout(ctx, sb, Baseline{
		Kind:         SourceLocal,
		Source:       "local:" + req.LocalPath,
		RequestedRev: req.Revision,
	}, dest)
}

// checkout checks out the exact revision and records the baseline.
func (p *Provider) checkout(ctx context.Context, sb sandbox.Sandbox, base Baseline, dest string) (Baseline, error) {
	// Identity is set inside the sandbox so the agent can commit if it needs to.
	identity := []sandbox.Command{
		{Argv: []string{"git", "-C", dest, "config", "user.email", "factory@localhost"}, Description: "git identity email"},
		{Argv: []string{"git", "-C", dest, "config", "user.name", "Factory"}, Description: "git identity name"},
		{Argv: []string{"git", "-C", dest, "config", "advice.detachedHead", "false"}, Description: "quiet detached head"},
	}
	if err := runAll(ctx, sb, identity); err != nil {
		return Baseline{}, err
	}

	// Resolve the requested revision to a full SHA first so the recorded
	// baseline is unambiguous and the checkout is pinned.
	rev, err := runOne(ctx, sb, dest, append([]string{"rev-parse"}, revisionArgs(base.RequestedRev)...)...)
	if err != nil {
		return Baseline{}, err
	}
	sha := strings.TrimSpace(rev.Stdout)
	if sha == "" {
		return Baseline{}, fmt.Errorf("repository: could not resolve revision %q", base.RequestedRev)
	}

	checkout, err := sb.Execute(ctx, sandbox.Command{
		Argv:        []string{"git", "-C", dest, "checkout", "--detach", "--force", sha},
		Timeout:     2 * time.Minute,
		Description: "checkout exact revision",
	})
	if err != nil {
		return Baseline{}, fmt.Errorf("repository: checkout %s: %w", sha, err)
	}
	if !checkout.Succeeded() {
		return Baseline{}, fmt.Errorf("repository: checkout %s failed (exit %d): %s",
			sha, checkout.ExitCode, truncate(checkout.Stderr, 400))
	}

	status, err := runOne(ctx, sb, dest, "status", "--porcelain")
	if err != nil {
		return Baseline{}, err
	}
	branch, err := runOne(ctx, sb, dest, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return Baseline{}, err
	}

	base.SHA = sha
	base.Status = strings.TrimSpace(status.Stdout)
	base.Branch = strings.TrimSpace(branch.Stdout)
	base.PreparedAt = time.Now().UTC()
	base.LockfileHashes = p.hashLockfiles(ctx, sb, dest)
	return base, nil
}

// revisionArgs renders a revision for `git rev-parse`.
//
// A revision beginning with "-" would otherwise be parsed as an option, so
// --end-of-options terminates option parsing first. The result is always passed
// as a structured argv element, never as shell text.
func revisionArgs(revision string) []string {
	if strings.HasPrefix(revision, "-") {
		return []string{"--end-of-options", revision + "^{commit}"}
	}
	return []string{revision + "^{commit}"}
}

// lockfileCandidates are dependency lockfiles whose hashes are recorded so a
// run is reproducible even when the agent changes dependencies.
var lockfileCandidates = []string{
	"go.sum", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
	"requirements.txt", "poetry.lock", "Pipfile.lock", "Cargo.lock",
	"Gemfile.lock", "composer.lock",
}

func (p *Provider) hashLockfiles(ctx context.Context, sb sandbox.Sandbox, dest string) map[string]string {
	hashes := map[string]string{}
	for _, name := range lockfileCandidates {
		file := path.Join(dest, name)
		data, err := sb.ReadFile(ctx, file)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(data)
		hashes[name] = hex.EncodeToString(sum[:])
	}
	if len(hashes) == 0 {
		return nil
	}
	return hashes
}

// HeadSHA returns the current HEAD of the repository in the sandbox.
func (p *Provider) HeadSHA(ctx context.Context, sb sandbox.Sandbox, dest string) (string, error) {
	out, err := runOne(ctx, sb, dest, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out.Stdout), nil
}

// Status returns `git status --porcelain` for the repository.
func (p *Provider) Status(ctx context.Context, sb sandbox.Sandbox, dest string) (string, error) {
	out, err := runOne(ctx, sb, dest, "status", "--porcelain")
	if err != nil {
		return "", err
	}
	return out.Stdout, nil
}

// Patch returns the complete diff of the agent's changes, including untracked
// files.
//
// `git add -A` stages everything and `git diff --cached <baseline>` renders
// changes against the revision the agent started from. Comparing with HEAD
// would let an agent hide its entire contribution by committing it first.
func (p *Provider) Patch(ctx context.Context, sb sandbox.Sandbox, dest, baseline string) (string, error) {
	if baseline == "" {
		return "", fmt.Errorf("repository: baseline revision is required to collect a patch")
	}
	steps := []sandbox.Command{
		{Argv: []string{"git", "-C", dest, "add", "-A"}, Timeout: 2 * time.Minute, Description: "stage all changes"},
		{
			Argv:        []string{"git", "-C", dest, "diff", "--cached", "--no-color", "--no-ext-diff", "--binary", baseline},
			Timeout:     2 * time.Minute,
			Description: "render patch",
		},
	}
	var patch string
	for _, step := range steps {
		exec, err := sb.Execute(ctx, step)
		if err != nil {
			return "", fmt.Errorf("repository: %s: %w", step.Description, err)
		}
		if !exec.Succeeded() {
			return "", fmt.Errorf("repository: %s failed (exit %d): %s",
				step.Description, exec.ExitCode, truncate(exec.Stderr, 400))
		}
		patch = exec.Stdout
	}
	return patch, nil
}

// runOne runs a single git subcommand against the repository.
func runOne(ctx context.Context, sb sandbox.Sandbox, dest string, args ...string) (sandbox.Execution, error) {
	argv := append([]string{"git", "-C", dest}, args...)
	exec, err := sb.Execute(ctx, sandbox.Command{Argv: argv})
	if err != nil {
		return sandbox.Execution{}, fmt.Errorf("repository: git %s: %w", strings.Join(args, " "), err)
	}
	if !exec.Succeeded() {
		return exec, fmt.Errorf("repository: git %s failed (exit %d): %s",
			strings.Join(args, " "), exec.ExitCode, truncate(exec.Stderr, 400))
	}
	return exec, nil
}

func runAll(ctx context.Context, sb sandbox.Sandbox, steps []sandbox.Command) error {
	for _, step := range steps {
		exec, err := sb.Execute(ctx, step)
		if err != nil {
			return fmt.Errorf("repository: %s: %w", step.Description, err)
		}
		if !exec.Succeeded() {
			return fmt.Errorf("repository: %s failed (exit %d): %s",
				step.Description, exec.ExitCode, truncate(exec.Stderr, 400))
		}
	}
	return nil
}

// HashTask returns a stable hash of the task text, recorded so a run's input is
// verifiable without storing the text in every field.
func HashTask(task string) string {
	sum := sha256.Sum256([]byte(task))
	return hex.EncodeToString(sum[:])
}

// runGitHost runs a git command on the factory host.
// validateLocalGitRoot prevents Git's ancestor discovery from exporting a
// parent repository when the operator registered an ordinary subdirectory.
func (p *Provider) validateLocalGitRoot(ctx context.Context, dir string) error {
	bare, err := p.runHostCommand(ctx, dir, "rev-parse", "--is-bare-repository")
	if err != nil {
		return fmt.Errorf("%w: registered path is not a Git repository", ErrRepositoryRejected)
	}
	arg := "--show-toplevel"
	if strings.TrimSpace(bare) == "true" {
		arg = "--absolute-git-dir"
	}
	root, err := p.runHostCommand(ctx, dir, "rev-parse", arg)
	if err != nil {
		return fmt.Errorf("%w: cannot resolve registered Git root", ErrRepositoryRejected)
	}
	resolved, err := filepath.EvalSymlinks(strings.TrimSpace(root))
	if err != nil || resolved != dir {
		return fmt.Errorf("%w: registered path must be the Git repository root", ErrRepositoryRejected)
	}
	return nil
}

func runGitHost(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	// Host Git is a local object transport. Ambient repository/config overrides
	// must not redirect the operator-registered source to another repository.
	cmd.Env = []string{}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GIT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// The V2 work order path prepares sources by projection rather than by
// checkout. A projection is the only materialized copy a discovery, task or
// assembly consumer receives: regular files under operator-permitted roots at
// one pinned commit, a bounded digest manifest, and nothing else. There is no
// .git directory, no history, no submodule content and no remote access.

var pinnedProjectionCommit = regexp.MustCompile(`^[a-f0-9]{40}$`)

const (
	projectionDefaultFiles      = 256
	projectionDefaultFileBytes  = 1 << 20
	projectionDefaultTotalBytes = 8 << 20
	projectionMaxOmissions      = 64
)

// ProjectionRequest names one enrolled source and the operator's readable
// envelope. Revision must be the full 40-character lowercase commit: a branch,
// tag, short SHA or "-" option can never select the projected tree.
//
// A remote source is projected through a registered local staging mirror
// (Kind SourceLocal with ExpectOrigin set), so projection itself never
// fetches. The trusted staging service owns populating that mirror.
type ProjectionRequest struct {
	Kind      Kind
	URL       string
	LocalPath string
	Revision  string
	// Roots limits the projection to these relative path prefixes. Empty
	// means every permitted regular file in the tree.
	Roots []string
	// Exclude removes relative path prefixes from the readable set.
	Exclude []string
	// ExpectOrigin requires the registered local source's origin remote to
	// match this URL. It binds a staging mirror to the enrolled remote.
	ExpectOrigin string
	// MaxFiles, MaxFileBytes and MaxTotalBytes bound the manifest. Zero
	// applies a conservative default.
	MaxFiles      int
	MaxFileBytes  int64
	MaxTotalBytes int64
}

// ProjectionFile is one verified entry in the projection manifest.
type ProjectionFile struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Projection is a read-only, manifest-bound copy of the permitted source text.
// Consumers read through Read; no API widens the set after construction.
type Projection struct {
	Kind       Kind             `json:"kind"`
	Source     string           `json:"source"`
	Revision   string           `json:"revision"`
	TreeDigest string           `json:"tree_digest"`
	Files      []ProjectionFile `json:"files"`
	Omissions  []string         `json:"omissions,omitempty"`
	Truncated  bool             `json:"truncated,omitempty"`

	dir      string
	manifest map[string]ProjectionFile
}

// ValidateProjection checks enrollment, the pinned revision and the readable
// envelope without reading repository content or running Git.
func (p *Provider) ValidateProjection(req ProjectionRequest) error {
	if !pinnedProjectionCommit.MatchString(req.Revision) {
		return fmt.Errorf("%w: a projection needs the full 40-character lowercase commit", ErrProjectionRejected)
	}
	for _, group := range [][]string{req.Roots, req.Exclude} {
		for _, name := range group {
			if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\\x00\r\n\t") {
				return fmt.Errorf("%w: unsafe readable or excluded path", ErrProjectionRejected)
			}
		}
	}
	if req.MaxFiles < 0 || req.MaxFileBytes < 0 || req.MaxTotalBytes < 0 {
		return fmt.Errorf("%w: negative projection bound", ErrProjectionRejected)
	}
	switch req.Kind {
	case SourceLocal:
		return validateLocalPath(req.LocalPath, p.localPaths)
	case SourceRemote:
		err := (Request{Kind: SourceRemote, URL: req.URL, Revision: req.Revision}).validateRemote(p.allowed)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrProjectionRejected, err)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown source kind %q", ErrProjectionRejected, req.Kind)
	}
}

// Project materializes a read-only projection of one pinned tree. The caller
// owns the returned directory and must Close it.
func (p *Provider) Project(ctx context.Context, req ProjectionRequest) (Projection, error) {
	if err := p.ValidateProjection(req); err != nil {
		return Projection{}, err
	}
	if req.Kind != SourceLocal {
		// Fetching or cloning here would reintroduce the raw checkout this path
		// exists to avoid. A remote source is staged into a registered local
		// mirror by the trusted staging service first.
		return Projection{}, fmt.Errorf("%w: remote source must be fetched into a registered staging mirror before projection", ErrProjectionRejected)
	}
	return p.projectLocal(ctx, req)
}

func (p *Provider) projectLocal(ctx context.Context, req ProjectionRequest) (Projection, error) {
	if err := validateLocalPath(req.LocalPath, p.localPaths); err != nil {
		return Projection{}, err
	}
	// Reject a parent-repository export and any alternate checkout route
	// before reading objects. Both checks use Git plumbing only; neither runs
	// project code.
	if err := p.validateLocalGitRoot(ctx, req.LocalPath); err != nil {
		return Projection{}, err
	}
	if err := p.validateProjectionCheckout(ctx, req.LocalPath); err != nil {
		return Projection{}, err
	}
	if req.ExpectOrigin != "" {
		origin, err := p.runProjectCommand(ctx, req.LocalPath, "config", "--get", "remote.origin.url")
		if err != nil || strings.TrimSpace(origin) != req.ExpectOrigin {
			return Projection{}, fmt.Errorf("%w: registered staging mirror does not belong to the enrolled remote", ErrProjectionRejected)
		}
	}
	resolved, err := p.runProjectCommand(ctx, req.LocalPath, "rev-parse", "--verify", req.Revision+"^{commit}")
	if err != nil || strings.TrimSpace(resolved) != req.Revision {
		return Projection{}, fmt.Errorf("%w: pinned commit is not present at the registered source", ErrProjectionRejected)
	}

	raw, err := p.runProjectCommand(ctx, req.LocalPath, "ls-tree", "-l", "-r", "-z", "--full-tree", req.Revision)
	if err != nil {
		return Projection{}, fmt.Errorf("%w: cannot list the pinned tree", ErrProjectionRejected)
	}
	return p.materializeProjection(ctx, req, raw)
}

// validateProjectionCheckout rejects a linked worktree, an object-store
// redirect or a Git config that would let a "registered" path resolve to
// another repository.
func (p *Provider) validateProjectionCheckout(ctx context.Context, dir string) error {
	bareOut, err := p.runProjectCommand(ctx, dir, "rev-parse", "--is-bare-repository")
	if err != nil {
		return fmt.Errorf("%w: registered source is not a Git repository", ErrProjectionRejected)
	}
	bare := strings.TrimSpace(bareOut) == "true"
	gitDir, err := p.runProjectCommand(ctx, dir, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return fmt.Errorf("%w: cannot resolve the registered Git directory", ErrProjectionRejected)
	}
	want := dir
	if !bare {
		want = filepath.Join(dir, ".git")
	}
	if strings.TrimSpace(gitDir) != want {
		return fmt.Errorf("%w: alternate checkout route", ErrProjectionRejected)
	}
	common, err := p.runProjectCommand(ctx, dir, "rev-parse", "--git-common-dir")
	if err != nil {
		return fmt.Errorf("%w: cannot resolve the Git common directory", ErrProjectionRejected)
	}
	common = strings.TrimSpace(common)
	if !filepath.IsAbs(common) {
		common = filepath.Join(dir, common)
	}
	if clean := filepath.Clean(common); clean != filepath.Clean(want) {
		return fmt.Errorf("%w: alternate checkout route", ErrProjectionRejected)
	}
	if resolved, err := filepath.EvalSymlinks(common); err != nil || resolved != filepath.Clean(common) {
		return fmt.Errorf("%w: Git metadata via symlink", ErrProjectionRejected)
	}
	for _, name := range []string{"commondir", "config.worktree", "objects/info/alternates"} {
		if _, err := os.Lstat(filepath.Join(want, filepath.FromSlash(name))); err == nil {
			return fmt.Errorf("%w: alternate checkout route", ErrProjectionRejected)
		}
	}
	if !bare {
		info, err := os.Lstat(filepath.Join(dir, ".git"))
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: .git must be a real directory", ErrProjectionRejected)
		}
	}
	return nil
}

// materializeProjection filters the pinned tree, fetches only selected blobs
// and writes them read-only into a private temporary directory.
func (p *Provider) materializeProjection(ctx context.Context, req ProjectionRequest, listing string) (projection Projection, err error) {
	maxFiles := req.MaxFiles
	if maxFiles == 0 {
		maxFiles = projectionDefaultFiles
	}
	maxFileBytes := req.MaxFileBytes
	if maxFileBytes == 0 {
		maxFileBytes = projectionDefaultFileBytes
	}
	maxTotalBytes := req.MaxTotalBytes
	if maxTotalBytes == 0 {
		maxTotalBytes = projectionDefaultTotalBytes
	}

	projection = Projection{
		Kind:      req.Kind,
		Source:    "local:" + req.LocalPath,
		Revision:  req.Revision,
		Files:     []ProjectionFile{},
		Omissions: []string{},
		manifest:  map[string]ProjectionFile{},
	}
	omitted := map[string]bool{}
	omit := func(key, text string) {
		if omitted[key] || len(projection.Omissions) >= projectionMaxOmissions {
			return
		}
		omitted[key] = true
		projection.Omissions = append(projection.Omissions, text)
	}

	type selected struct {
		path string
		oid  string
		size int64
	}
	var chosen []selected
	var total int64
	rootSummary, excludeSummary := false, false
	for _, record := range strings.Split(listing, "\x00") {
		if record == "" {
			continue
		}
		meta, name, ok := strings.Cut(record, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 4 {
			return Projection{}, fmt.Errorf("%w: malformed tree listing", ErrProjectionRejected)
		}
		mode, kind, oid := fields[0], fields[1], fields[2]
		if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\\x00\r\n\t") {
			return Projection{}, fmt.Errorf("%w: unsafe path in the pinned tree", ErrProjectionRejected)
		}
		if separated, reason := projectionPathSeparated(name); !separated {
			omit(reason+":"+name, name+" ("+reason+")")
			continue
		}
		if kind != "blob" || (mode != "100644" && mode != "100755") {
			reason := "unsupported tree entry"
			switch mode {
			case "120000":
				reason = "symlink"
			case "160000":
				reason = "submodule"
			}
			omit(reason+":"+name, name+" ("+reason+")")
			continue
		}
		if len(req.Roots) > 0 && !projectionUnder(name, req.Roots) {
			if !rootSummary {
				rootSummary = true
				projection.Omissions = append(projection.Omissions, "outside readable roots: "+strings.Join(req.Roots, ","))
			}
			continue
		}
		if projectionUnder(name, req.Exclude) {
			if !excludeSummary {
				excludeSummary = true
				projection.Omissions = append(projection.Omissions, "excluded by operator policy: "+strings.Join(req.Exclude, ","))
			}
			continue
		}
		size, sizeErr := parseInt64(fields[3])
		if sizeErr != nil {
			omit("unsized:"+name, name+" (unsized tree entry)")
			projection.Truncated = true
			continue
		}
		if size > maxFileBytes {
			omit("large:"+name, name+" (exceeds per-file projection bound)")
			projection.Truncated = true
			continue
		}
		if len(chosen) >= maxFiles {
			projection.Truncated = true
			omit("files", "projection truncated after the file bound")
			break
		}
		if total+size > maxTotalBytes {
			projection.Truncated = true
			omit("total", "projection truncated after the size bound")
			break
		}
		total += size
		chosen = append(chosen, selected{path: name, oid: oid, size: size})
	}

	dir, err := os.MkdirTemp("", "esf-source-projection-")
	if err != nil {
		return Projection{}, err
	}
	defer func() {
		if err != nil {
			_ = restoreProjectionModes(dir)
			_ = os.RemoveAll(dir)
		}
	}()
	projection.dir = dir

	for _, file := range chosen {
		data, readErr := p.runProjectCommand(ctx, req.LocalPath, "cat-file", "blob", file.oid)
		if readErr != nil || int64(len(data)) != file.size {
			return Projection{}, fmt.Errorf("%w: projected blob does not match its tree entry", ErrProjectionRejected)
		}
		sum := sha256.Sum256([]byte(data))
		digest := "sha256:" + hex.EncodeToString(sum[:])
		if err = writeProjectionFile(dir, file.path, []byte(data)); err != nil {
			return Projection{}, err
		}
		entry := ProjectionFile{Path: file.path, Digest: digest, Size: file.size}
		projection.Files = append(projection.Files, entry)
		projection.manifest[file.path] = entry
	}
	projection.TreeDigest = projectionTreeDigest(projection.Files)
	if err = sealProjectionModes(dir); err != nil {
		return Projection{}, err
	}
	return projection, nil
}

// projectionPathSeparated rejects Git metadata and files whose name would be
// ambiguous in a manifest. A projection never carries .git state, submodule
// declarations or attribute overrides.
func projectionPathSeparated(name string) (bool, string) {
	for _, part := range strings.Split(name, "/") {
		switch strings.ToLower(part) {
		case ".git":
			return false, "Git metadata"
		case ".gitmodules":
			return false, "submodule metadata"
		case ".gitconfig":
			return false, "Git configuration"
		case ".gitattributes":
			return false, "Git attributes"
		}
	}
	return true, ""
}

func projectionUnder(name string, roots []string) bool {
	for _, root := range roots {
		if name == root || strings.HasPrefix(name, root+"/") {
			return true
		}
	}
	return false
}

func parseInt64(raw string) (int64, error) {
	if raw == "-" {
		return 0, errors.New("repository: unsized tree entry")
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("repository: invalid tree entry size: %w", err)
	}
	return value, nil
}

func writeProjectionFile(root, name string, data []byte) error {
	full := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// sealProjectionModes makes the materialized tree read-only for its consumers.
func sealProjectionModes(root string) error {
	return filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.Chmod(name, 0555)
		}
		return os.Chmod(name, 0444)
	})
}

// restoreProjectionModes undoes sealProjectionModes so cleanup can remove the
// tree.
func restoreProjectionModes(root string) error {
	return filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.Chmod(name, 0700)
		}
		return nil
	})
}

func projectionTreeDigest(files []ProjectionFile) string {
	h := sha256.New()
	for _, file := range files {
		fmt.Fprintf(h, "%s\x00%s\n", file.Path, file.Digest)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Dir returns the materialized read-only tree. Deployment adapters transfer
// this tree into the consumer's sandbox; tests and local consumers read it
// directly.
func (p Projection) Dir() string { return p.dir }

// Read returns one permitted file after verifying it against the manifest.
// Any path outside the manifest, including traversal, is refused; there is no
// API that widens the set.
func (p Projection) Read(name string) ([]byte, error) {
	entry, ok := p.manifest[name]
	if !ok || !fs.ValidPath(name) || strings.ContainsAny(name, "\\\x00\r\n\t") {
		return nil, fmt.Errorf("%w: %q is outside the source projection manifest", ErrProjectionRejected, name)
	}
	full := filepath.Join(p.dir, filepath.FromSlash(name))
	info, err := os.Lstat(full)
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: projection entry is not a regular file", ErrProjectionRejected)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if int64(len(data)) != entry.Size || "sha256:"+hex.EncodeToString(sum[:]) != entry.Digest {
		return nil, fmt.Errorf("%w: projection content changed after materialization", ErrProjectionRejected)
	}
	return data, nil
}

// Close removes the materialized tree.
func (p Projection) Close() error {
	if p.dir == "" {
		return nil
	}
	_ = restoreProjectionModes(p.dir)
	return os.RemoveAll(p.dir)
}

// runGitProjection invokes Git plumbing with no ambient repository, config or
// replace-object influence. It reads objects only; it never checks out a
// worktree or runs project code.
func runGitProjection(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-replace-objects", "-C", dir}, args...)...)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"TMPDIR=/tmp",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}
