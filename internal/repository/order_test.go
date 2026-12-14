package repository

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mitkox/esf/internal/ordertest"
	"github.com/mitkox/esf/internal/sandbox"
)

// Exercise real Git and file transport behind the same boundary as a Cube.
type orderSandbox struct {
	sandbox.Sandbox
	truncate bool
}

func (s *orderSandbox) Execute(ctx context.Context, c sandbox.Command) (sandbox.Execution, error) {
	cmd := ordertest.LocalCommand(ctx, c.Argv)
	cmd.Dir = c.Dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if _, ok := err.(*exec.ExitError); ok {
		err = nil
	}
	return sandbox.Execution{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: cmd.ProcessState.ExitCode()}, err
}

func (s *orderSandbox) WriteFile(_ context.Context, name string, b []byte) error {
	return os.WriteFile(name, b, 0600)
}

func (s *orderSandbox) ReadFile(_ context.Context, name string) ([]byte, error) {
	b, err := os.ReadFile(name)
	if s.truncate && bytes.HasPrefix(b, []byte("diff --git")) {
		b = b[:len(b)-1]
	}
	return b, err
}

func orderGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func orderWrite(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func orderSource(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	orderGit(t, dir, "init", "-q")
	orderWrite(t, dir, "old/item", "original\n")
	orderWrite(t, dir, ".gitignore", "hidden\n")
	orderGit(t, dir, "add", "-A")
	orderGit(t, dir, "-c", "user.name=Fixture", "-c", "user.email=fixture@test", "commit", "-qm", "base")
	return dir, orderGit(t, dir, "rev-parse", "HEAD")
}

func orderClone(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	orderGit(t, dir, "clone", "-q", src, ".")
	return dir
}

func TestOrderDiamond(t *testing.T) {
	src, base := orderSource(t)
	sb := &orderSandbox{}
	stage := func(prior ...OrderDelta) (string, OrderDelta) {
		t.Helper()
		dir := orderClone(t, src)
		d, err := StageOrder(t.Context(), sb, dir, base, prior)
		if err != nil {
			t.Fatal(err)
		}
		if got := orderGit(t, dir, "write-tree"); got != d.OutputTree {
			t.Fatalf("staged tree %s, expected %s", got, d.OutputTree)
		}
		return dir, d
	}
	capture := func(dir string, input OrderDelta, id, content string, deps ...string) OrderDelta {
		t.Helper()
		name := id + "/item"
		orderWrite(t, dir, name, content)
		orderGit(t, dir, "add", name)
		orderGit(t, dir, "-c", "user.name=Fixture", "-c", "user.email=fixture@test", "commit", "-qm", "task")
		d, err := CaptureOrder(t.Context(), sb, dir, input, []string{id})
		if err != nil {
			t.Fatal(err)
		}
		if d.InputTree != input.OutputTree || !slices.Equal(d.Paths, []string{name}) || d.PatchSHA256 != fmt.Sprintf("%x", sha256.Sum256(d.Patch)) || d.OutputTree != orderGit(t, dir, "rev-parse", "HEAD^{tree}") {
			t.Fatalf("wrong capture for %s", id)
		}
		d.ItemID = id
		d.DependsOn = deps
		return d
	}
	first, initial := stage()
	shared := capture(first, initial, "shared", "once\n")
	left, common := stage(shared)
	a := capture(left, common, "left", "a\x00b", "shared")
	right, common := stage(shared)
	b := capture(right, common, "right", "other\n", "shared")
	if !bytes.Contains(a.Patch, []byte("GIT binary patch")) || bytes.Contains(a.Patch, []byte("shared/item")) || bytes.Contains(b.Patch, []byte("shared/item")) {
		t.Fatal("incorrect sibling patch")
	}
	join, input := stage(b, shared, a)
	if input.OutputTree == a.OutputTree || input.OutputTree == b.OutputTree {
		t.Fatal("sibling mistaken for combined tree")
	}
	last := capture(join, input, "join", "complete\n", "left", "right")
	dir, assembled := stage(last, a, shared, b)
	_, again := stage(shared, b, a, last)
	if assembled.OutputTree != last.OutputTree || assembled.PatchSHA256 != again.PatchSHA256 || !slices.Equal(assembled.Paths, []string{"join/item", "left/item", "right/item", "shared/item"}) {
		t.Fatal("assembly differs across completion orders")
	}
	for name, want := range map[string]string{"shared": "once\n", "left": "a\x00b", "right": "other\n", "join": "complete\n"} {
		got, err := os.ReadFile(filepath.Join(dir, name, "item"))
		if err != nil || string(got) != want {
			t.Fatalf("%s: %q, %v", name, got, err)
		}
	}
}

func TestOrderRejectsUnprovenInputs(t *testing.T) {
	src, base := orderSource(t)
	sb := &orderSandbox{}
	dir := orderClone(t, src)
	initial, err := StageOrder(t.Context(), sb, dir, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	orderWrite(t, dir, "src/file", "change\n")
	valid, err := CaptureOrder(t.Context(), sb, dir, initial, []string{"src"})
	if err != nil {
		t.Fatal(err)
	}
	valid.ItemID = "first"
	for _, failure := range []string{"base", "dirty", "hidden-drift", "input", "output", "digest", "patch", "scope", "paths", "duplicate", "missing", "cycle"} {
		t.Run(failure, func(t *testing.T) {
			work := orderClone(t, src)
			d := valid
			pin := base
			var more []OrderDelta
			switch failure {
			case "base":
				pin = "HEAD"
			case "dirty":
				orderWrite(t, work, "stray", "dirty")
			case "hidden-drift":
				orderGit(t, work, "update-index", "--assume-unchanged", "old/item")
				orderWrite(t, work, "old/item", "stale\n")
			case "input":
				d.InputTree = d.OutputTree
			case "output":
				d.OutputTree = d.InputTree
			case "digest":
				d.PatchSHA256 = ""
			case "patch":
				d.Patch = bytes.ReplaceAll(d.Patch, []byte("change"), []byte("forged"))
				d.PatchSHA256 = fmt.Sprintf("%x", sha256.Sum256(d.Patch))
			case "scope":
				d.AllowedPaths = []string{"sr"}
			case "paths":
				d.Paths = []string{"other"}
			case "duplicate":
				more = []OrderDelta{valid}
			case "missing":
				d.DependsOn = []string{"unknown"}
			case "cycle":
				d.DependsOn = []string{"first"}
			}
			if _, err := StageOrder(t.Context(), sb, work, pin, append(more, d)); err == nil {
				t.Fatal("accepted invalid predecessor")
			}
		})
	}
}

func TestOrderRequiresDependencyForSharedWrites(t *testing.T) {
	src, _ := orderSource(t)
	middle := strings.Repeat("middle\n", 12)
	orderWrite(t, src, "old/item", "start\n"+middle+"end\n")
	orderGit(t, src, "-c", "user.name=Fixture", "-c", "user.email=fixture@test", "commit", "-qam", "shared file")
	base := orderGit(t, src, "rev-parse", "HEAD")
	sb := &orderSandbox{}
	capture := func(id, text string, prior ...OrderDelta) OrderDelta {
		t.Helper()
		dir := orderClone(t, src)
		input, err := StageOrder(t.Context(), sb, dir, base, prior)
		if err != nil {
			t.Fatal(err)
		}
		orderWrite(t, dir, "old/item", text)
		d, err := CaptureOrder(t.Context(), sb, dir, input, []string{"old"})
		if err != nil {
			t.Fatal(err)
		}
		d.ItemID = id
		for _, dep := range prior {
			d.DependsOn = append(d.DependsOn, dep.ItemID)
		}
		return d
	}
	first := capture("first", "new start\n"+middle+"end\n")
	last := capture("last", "start\n"+middle+"new end\n")
	if _, err := StageOrder(t.Context(), sb, orderClone(t, src), base, []OrderDelta{first, last}); err == nil {
		t.Fatal("accepted overlapping independent writes merely because the hunks applied")
	}
	last = capture("last", "new start\n"+middle+"new end\n", first)
	got, err := StageOrder(t.Context(), sb, orderClone(t, src), base, []OrderDelta{last, first})
	if err != nil || got.OutputTree != last.OutputTree {
		t.Fatalf("ordered edits did not reproduce the final tree: %v", err)
	}
}

func TestOrderCaptureBoundaries(t *testing.T) {
	src, base := orderSource(t)
	sb := &orderSandbox{}
	for _, failure := range []string{"rename-from", "rename-to", "hidden", "config", "attributes", "nested", "gitconfig", "info", "truncated", "noop", "symlink"} {
		t.Run(failure, func(t *testing.T) {
			dir := orderClone(t, src)
			staged, err := StageOrder(t.Context(), sb, dir, base, nil)
			if err != nil {
				t.Fatal(err)
			}
			allowed := []string{"src"}
			if failure != "noop" {
				orderWrite(t, dir, "src/edit", "protected-marker\n")
			}
			switch failure {
			case "rename-from", "rename-to":
				if err := os.Rename(filepath.Join(dir, "old/item"), filepath.Join(dir, "src/item")); err != nil {
					t.Fatal(err)
				}
				if failure == "rename-to" {
					allowed = []string{"old", "src/edit"}
				}
			case "hidden":
				orderWrite(t, dir, "hidden", "ignored")
			case "config":
				orderGit(t, dir, "config", "diff.external", "protected-marker")
			case "attributes":
				orderWrite(t, dir, "src/.gitattributes", "edit -diff")
			case "nested":
				orderWrite(t, dir, "src/inner/.git/config", "hidden")
			case "gitconfig":
				orderWrite(t, dir, "src/.gitconfig", "hidden")
			case "info":
				orderWrite(t, dir, ".git/info/attributes", "* -diff")
			case "truncated":
				sb.truncate = true
				defer func() { sb.truncate = false }()
			case "symlink":
				if err := os.Symlink("../old/item", filepath.Join(dir, "src/link")); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := CaptureOrder(t.Context(), sb, dir, staged, allowed); err == nil || strings.Contains(err.Error(), "protected-marker") {
				t.Fatalf("unsafe or disclosing capture: %v", err)
			}
		})
	}
}

// projectionFixtureRepo creates one canonical repository with regular files,
// an excluded directory, a submodule gitlink and a symlink entry.
func projectionFixtureRepo(t *testing.T) (dir, sha string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	orderGit(t, dir, "init", "-q")
	orderWrite(t, dir, "README.md", "# fixture\n")
	orderWrite(t, dir, "src/app.go", "package app\n\nconst Site = \"selected\"\n")
	orderWrite(t, dir, "src/nested/deep.go", "package nested\n")
	orderWrite(t, dir, "src/.gitattributes", "*.go text\n")
	orderWrite(t, dir, "src/private/token.go", "package private\n")
	orderWrite(t, dir, "keys/secret.txt", "TOP-SECRET-MARKER\n")
	orderWrite(t, dir, ".gitmodules", "[submodule \"vendor/mod\"]\n\tpath = vendor/mod\n")
	orderGit(t, dir, "add", "-A")
	orderGit(t, dir, "update-index", "--add", "--cacheinfo", "160000,1111111111111111111111111111111111111111,vendor/mod")
	blob := projectionGitInput(t, dir, "app.go", "hash-object", "-w", "--stdin")
	orderGit(t, dir, "update-index", "--add", "--cacheinfo", "120000,"+blob+",web/link")
	orderGit(t, dir, "-c", "user.name=Fixture", "-c", "user.email=fixture@test", "commit", "-qm", "base")
	return dir, orderGit(t, dir, "rev-parse", "HEAD")
}

func projectionGitInput(t *testing.T, dir, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func projectionGitHost(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

func TestProjectionPinsRevisionAndEnrollment(t *testing.T) {
	dir, sha := projectionFixtureRepo(t)
	// A rejected request must not reach the source at all.
	for _, revision := range []string{"", "HEAD", "main", "deadbeef", strings.ToUpper(sha), "-" + strings.Repeat("a", 40)} {
		p := New(nil, WithLocalPaths([]string{dir}))
		p.runProjectCommand = func(context.Context, string, ...string) (string, error) {
			t.Fatalf("source read for rejected revision %q", revision)
			return "", nil
		}
		if _, err := p.Project(t.Context(), ProjectionRequest{Kind: SourceLocal, LocalPath: dir, Revision: revision}); !errors.Is(err, ErrProjectionRejected) {
			t.Fatalf("mutable revision %q: %v", revision, err)
		}
	}
	// An unregistered local path, descendant or symlink alias is not a source.
	child := filepath.Join(dir, "src")
	for _, path := range []string{child, dir + "-sibling"} {
		if _, err := New(nil, WithLocalPaths([]string{dir})).Project(t.Context(), ProjectionRequest{Kind: SourceLocal, LocalPath: path, Revision: sha}); !errors.Is(err, ErrRepositoryRejected) {
			t.Fatalf("unregistered path %q: %v", path, err)
		}
	}
	// An unregistered remote is rejected before any checkout or network use.
	p := New(nil, WithLocalPaths([]string{dir}))
	p.runProjectCommand = func(context.Context, string, ...string) (string, error) {
		t.Fatal("source read for rejected remote")
		return "", nil
	}
	if _, err := p.Project(t.Context(), ProjectionRequest{Kind: SourceRemote, URL: "https://github.com/acme/api", Revision: sha}); !errors.Is(err, ErrProjectionRejected) || !errors.Is(err, ErrRepositoryRejected) {
		t.Fatalf("unregistered remote: %v", err)
	}
	// A registered remote also never clones: it must be staged into a mirror.
	p = New([]string{"https://github.com/acme/"}, WithLocalPaths([]string{dir}))
	p.runProjectCommand = func(context.Context, string, ...string) (string, error) {
		t.Fatal("remote projection touched a source")
		return "", nil
	}
	if _, err := p.Project(t.Context(), ProjectionRequest{Kind: SourceRemote, URL: "https://github.com/acme/api", Revision: sha}); !errors.Is(err, ErrProjectionRejected) {
		t.Fatalf("remote projection: %v", err)
	}
}

func TestProjectionKeepsExcludedEntriesAndHistoryOutside(t *testing.T) {
	dir, sha := projectionFixtureRepo(t)
	projection, err := New(nil, WithLocalPaths([]string{dir})).Project(t.Context(), ProjectionRequest{
		Kind: SourceLocal, LocalPath: dir, Revision: sha,
		Roots: []string{"src"}, Exclude: []string{"src/private"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer projection.Close()
	if projection.Revision != sha {
		t.Fatalf("projection revision = %q, want %q", projection.Revision, sha)
	}
	want := map[string]string{
		"src/app.go":         "package app\n\nconst Site = \"selected\"\n",
		"src/nested/deep.go": "package nested\n",
	}
	if len(projection.Files) != len(want) {
		t.Fatalf("projection files = %+v, want %d", projection.Files, len(want))
	}
	for _, file := range projection.Files {
		content, ok := want[file.Path]
		if !ok {
			t.Fatalf("unexpected projected file %q", file.Path)
		}
		data, err := projection.Read(file.Path)
		if err != nil || string(data) != content {
			t.Fatalf("read %q: %q %v", file.Path, data, err)
		}
		if file.Size != int64(len(content)) || file.Digest != digestOfProjectionContent(content) {
			t.Fatalf("manifest mismatch for %q: %+v", file.Path, file)
		}
	}
	for _, absent := range []string{"README.md", "keys/secret.txt", "src/private/token.go", "src/.gitattributes", ".gitmodules", "vendor/mod", "web/link", "src/../keys/secret.txt"} {
		if _, err := projection.Read(absent); !errors.Is(err, ErrProjectionRejected) {
			t.Fatalf("read %q: %v", absent, err)
		}
	}
	if _, err := os.Stat(filepath.Join(projection.Dir(), ".git")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Git metadata leaked into the projection")
	}
	info, err := os.Stat(filepath.Join(projection.Dir(), "src", "app.go"))
	if err != nil || info.Mode().Perm() != 0444 {
		t.Fatalf("projected file is not read-only: %v %v", info, err)
	}
	omissions := strings.Join(projection.Omissions, "\n")
	for _, reason := range []string{"submodule", "symlink", "excluded by operator policy", "submodule metadata"} {
		if !strings.Contains(omissions, reason) {
			t.Fatalf("omission %q missing from %q", reason, omissions)
		}
	}
	// Nothing outside the manifest exists in the materialized tree.
	if err := filepath.WalkDir(projection.Dir(), func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || entry.Name() == "app.go" || entry.Name() == "deep.go" {
			return nil
		}
		return fmt.Errorf("unexpected projected entry %s", name)
	}); err != nil {
		t.Fatal(err)
	}
	// A consumer never trusts the materialized bytes without the manifest.
	tampered := filepath.Join(projection.Dir(), "src", "app.go")
	if err := os.Chmod(tampered, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tampered, []byte("changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := projection.Read("src/app.go"); !errors.Is(err, ErrProjectionRejected) {
		t.Fatalf("tampered projection was readable: %v", err)
	}
}

func TestProjectionEnforcesBounds(t *testing.T) {
	dir, sha := projectionFixtureRepo(t)
	provider := New(nil, WithLocalPaths([]string{dir}))
	projection, err := provider.Project(t.Context(), ProjectionRequest{
		Kind: SourceLocal, LocalPath: dir, Revision: sha, Roots: []string{"src"}, MaxFiles: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Files) != 1 || !projection.Truncated || !strings.Contains(strings.Join(projection.Omissions, "\n"), "file bound") {
		t.Fatalf("file bound not enforced: %+v", projection)
	}
	_ = projection.Close()

	projection, err = provider.Project(t.Context(), ProjectionRequest{
		Kind: SourceLocal, LocalPath: dir, Revision: sha, Roots: []string{"src"}, MaxFileBytes: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Files) != 0 || !projection.Truncated || !strings.Contains(strings.Join(projection.Omissions, "\n"), "per-file projection bound") {
		t.Fatalf("per-file bound not enforced: %+v", projection)
	}
	_ = projection.Close()
}

func TestProjectionRejectsAlternateCheckoutRoutes(t *testing.T) {
	dir, sha := projectionFixtureRepo(t)
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	worktree := filepath.Join(parent, "linked")
	orderGit(t, dir, "worktree", "add", "--detach", worktree, sha)
	if _, err := New(nil, WithLocalPaths([]string{dir, worktree})).Project(t.Context(), ProjectionRequest{
		Kind: SourceLocal, LocalPath: worktree, Revision: sha,
	}); !errors.Is(err, ErrProjectionRejected) {
		t.Fatalf("linked worktree accepted: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := New(nil, WithLocalPaths([]string{alias})).Project(t.Context(), ProjectionRequest{
		Kind: SourceLocal, LocalPath: alias, Revision: sha,
	}); !errors.Is(err, ErrRepositoryRejected) {
		t.Fatalf("symlinked registered path accepted: %v", err)
	}
}

func TestProjectionVerifiesStagingMirrorOrigin(t *testing.T) {
	dir, sha := projectionFixtureRepo(t)
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mirror := filepath.Join(parent, "staging.git")
	projectionGitHost(t, "init", "-q", "--bare", mirror)
	projectionGitHost(t, "--git-dir="+mirror, "config", "remote.origin.url", "https://github.com/acme/api")
	projectionGitHost(t, "--git-dir="+mirror, "fetch", "-q", dir, sha+":refs/heads/pinned")
	provider := New(nil, WithLocalPaths([]string{mirror}))
	projection, err := provider.Project(t.Context(), ProjectionRequest{
		Kind: SourceLocal, LocalPath: mirror, Revision: sha, ExpectOrigin: "https://github.com/acme/api",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Files) == 0 {
		t.Fatal("staging mirror produced no files")
	}
	_ = projection.Close()
	if _, err := provider.Project(t.Context(), ProjectionRequest{
		Kind: SourceLocal, LocalPath: mirror, Revision: sha, ExpectOrigin: "https://github.com/other/api",
	}); !errors.Is(err, ErrProjectionRejected) {
		t.Fatalf("mismatched staging origin accepted: %v", err)
	}
}

func digestOfProjectionContent(content string) string {
	sum := sha256.Sum256([]byte(content))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ApplyOrderPatch replays a worker-proposed patch in a scratch index against
// the frozen staged base. Only its recaptured, in-scope effect earns proof.
func TestOrderApplyPatchRecapturesOnlyProvenChanges(t *testing.T) {
	src, base := orderSource(t)
	sb := &orderSandbox{}
	dir := orderClone(t, src)
	staged, err := StageOrder(t.Context(), sb, dir, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	patch := func(mutate func(dir string)) []byte {
		t.Helper()
		work := orderClone(t, src)
		mutate(work)
		cmd := exec.Command("git", "-C", work, "diff", "--binary", "--full-index", "HEAD")
		out, err := cmd.Output()
		if err != nil || len(out) == 0 {
			t.Fatalf("build patch: %v", err)
		}
		return out
	}
	reject := func(name string, patch []byte, allowed []string, want OrderRejection) {
		t.Helper()
		_, err := ApplyOrderPatch(t.Context(), sb, dir, staged, patch, allowed)
		var rejection OrderRejection
		if !errors.As(err, &rejection) || rejection != want {
			t.Fatalf("%s: got %v, want %v", name, err, want)
		}
	}
	// An allowed write replays against the staged base and recaptures exactly
	// the authorized path.
	allowed := patch(func(work string) { orderWrite(t, work, "old/item", "changed\n") })
	delta, err := ApplyOrderPatch(t.Context(), sb, dir, staged, allowed, []string{"old"})
	if err != nil {
		t.Fatal(err)
	}
	if delta.InputTree != staged.OutputTree || !slices.Equal(delta.Paths, []string{"old/item"}) ||
		!slices.Equal(delta.AllowedPaths, []string{"old"}) ||
		delta.PatchSHA256 != orderHash(delta.Patch) {
		t.Fatalf("recaptured delta disagrees with the staged inputs: %+v", delta)
	}
	// A second replay from a fresh scratch index is deterministic.
	again, err := ApplyOrderPatch(t.Context(), sb, dir, staged, allowed, []string{"old"})
	if err != nil || again.PatchSHA256 != delta.PatchSHA256 || again.OutputTree != delta.OutputTree {
		t.Fatalf("replay is not deterministic: %+v %v", again, err)
	}
	reject("empty", nil, []string{"old"}, OrderRejectEmpty)
	reject("unreadable", allowed[:len(allowed)/2], []string{"old"}, OrderRejectMalformed)
	reject("outside scope", patch(func(work string) { orderWrite(t, work, ".gitignore", "hidden\nalso-hidden\n") }), []string{"old/item"}, OrderRejectScope)
	reject("repository control file", patch(func(work string) {
		orderWrite(t, work, ".gitmodules", "[submodule \"x\"]\n\tpath = old\n")
		orderGit(t, work, "add", "-N", ".gitmodules")
	}), []string{"old", ".gitmodules"}, OrderRejectScope)
	// A rename is recaptured as both the deletion and the addition, so path
	// risk sees both sides.
	renamed := patch(func(work string) {
		if err := os.MkdirAll(filepath.Join(work, "new"), 0700); err != nil {
			t.Fatal(err)
		}
		orderGit(t, work, "mv", "old/item", "new/item")
	})
	rename, err := ApplyOrderPatch(t.Context(), sb, dir, staged, renamed, []string{"old", "new"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rename.Paths, "old/item") || !slices.Contains(rename.Paths, "new/item") {
		t.Fatalf("rename capture dropped a side: %+v", rename.Paths)
	}
}

func digestOfPatch(patch []byte) string {
	sum := sha256.Sum256(patch)
	return fmt.Sprintf("%x", sum)
}
