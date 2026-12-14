package repository

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

// Match the existing publication bound for one Git command's output.
const orderMaxDiffBytes = 64 << 20

// OrderDelta is private to the activity. Bind ItemID, DependsOn and AllowedPaths
// to the authorized graph before replay. ConfigSHA256 pins the local clone only
// between staging and capture. It can differ between independent clones.
type OrderDelta struct {
	ItemID       string
	DependsOn    []string
	AllowedPaths []string
	InputTree    string
	OutputTree   string
	PatchSHA256  string
	Paths        []string
	Patch        []byte
	ConfigSHA256 string
}

var (
	orderOID      = regexp.MustCompile(`^[a-f0-9]{40}([a-f0-9]{24})?$`)
	errOrderGit   = errors.New("repository: cannot verify work order checkout")
	errOrderProof = errors.New("repository: work order delta proof mismatch")
	errOrderScope = errors.New("repository: work order path outside permitted scope")
)

// OrderRejection classifies a refused worker change without exposing its
// content. The factory records only the class and its own bounded summary.
type OrderRejection string

func (e OrderRejection) Error() string {
	return "repository: work order change refused: " + string(e)
}

const (
	// OrderRejectEmpty is a patch that applies but changes no bytes. An empty
	// result is not work and earns no credit.
	OrderRejectEmpty OrderRejection = "empty change"
	// OrderRejectMalformed is a patch that does not apply to the staged base.
	OrderRejectMalformed OrderRejection = "unreadable change"
	// OrderRejectScope is a patch that reaches outside its allowed paths,
	// including either side of a rename and repository control files.
	OrderRejectScope OrderRejection = "path outside permitted scope"
)

// StageOrder starts with a fresh, prepared clone at the authorized commit.
// It verifies each contribution on its own inputs and separately materializes
// the union. An empty set freezes the unmodified base for a first task.
func StageOrder(ctx context.Context, sb sandbox.Sandbox, dest, base string, deltas []OrderDelta) (OrderDelta, error) {
	if !orderOID.MatchString(base) {
		return OrderDelta{}, errOrderGit
	}
	r, err := openOrderRepo(ctx, sb, dest, "")
	if err != nil {
		return OrderDelta{}, err
	}
	defer r.close(ctx)
	if head, err := r.git(ctx, "rev-parse", "HEAD"); err != nil || head != base+"\n" {
		return OrderDelta{}, errOrderGit
	}
	actual := r
	actual.index = ""
	if status, err := actual.git(ctx, "status", "--porcelain", "--ignored", "--untracked-files=all"); err != nil || status != "" {
		return OrderDelta{}, errOrderGit
	}
	tree, err := r.tree(ctx, "rev-parse", base+"^{tree}")
	if err != nil {
		return OrderDelta{}, err
	}
	combined, err := r.assemble(ctx, tree, deltas)
	if err != nil {
		return OrderDelta{}, err
	}
	if combined.OutputTree != tree {
		// Only this final checkout updates the prepared clone's real index.
		if _, err := actual.git(ctx, "read-tree", "-u", "-m", tree, combined.OutputTree); err != nil {
			return OrderDelta{}, err
		}
	}
	// A clean status can hide stale files marked assume-unchanged. Check
	// what the next worker or builder will actually see using a fresh index.
	if got, err := r.snapshot(ctx, combined.OutputTree); err != nil || got != combined.OutputTree {
		return OrderDelta{}, errOrderProof
	}
	return combined, nil
}

// CaptureOrder snapshots committed, unstaged, untracked and ignored writes
// against the frozen input. The worker's HEAD and index are not evidence.
func CaptureOrder(ctx context.Context, sb sandbox.Sandbox, dest string, staged OrderDelta, allowed []string) (OrderDelta, error) {
	if !orderOID.MatchString(staged.OutputTree) || len(staged.ConfigSHA256) != 64 || len(allowed) == 0 {
		return OrderDelta{}, errOrderProof
	}
	r, err := openOrderRepo(ctx, sb, dest, staged.ConfigSHA256)
	if err != nil {
		return OrderDelta{}, err
	}
	defer r.close(ctx)
	output, err := r.snapshot(ctx, staged.OutputTree)
	if err != nil || output == staged.OutputTree {
		return OrderDelta{}, errOrderProof
	}
	return r.delta(ctx, staged.OutputTree, output, allowed)
}

// ApplyOrderPatch replays one worker-proposed patch against the frozen staged
// base in a scratch index and recaptures the authoritative delta. The worker's
// working tree, index and history are never evidence: only the patch's effect
// on the trusted base counts, and only inside the authorized paths. It reports
// an empty, unreadable or out-of-scope change as a typed OrderRejection.
func ApplyOrderPatch(ctx context.Context, sb sandbox.Sandbox, dest string, staged OrderDelta, patch []byte, allowed []string) (OrderDelta, error) {
	if !orderOID.MatchString(staged.OutputTree) || len(staged.ConfigSHA256) != 64 || len(allowed) == 0 {
		return OrderDelta{}, errOrderProof
	}
	if len(patch) == 0 {
		return OrderDelta{}, OrderRejectEmpty
	}
	if len(patch) > orderMaxDiffBytes {
		return OrderDelta{}, OrderRejectMalformed
	}
	r, err := openOrderRepo(ctx, sb, dest, staged.ConfigSHA256)
	if err != nil {
		return OrderDelta{}, err
	}
	defer r.close(ctx)
	file := path.Join(r.scratch, "worker.patch")
	if err := r.sb.WriteFile(ctx, file, patch); err != nil {
		return OrderDelta{}, errOrderGit
	}
	output, err := r.reconstruct(ctx, staged.OutputTree, []string{file})
	if err != nil {
		// Failing to apply against the exact staged tree cannot become credit.
		return OrderDelta{}, OrderRejectMalformed
	}
	if output == staged.OutputTree {
		return OrderDelta{}, OrderRejectEmpty
	}
	delta, err := r.delta(ctx, staged.OutputTree, output, allowed)
	if err != nil {
		if errors.Is(err, errOrderScope) {
			return OrderDelta{}, OrderRejectScope
		}
		return OrderDelta{}, err
	}
	delta.AllowedPaths = slices.Clone(allowed)
	return delta, nil
}

func (r orderRepo) snapshot(ctx context.Context, input string) (string, error) {
	if _, err := r.git(ctx, "read-tree", input); err != nil {
		return "", err
	}
	if _, err := r.git(ctx, "add", "--force", "--all", "--", "."); err != nil {
		return "", err
	}
	return r.tree(ctx, "write-tree")
}

// Work only in a scratch index until all proofs and scopes have passed.
// Replaying a join uses the union of its ancestors, never the concatenation
// of its parents' aggregate patches.
func (r orderRepo) assemble(ctx context.Context, base string, deltas []OrderDelta) (OrderDelta, error) {
	pending := make(map[string]OrderDelta, len(deltas))
	for _, d := range deltas {
		if _, ok := pending[d.ItemID]; ok || d.ItemID == "" || len(d.Patch) == 0 || len(d.Patch) > orderMaxDiffBytes || d.PatchSHA256 != orderHash(d.Patch) {
			return OrderDelta{}, errOrderProof
		}
		pending[d.ItemID] = d
	}
	ids := slices.Sorted(maps.Keys(pending))
	done := map[string]map[string]bool{}
	files := map[string]string{}
	writers := map[string]string{}
	var order, allowed []string
	for len(pending) > 0 {
		id := ""
		for _, next := range ids {
			d, ok := pending[next]
			if ok && !slices.ContainsFunc(d.DependsOn, func(dep string) bool { return done[dep] == nil }) {
				id = next
				break
			}
		}
		if id == "" {
			return OrderDelta{}, errOrderProof
		}
		d := pending[id]
		ancestors := map[string]bool{}
		for _, dep := range d.DependsOn {
			maps.Copy(ancestors, done[dep])
		}
		var inputs []string
		for _, prior := range order {
			if ancestors[prior] {
				inputs = append(inputs, files[prior])
			}
		}
		input, err := r.reconstruct(ctx, base, inputs)
		if err != nil || input != d.InputTree {
			return OrderDelta{}, errOrderProof
		}
		file := path.Join(r.scratch, fmt.Sprintf("delta-%d", len(order)))
		if err := r.sb.WriteFile(ctx, file, d.Patch); err != nil {
			return OrderDelta{}, errOrderGit
		}
		output, err := r.apply(ctx, []string{file})
		if err != nil || output != d.OutputTree || input == output {
			return OrderDelta{}, errOrderProof
		}
		proof, err := r.delta(ctx, input, output, d.AllowedPaths)
		if err != nil {
			return OrderDelta{}, err
		}
		if proof.PatchSHA256 != d.PatchSHA256 || !slices.Equal(proof.Paths, d.Paths) {
			return OrderDelta{}, errOrderProof
		}
		for _, name := range proof.Paths {
			if prior := writers[name]; prior != "" && !ancestors[prior] {
				return OrderDelta{}, errOrderScope
			}
			writers[name] = id
		}
		ancestors[id] = true
		done[id] = ancestors
		files[id] = file
		order = append(order, id)
		allowed = append(allowed, d.AllowedPaths...)
		delete(pending, id)
	}
	var all []string
	for _, id := range order {
		all = append(all, files[id])
	}
	combined, err := r.reconstruct(ctx, base, all)
	if err != nil {
		return OrderDelta{}, err
	}
	return r.delta(ctx, base, combined, allowed)
}

func (r orderRepo) reconstruct(ctx context.Context, base string, files []string) (string, error) {
	if _, err := r.git(ctx, "read-tree", base); err != nil {
		return "", err
	}
	if len(files) == 0 {
		return base, nil
	}
	return r.apply(ctx, files)
}

func (r orderRepo) apply(ctx context.Context, files []string) (string, error) {
	if _, err := r.git(ctx, append([]string{"apply", "--cached", "--whitespace=nowarn", "--"}, files...)...); err != nil {
		return "", err
	}
	return r.tree(ctx, "write-tree")
}

func (r orderRepo) delta(ctx context.Context, input, output string, allowed []string) (OrderDelta, error) {
	d := OrderDelta{InputTree: input, OutputTree: output, AllowedPaths: allowed, ConfigSHA256: r.config}
	if input != output {
		raw, err := r.diff(ctx, input, output, "--raw", "-z")
		if err != nil {
			return OrderDelta{}, err
		}
		// --no-renames turns each move into a deletion and an addition. Check
		// both original names, including spaces, without parsing patch text.
		fields := strings.Split(string(raw), "\x00")
		if len(fields) < 3 || len(fields)%2 != 1 || fields[len(fields)-1] != "" {
			return OrderDelta{}, errOrderProof
		}
		for i := 0; i < len(fields)-1; i += 2 {
			meta := strings.Fields(fields[i])
			name := fields[i+1]
			if len(meta) != 5 || !orderFileMode(strings.TrimPrefix(meta[0], ":")) || !orderFileMode(meta[1]) || !orderPermitted(name, allowed) {
				return OrderDelta{}, errOrderScope
			}
			d.Paths = append(d.Paths, name)
		}
		d.Patch, err = r.diff(ctx, input, output, "--binary", "--full-index")
		if err != nil || len(d.Patch) == 0 {
			return OrderDelta{}, errOrderProof
		}
	}
	d.PatchSHA256 = orderHash(d.Patch)
	return d, nil
}

func orderFileMode(mode string) bool {
	return mode == "000000" || mode == "100644" || mode == "100755"
}

func orderPermitted(name string, allowed []string) bool {
	if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\\r\n\t") {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		switch strings.ToLower(part) {
		case ".git", ".gitconfig", ".gitattributes", ".gitmodules":
			return false
		}
	}
	for _, p := range allowed {
		if name == p || strings.HasPrefix(name, p+"/") {
			return true
		}
	}
	return false
}

func orderHash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

type orderRepo struct {
	sb                          sandbox.Sandbox
	dir, scratch, index, config string
}

func openOrderRepo(ctx context.Context, sb sandbox.Sandbox, dir, config string) (orderRepo, error) {
	if !path.IsAbs(dir) || path.Clean(dir) != dir || dir == "/" {
		return orderRepo{}, errOrderGit
	}
	r := orderRepo{sb: sb, dir: dir, scratch: path.Join(dir, ".git", "order-"+rand.Text())}
	// Inspect the clone before invoking Git. Reject local overrides that are
	// invisible to a tree diff and nested repositories that git add can skip.
	out, err := r.run(ctx, "sh", "-ec", `
test -d .git && test ! -L .git && test -f .git/config && test ! -L .git/config || exit 1
for f in .git/commondir .git/config.worktree .git/info/attributes .git/objects/info/alternates; do
 test ! -e "$f" && test ! -L "$f" || exit 1
done
nested=$(find . -path './.git' -prune -o -iname .git -print -quit)
test -z "$nested"
sha256sum < .git/config`)
	if err != nil || len(out) != 68 || out[64:] != "  -\n" {
		return orderRepo{}, errOrderGit
	}
	r.config = out[:64]
	if config != "" && config != r.config {
		return orderRepo{}, errOrderGit
	}
	if _, err := r.run(ctx, "mkdir", "-m", "700", r.scratch); err != nil {
		return orderRepo{}, err
	}
	r.index = path.Join(r.scratch, "index")
	return r, nil
}

func (r orderRepo) close(ctx context.Context) {
	_, _ = r.run(ctx, "rm", "-rf", "--", r.scratch)
}

// Git output travels through the file channel, avoiding stdout truncation or
// text encoding changes to a binary patch. Verify the bytes after transfer.
func (r orderRepo) diff(ctx context.Context, input, output string, options ...string) ([]byte, error) {
	name := path.Join(r.scratch, "diff")
	args := []string{"diff", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", "--output=" + name}
	args = append(args, options...)
	if _, err := r.git(ctx, append(args, input, output, "--")...); err != nil {
		return nil, err
	}
	sum, err := r.run(ctx, "sh", "-ec", `test "$(stat -c %s "$1")" -le "$2" && sha256sum < "$1"`, "sh", name, strconv.Itoa(orderMaxDiffBytes))
	if err != nil {
		return nil, err
	}
	data, err := r.sb.ReadFile(ctx, name)
	if err != nil || sum != orderHash(data)+"  -\n" {
		return nil, errOrderProof
	}
	return data, nil
}

func (r orderRepo) tree(ctx context.Context, args ...string) (string, error) {
	out, err := r.git(ctx, args...)
	tree := strings.TrimSuffix(out, "\n")
	if err != nil || !orderOID.MatchString(tree) {
		return "", errOrderGit
	}
	return tree, nil
}

func (r orderRepo) git(ctx context.Context, args ...string) (string, error) {
	argv := []string{"git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}
	if r.index != "" {
		argv = append([]string{"GIT_INDEX_FILE=" + r.index}, argv...)
	}
	return r.run(ctx, append(argv, args...)...)
}

func (r orderRepo) run(ctx context.Context, args ...string) (string, error) {
	argv := []string{"env", "-i", "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1"}
	result, err := r.sb.Execute(ctx, sandbox.Command{Dir: r.dir, Argv: append(argv, args...), Timeout: 2 * time.Minute, Description: "verify work order repository"})
	// Never forward command diagnostics, paths or source text to the workflow.
	if err != nil || !result.Succeeded() || result.Stderr != "" {
		return "", errOrderGit
	}
	return result.Stdout, nil
}

// ── approved KTD3 projection staging ────────────────────────────────────────

const (
	orderProjectionMaxFiles = 4096
	orderProjectionMaxBytes = 128 << 20
)

// OrderProjectionFile is one verified file of an approved KTD3 projection.
// Data is the exact permitted content and Digest binds it.
type OrderProjectionFile struct {
	Path   string
	Digest string
	Data   []byte
}

// OrderProjectedBase is one projection materialized as a single-commit Git
// base. The commit is synthetic and local to the staging guest: it carries the
// approved files only, with no history, remote or submodule content. Manifest
// binds the exact path and content digest set.
type OrderProjectedBase struct {
	Commit       string
	Tree         string
	ConfigSHA256 string
	Manifest     string
}

// PrepareOrderProjection writes one approved projection into a fresh Git
// repository and commits it as the attempt's staginng base. Every path, digest
// and byte is rechecked before the commit; ignored files are force-added so the
// staged tree equals the manifest. The returned commit is then usable with
// StageOrder for the dependency deltas.
func PrepareOrderProjection(ctx context.Context, sb sandbox.Sandbox, dest string, files []OrderProjectionFile) (OrderProjectedBase, error) {
	var base OrderProjectedBase
	if !path.IsAbs(dest) || path.Clean(dest) != dest || dest == "/" {
		return base, errOrderGit
	}
	if len(files) == 0 || len(files) > orderProjectionMaxFiles {
		return base, OrderRejection("empty or oversized projection")
	}
	seen := map[string]bool{}
	var total int64
	manifest := make([]string, 0, len(files))
	for _, file := range files {
		if !projectionPathOK(file.Path) || seen[file.Path] || len(file.Digest) != 71 ||
			!strings.HasPrefix(file.Digest, "sha256:") || "sha256:"+orderHash(file.Data) != file.Digest {
			return base, OrderRejection("unbound or duplicate projection file")
		}
		total += int64(len(file.Data))
		if total > orderProjectionMaxBytes {
			return base, OrderRejection("oversized projection")
		}
		seen[file.Path] = true
		manifest = append(manifest, file.Path+"\x00"+file.Digest)
	}
	slices.Sort(manifest)
	base.Manifest = "sha256:" + orderHash([]byte(strings.Join(manifest, "\n")))
	if exec, err := sb.Execute(ctx, sandbox.Command{Argv: []string{"mkdir", "-p", "--", dest}, Description: "create projected base"}); err != nil || !exec.Succeeded() {
		return OrderProjectedBase{}, errOrderGit
	}
	init, err := sb.Execute(ctx, sandbox.Command{
		Argv:        []string{"env", "-i", "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "git", "init", "-q", dest},
		Description: "initialize projected base",
	})
	if err != nil || !init.Succeeded() {
		return OrderProjectedBase{}, errOrderGit
	}
	for _, file := range files {
		if err := sb.WriteFile(ctx, path.Join(dest, file.Path), file.Data); err != nil {
			return OrderProjectedBase{}, errOrderGit
		}
	}
	r, err := openOrderRepo(ctx, sb, dest, "")
	if err != nil {
		return OrderProjectedBase{}, err
	}
	defer r.close(ctx)
	// Commit through the repository's real index so the checkout git status and
	// StageOrder inspect is clean. The scratch index exists only for proofs.
	actual := r
	actual.index = ""
	if _, err = actual.git(ctx, "add", "--force", "--all", "--", "."); err != nil {
		return OrderProjectedBase{}, err
	}
	if _, err = actual.git(ctx, "-c", "user.name=esf-projection", "-c", "user.email=projection@localhost", "commit", "-qm", "projected base"); err != nil {
		return OrderProjectedBase{}, err
	}
	if status, err := actual.git(ctx, "status", "--porcelain", "--ignored", "--untracked-files=all"); err != nil || status != "" {
		return OrderProjectedBase{}, errOrderProof
	}
	base.Commit, base.ConfigSHA256 = "", r.config
	if base.Tree, err = actual.tree(ctx, "rev-parse", "HEAD^{tree}"); err != nil {
		return OrderProjectedBase{}, err
	}
	if base.Commit, err = actual.tree(ctx, "rev-parse", "HEAD"); err != nil {
		return OrderProjectedBase{}, err
	}
	return base, nil
}

// projectionPathOK rechecks the projected path class. It never widens what the
// projection manifest already selected.
func projectionPathOK(name string) bool {
	if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\\x00\r\n\t") {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		switch strings.ToLower(part) {
		case ".git", ".gitconfig", ".gitattributes", ".gitmodules":
			return false
		}
	}
	return true
}
