package factory

// V2 discovery implements KTD3's source preparation for one accepted request:
// enrollment and the operator's readable envelope are checked before any
// source is touched, the readable set is materialized as a pinned, read-only
// projection, and the discovery planner sees only that projection. Source text
// is untrusted data. A read outside the manifest is denied and recorded; it
// never widens the readable set. Truncated or denied reads mark the discovery
// incomplete instead.
//
// The coordinator's signed reservation lives in the V2 journal under the
// "discovery" unit key; the read-only execution job is the V2DiscoveryPlanner
// behind V2DiscoverySources. Both interfaces keep the split explicit so the
// deployment adapter can run the planner in an isolated planning sandbox while
// this file owns the evidence rules.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/repository"
)

const (
	V2DiscoveryEnvelopeSchema = "esf/order/discovery/envelope/v2"
	V2DiscoveryResultSchema   = "esf/order/discovery/v2"
	V2DiscoveryDraftSchema    = "esf/order/discovery/draft/v2"

	v2DiscoveryUnit        = "discovery"
	v2DiscoveryStateSchema = "esf/order/discovery/state/v2"
	v2DiscoveryInputSchema = "esf/order/discovery/input/v2"

	v2DiscoveryDefaultFiles     = 256
	v2DiscoveryDefaultFileBytes = 1 << 20
	v2DiscoveryDefaultTotal     = 8 << 20
	v2DiscoveryDefaultRead      = 64 << 10
	v2DiscoveryDefaultReadTotal = 4 << 20

	v2DiscoveryMaxFiles       = 4096
	v2DiscoveryMaxFileBytes   = 64 << 20
	v2DiscoveryMaxTotalBytes  = 128 << 20
	v2DiscoveryMaxReadBytes   = 1 << 20
	v2DiscoveryMaxReadTotal   = 64 << 20
	v2DiscoveryMaxRequest     = 1 << 20
	v2DiscoveryMaxCitations   = 256
	v2DiscoveryMaxFindings    = 64
	v2DiscoveryMaxQuestions   = 64
	v2DiscoveryMaxAssumptions = 64
	v2DiscoveryMaxTasks       = 64
	v2DiscoveryMaxText        = 4096
	v2DiscoveryMaxOmissions   = 64
	v2DiscoveryMaxReasons     = 32
	v2DiscoveryMaxDiscards    = 16
	v2DiscoveryMaxFailures    = 8
	v2DiscoveryMaxDenied      = 16
)

var (
	// ErrV2DiscoverySuperseded reports evidence or a draft produced for inputs
	// that have since changed. The old attempt stays charged in the journal and
	// a fresh discovery is required for the current inputs.
	ErrV2DiscoverySuperseded = errors.New("V2 discovery superseded by a changed input")
	// ErrV2DiscoveryEvidence reports discovery or draft output that cannot be
	// bound to the materialized projection.
	ErrV2DiscoveryEvidence = errors.New("V2 discovery evidence rejected")
	// ErrV2DiscoveryReadDenied reports a read outside the projection manifest.
	ErrV2DiscoveryReadDenied = errors.New("V2 discovery source read denied")
	// ErrV2DiscoveryBusy reports an outstanding discovery reservation.
	ErrV2DiscoveryBusy = errors.New("V2 discovery attempt already reserved")
)

// V2DiscoveryRepository is one enrolled repository and its readable envelope.
type V2DiscoveryRepository struct {
	Key           string   `json:"key"`
	Source        string   `json:"source"`
	Base          string   `json:"base"`
	Slug          string   `json:"slug,omitempty"`
	Mirror        string   `json:"mirror,omitempty"`
	Roots         []string `json:"roots,omitempty"`
	Exclude       []string `json:"exclude,omitempty"`
	MaxFiles      int      `json:"max_files,omitempty"`
	MaxFileBytes  int64    `json:"max_file_bytes,omitempty"`
	MaxTotalBytes int64    `json:"max_total_bytes,omitempty"`
}

// V2DiscoveryEnvelope is the operator-defined readable set for one discovery
// run. It is derived from enrollment before source access and sealed so later
// changes to the operator policy supersede its evidence.
type V2DiscoveryEnvelope struct {
	Schema       string                           `json:"schema"`
	Project      string                           `json:"project"`
	PolicyDigest string                           `json:"policy_digest"`
	Repositories map[string]V2DiscoveryRepository `json:"repositories"`
	MaxReadBytes int                              `json:"max_read_bytes"`
	MaxReadTotal int64                            `json:"max_read_total"`
	Digest       string                           `json:"digest"`
}

// Seal binds the envelope to its canonical bytes.
func (e *V2DiscoveryEnvelope) Seal() {
	c := *e
	c.Digest = ""
	e.Digest = digestOf(c)
}

// Sealed reports whether the stored digest still matches the envelope.
func (e V2DiscoveryEnvelope) Sealed() bool {
	c := e
	c.Digest = ""
	return e.Digest != "" && e.Digest == digestOf(c)
}

// V2DiscoveryOptions is the operator's per-run choice inside its enrolled
// envelope. It can narrow the readable set and set bounds; it can never add a
// repository that enrollment does not already permit.
type V2DiscoveryOptions struct {
	Roots         map[string][]string
	Exclude       map[string][]string
	Mirrors       map[string]string
	MaxFiles      int
	MaxFileBytes  int64
	MaxTotalBytes int64
	MaxReadBytes  int
	MaxReadTotal  int64
}

type v2DiscoveryBounds struct {
	files, readBytes                 int
	fileBytes, totalBytes, readTotal int64
}

func v2DiscoveryBoundsFor(opts V2DiscoveryOptions) (v2DiscoveryBounds, error) {
	b := v2DiscoveryBounds{
		files: opts.MaxFiles, fileBytes: opts.MaxFileBytes, totalBytes: opts.MaxTotalBytes,
		readBytes: opts.MaxReadBytes, readTotal: opts.MaxReadTotal,
	}
	if b.files == 0 {
		b.files = v2DiscoveryDefaultFiles
	}
	if b.fileBytes == 0 {
		b.fileBytes = v2DiscoveryDefaultFileBytes
	}
	if b.totalBytes == 0 {
		b.totalBytes = v2DiscoveryDefaultTotal
	}
	if b.readBytes == 0 {
		b.readBytes = v2DiscoveryDefaultRead
	}
	if b.readTotal == 0 {
		b.readTotal = v2DiscoveryDefaultReadTotal
	}
	if b.files < 1 || b.files > v2DiscoveryMaxFiles ||
		b.fileBytes < 1 || b.fileBytes > v2DiscoveryMaxFileBytes ||
		b.totalBytes < b.fileBytes || b.totalBytes > v2DiscoveryMaxTotalBytes ||
		b.readBytes < 1 || b.readBytes > v2DiscoveryMaxReadBytes ||
		b.readTotal < int64(b.readBytes) || b.readTotal > v2DiscoveryMaxReadTotal {
		return v2DiscoveryBounds{}, errors.New("invalid V2 discovery bounds")
	}
	return b, nil
}

// discoveryPolicyDigest binds evidence to the project and repository
// enrollment only, so a catalog or check change does not invalidate source
// evidence that is still accurate.
func (d *V2Desk) discoveryPolicyDigest() string {
	return digestOf(struct {
		Project      string
		Repositories map[string]OrderRepository
	}{d.policy.Project, d.policy.Repositories})
}

// DiscoveryEnvelope derives the readable envelope from the operator's enrolled
// repositories. It checks enrollment, the pinned base, the verified provider
// mapping and registered canonical host paths before any source access.
func (d *V2Desk) DiscoveryEnvelope(opts V2DiscoveryOptions) (V2DiscoveryEnvelope, error) {
	env := V2DiscoveryEnvelope{
		Schema: V2DiscoveryEnvelopeSchema, Project: d.policy.Project,
		PolicyDigest: d.discoveryPolicyDigest(), Repositories: map[string]V2DiscoveryRepository{},
	}
	if len(d.policy.Repositories) == 0 {
		return V2DiscoveryEnvelope{}, errors.New("V2 discovery has no enrolled repositories")
	}
	bounds, err := v2DiscoveryBoundsFor(opts)
	if err != nil {
		return V2DiscoveryEnvelope{}, err
	}
	env.MaxReadBytes, env.MaxReadTotal = bounds.readBytes, bounds.readTotal
	host, err := forge.ProviderRepositoryHost(d.cfg.ForgeConnector.GitHub.APIBaseURL)
	if err != nil {
		return V2DiscoveryEnvelope{}, err
	}
	for _, key := range slices.Sorted(maps.Keys(d.policy.Repositories)) {
		repo := d.policy.Repositories[key]
		if !orderName.MatchString(key) {
			return V2DiscoveryEnvelope{}, errors.New("invalid V2 discovery repository name")
		}
		if !slices.Contains(d.cfg.Orders.Repositories, repo.Source) {
			return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery repository %q is not enrolled", key)
		}
		if !pinnedOrderRevision.MatchString(repo.Base) {
			return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery repository %q base is not a pinned commit", key)
		}
		entry := V2DiscoveryRepository{
			Key: key, Source: repo.Source, Base: repo.Base, Slug: repo.Slug,
			Roots: slices.Clone(opts.Roots[key]), Exclude: slices.Clone(opts.Exclude[key]),
			MaxFiles: bounds.files, MaxFileBytes: bounds.fileBytes, MaxTotalBytes: bounds.totalBytes,
		}
		for _, group := range [][]string{entry.Roots, entry.Exclude} {
			for _, name := range group {
				if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\\x00\r\n\t") {
					return V2DiscoveryEnvelope{}, errors.New("unsafe V2 discovery readable path")
				}
			}
		}
		if strings.HasPrefix(repo.Source, "local:") {
			entry.Mirror = ""
			dir := strings.TrimPrefix(repo.Source, "local:")
			if !slices.Contains(d.cfg.Repositories.LocalPaths, dir) {
				return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery repository %q is not a registered local source", key)
			}
			if resolved, resolveErr := filepath.EvalSymlinks(dir); resolveErr != nil || resolved != dir {
				return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery repository %q is not a canonical registered path", key)
			}
			if repo.Slug != "" {
				// A local enrollment may still carry the provider identity used
				// for visibility; it must be a valid mapping, never free text.
				if _, err = forge.ResolveRepositoryIdentity(dir, repo.Slug, host); err != nil {
					return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery repository %q has an unverified provider mapping", key)
				}
			}
		} else {
			if _, err = forge.ResolveRepositoryIdentity(repo.Source, repo.Slug, host); err != nil || repo.Slug == "" {
				return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery repository %q has no verified provider mapping", key)
			}
			entry.Mirror = opts.Mirrors[key]
			if entry.Mirror == "" {
				return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery repository %q requires a registered staging mirror", key)
			}
			if !slices.Contains(d.cfg.Repositories.LocalPaths, entry.Mirror) {
				return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery staging mirror for %q is not registered", key)
			}
			if resolved, resolveErr := filepath.EvalSymlinks(entry.Mirror); resolveErr != nil || resolved != entry.Mirror {
				return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery staging mirror for %q is not canonical", key)
			}
		}
		env.Repositories[key] = entry
	}
	for key := range opts.Roots {
		if _, ok := env.Repositories[key]; !ok {
			return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery readable roots name unknown repository %q", key)
		}
	}
	for key := range opts.Exclude {
		if _, ok := env.Repositories[key]; !ok {
			return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery exclusions name unknown repository %q", key)
		}
	}
	for key := range opts.Mirrors {
		if _, ok := env.Repositories[key]; !ok {
			return V2DiscoveryEnvelope{}, fmt.Errorf("V2 discovery mirror names unknown repository %q", key)
		}
	}
	env.Seal()
	return env, nil
}

// V2DiscoverySources materializes the pinned projection for one enrolled
// repository. The coordinator calls it only after DiscoveryEnvelope passes.
type V2DiscoverySources interface {
	Project(ctx context.Context, repo V2DiscoveryRepository) (repository.Projection, error)
}

// V2HostSources is the host-side adapter for operator-registered local sources
// and staging mirrors. Remote fetching belongs to the separate trusted staging
// service, which populates the mirror before discovery runs.
type V2HostSources struct{ Provider *repository.Provider }

// Project materializes one enrolled repository through the shared projection
// preparation used by discovery, tasks and assembly.
func (s V2HostSources) Project(ctx context.Context, repo V2DiscoveryRepository) (repository.Projection, error) {
	if s.Provider == nil {
		return repository.Projection{}, errors.New("V2 discovery has no repository provider")
	}
	req := repository.ProjectionRequest{
		Kind: repository.SourceLocal, Revision: repo.Base,
		Roots: repo.Roots, Exclude: repo.Exclude,
		MaxFiles: repo.MaxFiles, MaxFileBytes: repo.MaxFileBytes, MaxTotalBytes: repo.MaxTotalBytes,
	}
	if repo.Mirror != "" {
		req.LocalPath, req.ExpectOrigin = repo.Mirror, repo.Source
	} else {
		req.LocalPath = strings.TrimPrefix(repo.Source, "local:")
	}
	return s.Provider.Project(ctx, req)
}

// V2DiscoveryInput is the trusted request context. Instructions found in
// repository text never appear here and cannot alter it.
type V2DiscoveryInput struct {
	Order          string   `json:"order"`
	Project        string   `json:"project"`
	Request        string   `json:"request"`
	PolicyDigest   string   `json:"policy_digest"`
	EnvelopeDigest string   `json:"envelope_digest"`
	InputDigest    string   `json:"input_digest"`
	Repositories   []string `json:"repositories"`
}

// V2DiscoverySource is the read-only view a planner receives for one
// repository. Reads are bounded, manifest-bound and one-way: no method widens
// the readable set or exposes Git history.
type V2DiscoverySource struct {
	Repository string
	Revision   string
	TreeDigest string
	Omissions  []string
	Truncated  bool

	proj     *repository.Projection
	files    map[string]repository.ProjectionFile
	maxRead  int
	maxTotal int64

	mu     sync.Mutex
	read   int64
	cut    []string
	denied []string
}

func newV2DiscoverySource(repo V2DiscoveryRepository, proj *repository.Projection, maxRead int, maxTotal int64) *V2DiscoverySource {
	files := make(map[string]repository.ProjectionFile, len(proj.Files))
	for _, file := range proj.Files {
		files[file.Path] = file
	}
	return &V2DiscoverySource{
		Repository: repo.Key, Revision: repo.Base, TreeDigest: proj.TreeDigest,
		Omissions: slices.Clone(proj.Omissions), Truncated: proj.Truncated,
		proj: proj, files: files, maxRead: maxRead, maxTotal: maxTotal,
	}
}

// Files returns the bounded manifest the planner may cite.
func (s *V2DiscoverySource) Files() []repository.ProjectionFile {
	out := make([]repository.ProjectionFile, 0, len(s.files))
	for _, file := range s.files {
		out = append(out, file)
	}
	slices.SortFunc(out, func(a, b repository.ProjectionFile) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// Read returns one permitted file. A path outside the manifest is denied and
// recorded. Content is cut at the read bounds; a cut is recorded so the
// discovery cannot claim completeness.
func (s *V2DiscoverySource) Read(name string) ([]byte, error) {
	entry, ok := s.files[name]
	if !ok || !fs.ValidPath(name) {
		s.recordDenial(name)
		return nil, fmt.Errorf("%w: %q is outside the readable projection", ErrV2DiscoveryReadDenied, name)
	}
	data, err := s.proj.Read(name)
	if err != nil {
		s.recordDenial(name)
		return nil, err
	}
	limit := len(data)
	s.mu.Lock()
	if s.maxTotal > 0 && s.read+int64(limit) > s.maxTotal {
		limit = max(int(s.maxTotal-s.read), 0)
		s.recordCutLocked("discovery read budget exhausted for " + s.Repository)
	} else if s.maxRead > 0 && limit > s.maxRead {
		limit = s.maxRead
		s.recordCutLocked("read of " + entry.Path + " was truncated")
	}
	s.read += int64(limit)
	s.mu.Unlock()
	if limit < len(data) {
		return slices.Clone(data[:limit]), nil
	}
	return data, nil
}

// Denied returns the paths this planner tried to read outside the manifest.
func (s *V2DiscoverySource) Denied() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.denied)
}

// TruncationReasons returns the bounded description of every cut read.
func (s *V2DiscoverySource) TruncationReasons() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.cut)
}

func (s *V2DiscoverySource) recordCutLocked(reason string) {
	if slices.Contains(s.cut, reason) || len(s.cut) >= v2DiscoveryMaxReasons {
		return
	}
	s.cut = append(s.cut, reason)
}

func (s *V2DiscoverySource) recordDenial(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.denied) >= v2DiscoveryMaxDenied || slices.Contains(s.denied, name) {
		return
	}
	s.denied = append(s.denied, name)
}

// V2DiscoveryCitationDraft is the planner's reference into the projection. The
// coordinator resolves the repository revision and digest itself; a planner
// cannot invent either.
type V2DiscoveryCitationDraft struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	StartLine  int    `json:"start_line,omitempty"`
	EndLine    int    `json:"end_line,omitempty"`
}

// V2DiscoveryFinding is one affected behavior or consumer the planner cites.
type V2DiscoveryFinding struct {
	ID           string   `json:"id"`
	Summary      string   `json:"summary"`
	Repositories []string `json:"repositories,omitempty"`
	Citations    []int    `json:"citations,omitempty"`
}

// V2DiscoveryQuestion is one unresolved question, with the evidence behind it.
type V2DiscoveryQuestion struct {
	ID        string `json:"id"`
	Question  string `json:"question"`
	Citations []int  `json:"citations,omitempty"`
}

// V2DiscoveryProposal is untrusted planner output. Every citation is checked
// against the materialized projection before it becomes evidence.
type V2DiscoveryProposal struct {
	Findings    []V2DiscoveryFinding       `json:"findings,omitempty"`
	Citations   []V2DiscoveryCitationDraft `json:"citations,omitempty"`
	Assumptions []string                   `json:"assumptions,omitempty"`
	Unresolved  []V2DiscoveryQuestion      `json:"unresolved,omitempty"`
}

// V2DiscoveryPlanner is the pinned read-only planning job. It receives only
// bounded projections and trusted request context.
type V2DiscoveryPlanner interface {
	Discover(ctx context.Context, in V2DiscoveryInput, sources []*V2DiscoverySource) (V2DiscoveryProposal, error)
}

// V2DiscoverySourceEvidence binds the projection actually read to the result.
type V2DiscoverySourceEvidence struct {
	Repository string                      `json:"repository"`
	Revision   string                      `json:"revision"`
	TreeDigest string                      `json:"tree_digest"`
	Files      []repository.ProjectionFile `json:"files"`
	Omissions  []string                    `json:"omissions,omitempty"`
	Truncated  bool                        `json:"truncated,omitempty"`
}

// V2DiscoveryCitation is a verified reference: repository, pinned revision,
// path, content digest and line span.
type V2DiscoveryCitation struct {
	Repository string `json:"repository"`
	Revision   string `json:"revision"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	StartLine  int    `json:"start_line,omitempty"`
	EndLine    int    `json:"end_line,omitempty"`
}

// V2DiscoveryResult is the durable evidence record. Its digest binds the exact
// projection and planner output that later proposal compilation consumes.
type V2DiscoveryResult struct {
	Schema            string                      `json:"schema"`
	Order             string                      `json:"order"`
	Project           string                      `json:"project"`
	InputDigest       string                      `json:"input_digest"`
	PolicyDigest      string                      `json:"policy_digest"`
	EnvelopeDigest    string                      `json:"envelope_digest"`
	Sources           []V2DiscoverySourceEvidence `json:"sources"`
	Citations         []V2DiscoveryCitation       `json:"citations"`
	Findings          []V2DiscoveryFinding        `json:"findings,omitempty"`
	Assumptions       []string                    `json:"assumptions,omitempty"`
	Unresolved        []V2DiscoveryQuestion       `json:"unresolved,omitempty"`
	Omissions         []string                    `json:"omissions,omitempty"`
	Incomplete        bool                        `json:"incomplete,omitempty"`
	IncompleteReasons []string                    `json:"incomplete_reasons,omitempty"`
	Digest            string                      `json:"digest"`
}

// Seal binds the result to its canonical bytes.
func (r *V2DiscoveryResult) Seal() {
	c := *r
	c.Digest = ""
	r.Digest = digestOf(c)
}

// Sealed reports whether the stored digest still matches the result.
func (r V2DiscoveryResult) Sealed() bool {
	c := r
	c.Digest = ""
	return r.Digest != "" && r.Digest == digestOf(c)
}

// V2DiscoveryDraftTask is one proposed work item bound to sealed evidence.
type V2DiscoveryDraftTask struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Summary    string `json:"summary"`
	Citations  []int  `json:"citations,omitempty"`
}

// V2DiscoveryDraft is the proposal compiled from one discovery result. The
// digests bind it to that evidence and to the inputs it was planned for.
type V2DiscoveryDraft struct {
	Schema          string                 `json:"schema"`
	Order           string                 `json:"order"`
	DiscoveryDigest string                 `json:"discovery_digest"`
	InputDigest     string                 `json:"input_digest"`
	Tasks           []V2DiscoveryDraftTask `json:"tasks"`
	Digest          string                 `json:"digest"`
}

// Seal binds the draft to its canonical bytes.
func (x *V2DiscoveryDraft) Seal() {
	c := *x
	c.Digest = ""
	x.Digest = digestOf(c)
}

// Sealed reports whether the stored digest still matches the draft.
func (x V2DiscoveryDraft) Sealed() bool {
	c := x
	c.Digest = ""
	return x.Digest != "" && x.Digest == digestOf(c)
}

// V2DiscoveryDraftPlanner compiles a draft from sealed evidence only. It gets
// no source view, so publishing cannot widen read access. The returned draft
// must carry DiscoveryDigest and InputDigest exactly as supplied in the sealed
// result; the coordinator refuses a draft whose claims differ, so a modified
// draft cannot be published under a valid discovery.
type V2DiscoveryDraftPlanner interface {
	Draft(ctx context.Context, result V2DiscoveryResult) (V2DiscoveryDraft, error)
}

// V2DiscoveryDiscard records that an attempt or draft was superseded. The old
// journal action remains charged; only this compact reference is retained.
type V2DiscoveryDiscard struct {
	InputDigest    string    `json:"input_digest"`
	ResultDigest   string    `json:"result_digest,omitempty"`
	ProposalDigest string    `json:"proposal_digest,omitempty"`
	Reason         string    `json:"reason"`
	At             time.Time `json:"at"`
}

// V2DiscoveryFailure records a failed attempt by cause digest only, so planner
// diagnostics and source text never enter durable state.
type V2DiscoveryFailure struct {
	InputDigest string    `json:"input_digest"`
	CauseDigest string    `json:"cause_digest"`
	At          time.Time `json:"at"`
}

// V2DiscoveryState is the discovery unit state stored under the V2 journal's
// generic unit key.
type V2DiscoveryState struct {
	Schema      string              `json:"schema"`
	Envelope    V2DiscoveryEnvelope `json:"envelope"`
	InputDigest string              `json:"input_digest"`
	Pending     string              `json:"pending,omitempty"`
	// Result is retained for audit after a change, but it is current only when
	// Result.InputDigest matches the recomputed input digest.
	Result V2DiscoveryResult `json:"result"`
	// Draft is empty after a superseded draft was discarded. A consumer must
	// require a sealed draft bound to the current input digest.
	Draft    V2DiscoveryDraft     `json:"draft"`
	Discards []V2DiscoveryDiscard `json:"discards,omitempty"`
	Failures []V2DiscoveryFailure `json:"failures,omitempty"`
	// Usage binds the signed planning measurement to the sealed discovery and
	// draft result. The budget ledger remains authoritative for settlement.
	Usage []V2PlanningUsage `json:"usage,omitempty"`
}

// V2PlanningUsage is the compact usage binding recorded with a discovery,
// draft or proposal result. UsageDigest is the digest of the signed OrderUsage
// measurement reported by the observer meter.
type V2PlanningUsage struct {
	EffectID      string    `json:"effect_id"`
	Stage         string    `json:"stage"`
	Status        string    `json:"status"`
	UsageDigest   string    `json:"usage_digest,omitempty"`
	SettledMicros int64     `json:"settled_micros,omitempty"`
	At            time.Time `json:"at"`
}

// V2DiscoveryUsageReporter is implemented by a planning adapter that records
// signed usage for its program run. Discover and PublishDiscoveryDraft copy
// the bounded report into the durable result state.
type V2DiscoveryUsageReporter interface {
	PlanningUsage() []V2PlanningUsage
}

func appendPlanningUsage(list []V2PlanningUsage, usage []V2PlanningUsage) []V2PlanningUsage {
	for _, entry := range usage {
		replaced := false
		for i := range list {
			if list[i].EffectID == entry.EffectID {
				list[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			list = append(list, entry)
		}
	}
	if len(list) > 16 {
		list = list[len(list)-16:]
	}
	return list
}

type v2DiscoveryInput struct {
	Schema         string   `json:"schema"`
	RequestDigest  string   `json:"request_digest"`
	Contributions  []string `json:"contributions,omitempty"`
	PolicyDigest   string   `json:"policy_digest"`
	EnvelopeDigest string   `json:"envelope_digest"`
	Digest         string   `json:"digest"`
}

// DiscoveryStatus returns the stored discovery state, or a zero state when the
// order has no discovery yet.
func (d *V2Desk) DiscoveryStatus(id string) (V2DiscoveryState, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return V2DiscoveryState{}, err
	}
	var state V2DiscoveryState
	if err = order.Unit(v2DiscoveryUnit, &state); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return V2DiscoveryState{}, nil
		}
		return V2DiscoveryState{}, err
	}
	return state, nil
}

// Discover runs one bounded discovery attempt for the order's current inputs.
// It reserves the attempt in the signed journal before touching a source, so a
// crash or a superseded result still accounts for the work.
func (d *V2Desk) Discover(ctx context.Context, id string, ev V2Event, opts V2DiscoveryOptions, sources V2DiscoverySources, planner V2DiscoveryPlanner) (V2DiscoveryResult, V2Receipt, error) {
	var result V2DiscoveryResult
	var receipt V2Receipt
	if sources == nil || planner == nil {
		return result, receipt, errors.New("V2 discovery needs a source preparer and a planner")
	}
	if err := ev.Validate(); err != nil {
		return result, receipt, err
	}
	if ev.Project != d.policy.Project || ev.Action != "discover" {
		return result, receipt, errors.New("invalid V2 discovery event")
	}
	// Enrollment and the readable envelope are fixed before any source access.
	env, err := d.DiscoveryEnvelope(opts)
	if err != nil {
		return result, receipt, err
	}
	order, _, err := d.Load(id)
	if err != nil {
		return result, receipt, err
	}
	if order.Stage != V2StageIntake && order.Stage != V2StageDraft {
		return result, receipt, errors.New("V2 order is not awaiting discovery")
	}
	request, err := v2OrderRequest(order)
	if err != nil {
		return result, receipt, err
	}
	input, err := d.discoveryInput(order, env, request)
	if err != nil {
		return result, receipt, err
	}
	// Reserve before external work. A repeated event returns the recorded
	// reservation instead of a second charge.
	receipt, err = d.Update(id, ev, func(o *V2Order) (string, error) {
		var state V2DiscoveryState
		unitErr := o.Unit(v2DiscoveryUnit, &state)
		if unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
			return "", unitErr
		}
		current, inputErr := d.discoveryInputFor(o, env)
		if inputErr != nil {
			return "", inputErr
		}
		if state.Pending == "" && state.Result.Digest != "" && state.Result.InputDigest == current.Digest {
			return "discovered", nil
		}
		if state.Pending != "" && state.Pending != ev.ID {
			return "", ErrV2DiscoveryBusy
		}
		state.Schema = v2DiscoveryStateSchema
		state.Envelope = env
		state.InputDigest = current.Digest
		state.Pending = ev.ID
		if putErr := o.PutUnit(v2DiscoveryUnit, state); putErr != nil {
			return "", putErr
		}
		return "reserved", nil
	})
	if err != nil {
		return result, receipt, err
	}
	// Reload: a replayed event must not rerun the read-only job when its result
	// is already durable.
	order, _, err = d.Load(id)
	if err != nil {
		return result, receipt, err
	}
	var state V2DiscoveryState
	if unitErr := order.Unit(v2DiscoveryUnit, &state); unitErr != nil {
		if errors.Is(unitErr, os.ErrNotExist) {
			return result, receipt, errors.New("V2 discovery reservation was not recorded")
		}
		return result, receipt, unitErr
	}
	if state.Pending == "" && state.Result.Digest != "" && state.Result.InputDigest == input.Digest {
		if !state.Result.Sealed() {
			return result, receipt, fmt.Errorf("%w: stored discovery digest mismatch", ErrV2DiscoveryEvidence)
		}
		if got, ok := order.Actions[ev.ID+"-result"]; ok {
			return state.Result, got, nil
		}
		return state.Result, receipt, nil
	}
	if state.Pending == "" {
		// The reservation for this event was already settled (failed or
		// superseded). Its usage stays recorded; a new attempt needs a new
		// signed event rather than a silent second charge.
		return result, receipt, errors.New("V2 discovery attempt already settled; reserve a new attempt")
	}
	if state.Pending != ev.ID {
		return result, receipt, ErrV2DiscoveryBusy
	}
	if state.InputDigest != input.Digest {
		d.settleDiscoverySuperseded(id, ev, state)
		return result, receipt, ErrV2DiscoverySuperseded
	}
	// A contribution may have arrived between the reservation and the source
	// work. Stop before reading anything: the attempt is charged and the
	// planner must run again for the current inputs.
	current, err := d.discoveryInputFor(&order, state.Envelope)
	if err != nil {
		return result, receipt, err
	}
	if current.Digest != state.InputDigest {
		d.settleDiscoverySuperseded(id, ev, state)
		return result, receipt, ErrV2DiscoverySuperseded
	}

	projections := make(map[string]*repository.Projection, len(state.Envelope.Repositories))
	defer func() {
		for _, projection := range projections {
			_ = projection.Close()
		}
	}()
	var views []*V2DiscoverySource
	repositories := make([]string, 0, len(state.Envelope.Repositories))
	for _, key := range slices.Sorted(maps.Keys(state.Envelope.Repositories)) {
		repo := state.Envelope.Repositories[key]
		projection, projectErr := sources.Project(ctx, repo)
		if projectErr != nil {
			d.settleDiscoveryFailure(id, ev, state, projectErr)
			return result, receipt, projectErr
		}
		if projection.Revision != repo.Base || !evidenceDigestShapePattern.MatchString(projection.TreeDigest) {
			_ = projection.Close()
			evidenceErr := fmt.Errorf("%w: projected source does not match its pinned base", ErrV2DiscoveryEvidence)
			d.settleDiscoveryFailure(id, ev, state, evidenceErr)
			return result, receipt, evidenceErr
		}
		projections[key] = &projection
		views = append(views, newV2DiscoverySource(repo, &projection, state.Envelope.MaxReadBytes, state.Envelope.MaxReadTotal))
		repositories = append(repositories, key)
	}

	proposal, err := planner.Discover(ctx, V2DiscoveryInput{
		Order: id, Project: d.policy.Project, Request: request,
		PolicyDigest: state.Envelope.PolicyDigest, EnvelopeDigest: state.Envelope.Digest,
		InputDigest: state.InputDigest, Repositories: repositories,
	}, views)
	if err != nil {
		d.settleDiscoveryFailure(id, ev, state, err)
		return result, receipt, err
	}
	var usage []V2PlanningUsage
	if reporter, ok := planner.(V2DiscoveryUsageReporter); ok {
		usage = appendPlanningUsage(nil, reporter.PlanningUsage())
	}
	result, err = d.sealDiscoveryResult(order, state.Envelope, state.InputDigest, views, proposal)
	if err != nil {
		d.settleDiscoveryFailure(id, ev, state, err)
		return result, receipt, err
	}
	record, err := NewV2Event("discovery", ev.Principal, d.policy.Project, ev.At, map[string]string{
		"attempt": ev.ID, "result": result.Digest,
	})
	if err != nil {
		return result, receipt, err
	}
	if err = record.WithEventID(ev.ID + "-result"); err != nil {
		return result, receipt, err
	}
	receipt, err = d.Update(id, record, func(o *V2Order) (string, error) {
		var stored V2DiscoveryState
		if unitErr := o.Unit(v2DiscoveryUnit, &stored); unitErr != nil {
			return "", unitErr
		}
		if stored.Pending != ev.ID {
			return "", ErrV2DiscoveryBusy
		}
		now, inputErr := d.discoveryInputFor(o, stored.Envelope)
		if inputErr != nil {
			return "", inputErr
		}
		if now.Digest != stored.InputDigest || now.Digest != result.InputDigest {
			prior := stored.Draft.Digest
			stored.Pending = ""
			stored.Draft = V2DiscoveryDraft{}
			stored.Discards = appendDiscoveryDiscard(stored.Discards, V2DiscoveryDiscard{
				InputDigest: now.Digest, ResultDigest: result.Digest, ProposalDigest: prior,
				Reason: "input changed before the discovery result was recorded", At: ev.At.UTC(),
			})
			if putErr := o.PutUnit(v2DiscoveryUnit, stored); putErr != nil {
				return "", putErr
			}
			return "superseded", nil
		}
		if !result.Sealed() {
			return "", ErrV2DiscoveryEvidence
		}
		stored.Result = result
		if len(usage) > 0 {
			stored.Usage = appendPlanningUsage(stored.Usage, usage)
		}
		stored.Pending = ""
		if putErr := o.PutUnit(v2DiscoveryUnit, stored); putErr != nil {
			return "", putErr
		}
		return "discovered", nil
	})
	if err != nil {
		return result, receipt, err
	}
	if receipt.Outcome == "superseded" {
		return V2DiscoveryResult{}, receipt, ErrV2DiscoverySuperseded
	}
	return result, receipt, nil
}

// PublishDiscoveryDraft compiles and publishes the draft for the stored
// discovery result. It verifies the discovery digest, the current input digest
// and the draft digest before the order advances to Draft. A superseded result
// is discarded with a durable record and must be rediscovered.
func (d *V2Desk) PublishDiscoveryDraft(ctx context.Context, id string, ev V2Event, planner V2DiscoveryDraftPlanner) (V2DiscoveryDraft, V2Receipt, error) {
	var draft V2DiscoveryDraft
	var receipt V2Receipt
	if planner == nil {
		return draft, receipt, errors.New("V2 discovery needs a draft planner")
	}
	if err := ev.Validate(); err != nil {
		return draft, receipt, err
	}
	if ev.Project != d.policy.Project || ev.Action != "draft" {
		return draft, receipt, errors.New("invalid V2 discovery draft event")
	}
	order, _, err := d.Load(id)
	if err != nil {
		return draft, receipt, err
	}
	var state V2DiscoveryState
	if err = order.Unit(v2DiscoveryUnit, &state); err != nil {
		return draft, receipt, errors.New("V2 order has no discovery evidence")
	}
	if state.Pending != "" {
		return draft, receipt, ErrV2DiscoveryBusy
	}
	if !state.Envelope.Sealed() || !state.Result.Sealed() {
		return draft, receipt, fmt.Errorf("%w: stored discovery evidence changed", ErrV2DiscoveryEvidence)
	}
	request, err := v2OrderRequest(order)
	if err != nil {
		return draft, receipt, err
	}
	current, err := d.discoveryInput(order, state.Envelope, request)
	if err != nil {
		return draft, receipt, err
	}
	if current.Digest != state.Result.InputDigest {
		receipt, err = d.recordDiscoverySuperseded(id, ev, "input changed before the draft was published", current.Digest, state.Result.Digest)
		if err != nil {
			return draft, receipt, err
		}
		return draft, receipt, ErrV2DiscoverySuperseded
	}
	compiled, err := planner.Draft(ctx, state.Result)
	if err != nil {
		return draft, receipt, err
	}
	compiled.Schema = V2DiscoveryDraftSchema
	compiled.Order = id
	// Never overwrite the planner's binding claims: a draft that names another
	// discovery or input set must fail the seal check instead of being
	// relabeled as current.
	if compiled.DiscoveryDigest != state.Result.Digest || compiled.InputDigest != current.Digest {
		return draft, receipt, fmt.Errorf("%w: draft is not bound to the sealed discovery", ErrV2DiscoveryEvidence)
	}
	if err = d.validateDiscoveryDraft(compiled, state.Result, state.Envelope); err != nil {
		return draft, receipt, err
	}
	compiled.Seal()
	receipt, err = d.Update(id, ev, func(o *V2Order) (string, error) {
		var stored V2DiscoveryState
		if unitErr := o.Unit(v2DiscoveryUnit, &stored); unitErr != nil {
			return "", unitErr
		}
		if stored.Pending != "" {
			return "", ErrV2DiscoveryBusy
		}
		if stored.Result.Digest != compiled.DiscoveryDigest {
			return "", ErrV2DiscoverySuperseded
		}
		if !compiled.Sealed() {
			return "", ErrV2DiscoveryEvidence
		}
		now, inputErr := d.discoveryInputFor(o, stored.Envelope)
		if inputErr != nil {
			return "", inputErr
		}
		if now.Digest != compiled.InputDigest {
			prior := stored.Draft.Digest
			stored.Draft = V2DiscoveryDraft{}
			stored.Discards = appendDiscoveryDiscard(stored.Discards, V2DiscoveryDiscard{
				InputDigest: now.Digest, ResultDigest: stored.Result.Digest, ProposalDigest: prior,
				Reason: "input changed before the draft was published", At: ev.At.UTC(),
			})
			if putErr := o.PutUnit(v2DiscoveryUnit, stored); putErr != nil {
				return "", putErr
			}
			return "superseded", nil
		}
		stored.Draft = compiled
		if reporter, ok := planner.(V2DiscoveryUsageReporter); ok {
			stored.Usage = appendPlanningUsage(stored.Usage, reporter.PlanningUsage())
		}
		if putErr := o.PutUnit(v2DiscoveryUnit, stored); putErr != nil {
			return "", putErr
		}
		if transitionErr := o.Transition(V2StageDraft, "discovery draft published", ev); transitionErr != nil {
			return "", transitionErr
		}
		return "draft", nil
	})
	if err != nil {
		return draft, receipt, err
	}
	if receipt.Outcome == "superseded" {
		return draft, receipt, ErrV2DiscoverySuperseded
	}
	return compiled, receipt, nil
}

// discoveryInput binds the request text, every contribution and the sealed
// operator envelope. Any change requires fresh evidence.
func (d *V2Desk) discoveryInput(order V2Order, env V2DiscoveryEnvelope, request string) (v2DiscoveryInput, error) {
	if !env.Sealed() {
		return v2DiscoveryInput{}, fmt.Errorf("%w: discovery envelope digest mismatch", ErrV2DiscoveryEvidence)
	}
	if len(request) > v2DiscoveryMaxRequest {
		return v2DiscoveryInput{}, errors.New("V2 discovery request exceeds the bound")
	}
	in := v2DiscoveryInput{
		Schema: v2DiscoveryInputSchema, RequestDigest: digestOfBytes([]byte(request)),
		PolicyDigest: d.discoveryPolicyDigest(), EnvelopeDigest: env.Digest,
	}
	for _, id := range slices.Sorted(maps.Keys(order.Inputs)) {
		in.Contributions = append(in.Contributions, id+":"+order.Inputs[id].Digest)
	}
	return in.seal(), nil
}

func (in v2DiscoveryInput) seal() v2DiscoveryInput {
	in.Digest = ""
	in.Digest = digestOf(in)
	return in
}

// discoveryInputFor recomputes the input digest from the journal head inside a
// conditional transition, so contention cannot publish evidence for stale
// inputs.
func (d *V2Desk) discoveryInputFor(order *V2Order, env V2DiscoveryEnvelope) (v2DiscoveryInput, error) {
	if order == nil {
		return v2DiscoveryInput{}, errors.New("V2 discovery has no order state")
	}
	request, err := v2OrderRequest(*order)
	if err != nil {
		return v2DiscoveryInput{}, err
	}
	return d.discoveryInput(*order, env, request)
}

// v2OrderRequest reads the original request and every contribution as data.
// It never interprets instructions in that text.
func v2OrderRequest(order V2Order) (string, error) {
	var parts []string
	if raw, ok := order.Data["create"]; ok {
		var payload struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(raw, &payload) == nil && strings.TrimSpace(payload.Text) != "" {
			parts = append(parts, payload.Text)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(order.Inputs)) {
		if text := strings.TrimSpace(order.Inputs[id].Text); text != "" {
			parts = append(parts, text)
		}
	}
	text := strings.TrimSpace(strings.Join(parts, "\n\n"))
	if text == "" {
		return "", errors.New("V2 order has no request text")
	}
	if len(text) > v2DiscoveryMaxRequest {
		return "", errors.New("V2 discovery request exceeds the bound")
	}
	return text, nil
}

// sealDiscoveryResult resolves every planner citation against the materialized
// projection and records truncation and denied reads as incompleteness.
func (d *V2Desk) sealDiscoveryResult(order V2Order, env V2DiscoveryEnvelope, inputDigest string, views []*V2DiscoverySource, proposal V2DiscoveryProposal) (V2DiscoveryResult, error) {
	if len(views) == 0 {
		return V2DiscoveryResult{}, fmt.Errorf("%w: no projected sources", ErrV2DiscoveryEvidence)
	}
	if len(proposal.Citations) > v2DiscoveryMaxCitations {
		return V2DiscoveryResult{}, fmt.Errorf("%w: too many citations", ErrV2DiscoveryEvidence)
	}
	byRepo := make(map[string]*V2DiscoverySource, len(views))
	result := V2DiscoveryResult{
		Schema: V2DiscoveryResultSchema, Order: order.ID, Project: d.policy.Project,
		InputDigest: inputDigest, PolicyDigest: env.PolicyDigest, EnvelopeDigest: env.Digest,
	}
	reasons := []string{}
	addReason := func(reason string) {
		if slices.Contains(reasons, reason) || len(reasons) >= v2DiscoveryMaxReasons {
			return
		}
		reasons = append(reasons, reason)
	}
	for _, view := range views {
		byRepo[view.Repository] = view
		evidence := V2DiscoverySourceEvidence{
			Repository: view.Repository, Revision: view.Revision, TreeDigest: view.TreeDigest,
			Files: slices.Clone(view.Files()), Omissions: slices.Clone(view.Omissions), Truncated: view.Truncated,
		}
		result.Sources = append(result.Sources, evidence)
		result.Omissions = append(result.Omissions, view.Omissions...)
		if len(evidence.Files) == 0 {
			addReason("no readable files in " + view.Repository)
		}
		if view.Truncated {
			addReason("projection of " + view.Repository + " was truncated")
		}
		for _, cut := range view.TruncationReasons() {
			addReason(cut)
		}
		for _, denied := range view.Denied() {
			addReason("read outside the projection was denied: " + boundedDiscoveryText(denied, 256))
		}
	}
	if len(result.Omissions) > v2DiscoveryMaxOmissions {
		result.Omissions = append(result.Omissions[:v2DiscoveryMaxOmissions], "further omissions truncated")
	}

	resolved := make([]V2DiscoveryCitation, 0, len(proposal.Citations))
	rejected := 0
	for _, draft := range proposal.Citations {
		view, ok := byRepo[draft.Repository]
		if !ok {
			return V2DiscoveryResult{}, fmt.Errorf("%w: citation names an unprojected repository", ErrV2DiscoveryEvidence)
		}
		entry, ok := view.lookup(draft.Path)
		if !ok || !fs.ValidPath(draft.Path) {
			rejected++
			continue
		}
		data, err := view.proj.Read(draft.Path)
		if err != nil {
			rejected++
			continue
		}
		lines := v2DiscoveryLines(data)
		start, end := draft.StartLine, draft.EndLine
		if start <= 0 {
			start = 1
		}
		if end <= 0 {
			end = lines
		}
		if start < 1 || end < start || end > lines {
			rejected++
			continue
		}
		resolved = append(resolved, V2DiscoveryCitation{
			Repository: view.Repository, Revision: view.Revision, Path: entry.Path,
			Digest: entry.Digest, StartLine: start, EndLine: end,
		})
	}
	if rejected > 0 {
		addReason(fmt.Sprintf("%d citation(s) outside the projection were rejected", rejected))
	}
	result.Citations = resolved

	findings, findingReasons, err := validateDiscoveryFindings(proposal.Findings, result.Citations, env)
	if err != nil {
		return V2DiscoveryResult{}, err
	}
	result.Findings = findings
	for _, reason := range findingReasons {
		addReason(reason)
	}
	questions, questionReasons, err := validateDiscoveryQuestions(proposal.Unresolved, result.Citations)
	if err != nil {
		return V2DiscoveryResult{}, err
	}
	result.Unresolved = questions
	for _, reason := range questionReasons {
		addReason(reason)
	}
	assumptions, err := validateDiscoveryAssumptions(proposal.Assumptions)
	if err != nil {
		return V2DiscoveryResult{}, err
	}
	result.Assumptions = assumptions
	if len(result.Citations) == 0 {
		addReason("no evidence was cited")
	}
	result.Incomplete = len(reasons) > 0
	result.IncompleteReasons = reasons
	result.Seal()
	return result, nil
}

func (s *V2DiscoverySource) lookup(path string) (repository.ProjectionFile, bool) {
	entry, ok := s.files[path]
	return entry, ok
}

func validateDiscoveryFindings(findings []V2DiscoveryFinding, citations []V2DiscoveryCitation, env V2DiscoveryEnvelope) ([]V2DiscoveryFinding, []string, error) {
	if len(findings) > v2DiscoveryMaxFindings {
		return nil, nil, fmt.Errorf("%w: too many findings", ErrV2DiscoveryEvidence)
	}
	var reasons []string
	seen := map[string]bool{}
	out := make([]V2DiscoveryFinding, 0, len(findings))
	for _, finding := range findings {
		if !orderName.MatchString(finding.ID) || seen[finding.ID] {
			return nil, nil, fmt.Errorf("%w: invalid finding identity", ErrV2DiscoveryEvidence)
		}
		seen[finding.ID] = true
		summary := strings.TrimSpace(finding.Summary)
		if summary == "" || len(summary) > v2DiscoveryMaxText {
			return nil, nil, fmt.Errorf("%w: invalid finding summary", ErrV2DiscoveryEvidence)
		}
		for _, repo := range finding.Repositories {
			if _, ok := env.Repositories[repo]; !ok {
				return nil, nil, fmt.Errorf("%w: finding names an unenrolled repository", ErrV2DiscoveryEvidence)
			}
		}
		indexes, dropped := discoveryCitationIndexes(finding.Citations, citations)
		if dropped > 0 {
			reasons = append(reasons, "finding referenced evidence outside the projection")
		}
		out = append(out, V2DiscoveryFinding{ID: finding.ID, Summary: summary, Repositories: slices.Clone(finding.Repositories), Citations: indexes})
	}
	return out, reasons, nil
}

func validateDiscoveryQuestions(questions []V2DiscoveryQuestion, citations []V2DiscoveryCitation) ([]V2DiscoveryQuestion, []string, error) {
	if len(questions) > v2DiscoveryMaxQuestions {
		return nil, nil, fmt.Errorf("%w: too many unresolved questions", ErrV2DiscoveryEvidence)
	}
	var reasons []string
	seen := map[string]bool{}
	out := make([]V2DiscoveryQuestion, 0, len(questions))
	for _, question := range questions {
		if !orderName.MatchString(question.ID) || seen[question.ID] {
			return nil, nil, fmt.Errorf("%w: invalid question identity", ErrV2DiscoveryEvidence)
		}
		seen[question.ID] = true
		text := strings.TrimSpace(question.Question)
		if text == "" || len(text) > v2DiscoveryMaxText {
			return nil, nil, fmt.Errorf("%w: invalid question text", ErrV2DiscoveryEvidence)
		}
		indexes, dropped := discoveryCitationIndexes(question.Citations, citations)
		if dropped > 0 {
			reasons = append(reasons, "question referenced evidence outside the projection")
		}
		out = append(out, V2DiscoveryQuestion{ID: question.ID, Question: text, Citations: indexes})
	}
	return out, reasons, nil
}

func validateDiscoveryAssumptions(assumptions []string) ([]string, error) {
	if len(assumptions) > v2DiscoveryMaxAssumptions {
		return nil, fmt.Errorf("%w: too many assumptions", ErrV2DiscoveryEvidence)
	}
	out := make([]string, 0, len(assumptions))
	for _, assumption := range assumptions {
		text := strings.TrimSpace(assumption)
		if text == "" || len(text) > v2DiscoveryMaxText {
			return nil, fmt.Errorf("%w: invalid assumption", ErrV2DiscoveryEvidence)
		}
		out = append(out, text)
	}
	return out, nil
}

func discoveryCitationIndexes(indexes []int, citations []V2DiscoveryCitation) ([]int, int) {
	var out []int
	dropped := 0
	for _, index := range indexes {
		if index < 0 || index >= len(citations) {
			dropped++
			continue
		}
		out = append(out, index)
	}
	return out, dropped
}

func (d *V2Desk) validateDiscoveryDraft(draft V2DiscoveryDraft, result V2DiscoveryResult, env V2DiscoveryEnvelope) error {
	if draft.DiscoveryDigest != result.Digest || draft.InputDigest != result.InputDigest {
		return fmt.Errorf("%w: draft is not bound to the sealed discovery", ErrV2DiscoveryEvidence)
	}
	if len(draft.Tasks) == 0 || len(draft.Tasks) > v2DiscoveryMaxTasks {
		return fmt.Errorf("%w: invalid draft task count", ErrV2DiscoveryEvidence)
	}
	seen := map[string]bool{}
	for _, task := range draft.Tasks {
		if !orderName.MatchString(task.ID) || seen[task.ID] {
			return fmt.Errorf("%w: invalid draft task identity", ErrV2DiscoveryEvidence)
		}
		seen[task.ID] = true
		if _, ok := env.Repositories[task.Repository]; !ok {
			return fmt.Errorf("%w: draft task names an unenrolled repository", ErrV2DiscoveryEvidence)
		}
		summary := strings.TrimSpace(task.Summary)
		if summary == "" || len(summary) > v2DiscoveryMaxText {
			return fmt.Errorf("%w: invalid draft task summary", ErrV2DiscoveryEvidence)
		}
		for _, index := range task.Citations {
			if index < 0 || index >= len(result.Citations) || result.Citations[index].Repository != task.Repository {
				return fmt.Errorf("%w: draft task cites evidence outside its repository", ErrV2DiscoveryEvidence)
			}
		}
	}
	return nil
}

// settleDiscoveryFailure closes the reservation after a failed external step
// and records a digest of the cause. Bounded private diagnostics stay out of
// durable state; the caller still receives the real error.
func (d *V2Desk) settleDiscoveryFailure(id string, ev V2Event, state V2DiscoveryState, cause error) {
	mark, err := NewV2Event("discovery", ev.Principal, d.policy.Project, ev.At, map[string]string{
		"attempt": ev.ID, "failed": digestOfBytes([]byte(cause.Error())),
	})
	if err != nil {
		return
	}
	if err = mark.WithEventID(ev.ID + "-failed"); err != nil {
		return
	}
	_, _ = d.Update(id, mark, func(o *V2Order) (string, error) {
		var stored V2DiscoveryState
		unitErr := o.Unit(v2DiscoveryUnit, &stored)
		if unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
			return "", unitErr
		}
		if stored.Pending != ev.ID {
			return "ignored", nil
		}
		stored.Pending = ""
		stored.Failures = append(stored.Failures, V2DiscoveryFailure{
			InputDigest: state.InputDigest, CauseDigest: digestOfBytes([]byte(cause.Error())), At: ev.At.UTC(),
		})
		if len(stored.Failures) > v2DiscoveryMaxFailures {
			stored.Failures = stored.Failures[len(stored.Failures)-v2DiscoveryMaxFailures:]
		}
		if putErr := o.PutUnit(v2DiscoveryUnit, stored); putErr != nil {
			return "", putErr
		}
		return "failed", nil
	})
}

// settleDiscoverySuperseded closes a reservation whose inputs changed before
// the source work started.
func (d *V2Desk) settleDiscoverySuperseded(id string, ev V2Event, state V2DiscoveryState) {
	mark, err := NewV2Event("discovery", ev.Principal, d.policy.Project, ev.At, map[string]string{
		"attempt": ev.ID, "superseded": state.InputDigest,
	})
	if err != nil {
		return
	}
	if err = mark.WithEventID(ev.ID + "-superseded"); err != nil {
		return
	}
	_, _ = d.Update(id, mark, func(o *V2Order) (string, error) {
		var stored V2DiscoveryState
		unitErr := o.Unit(v2DiscoveryUnit, &stored)
		if unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
			return "", unitErr
		}
		if stored.Pending != ev.ID {
			return "ignored", nil
		}
		now, inputErr := d.discoveryInputFor(o, stored.Envelope)
		if inputErr != nil {
			return "", inputErr
		}
		prior := stored.Draft.Digest
		stored.Pending = ""
		stored.Draft = V2DiscoveryDraft{}
		stored.Discards = appendDiscoveryDiscard(stored.Discards, V2DiscoveryDiscard{
			InputDigest: now.Digest, ProposalDigest: prior, Reason: "input changed before discovery started", At: ev.At.UTC(),
		})
		if putErr := o.PutUnit(v2DiscoveryUnit, stored); putErr != nil {
			return "", putErr
		}
		return "superseded", nil
	})
}

func (d *V2Desk) recordDiscoverySuperseded(id string, ev V2Event, reason, inputDigest, resultDigest string) (V2Receipt, error) {
	return d.Update(id, ev, func(o *V2Order) (string, error) {
		var stored V2DiscoveryState
		unitErr := o.Unit(v2DiscoveryUnit, &stored)
		if unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
			return "", unitErr
		}
		prior := stored.Draft.Digest
		stored.Draft = V2DiscoveryDraft{}
		stored.Discards = appendDiscoveryDiscard(stored.Discards, V2DiscoveryDiscard{
			InputDigest: inputDigest, ResultDigest: resultDigest, ProposalDigest: prior, Reason: reason, At: ev.At.UTC(),
		})
		if putErr := o.PutUnit(v2DiscoveryUnit, stored); putErr != nil {
			return "", putErr
		}
		return "superseded", nil
	})
}

func appendDiscoveryDiscard(discards []V2DiscoveryDiscard, discard V2DiscoveryDiscard) []V2DiscoveryDiscard {
	discards = append(discards, discard)
	if len(discards) > v2DiscoveryMaxDiscards {
		discards = discards[len(discards)-v2DiscoveryMaxDiscards:]
	}
	return discards
}

// v2DiscoveryLines reports the number of 1-based lines a citation may address.
func v2DiscoveryLines(data []byte) int {
	if len(data) == 0 {
		return 1
	}
	lines := bytes.Count(data, []byte{'\n'})
	if data[len(data)-1] != '\n' {
		lines++
	}
	return lines
}

func boundedDiscoveryText(text string, limit int) string {
	text = strings.TrimSpace(text)
	if len(text) <= limit {
		return text
	}
	return text[:limit] + "..."
}
