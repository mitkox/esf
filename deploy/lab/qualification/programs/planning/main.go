// Command planning is the profile-pinned V2 lifecycle program for the ESF lab.
// It serves discover, draft and propose modes over bounded JSON.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/spec"
)

const (
	programSchema = "esf/order/planning/program/v2"
	maxInput      = 4 << 20
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "planning:", err)
		os.Exit(1)
	}
}

func run() error {
	raw, err := lab.ReadStdinBounded(maxInput)
	if err != nil {
		return err
	}
	var req factory.V2PlanningProgramRequest
	if err := lab.DecodeStrict(raw, &req); err != nil {
		return fmt.Errorf("invalid planning request: %w", err)
	}
	if req.Schema != programSchema {
		return fmt.Errorf("unknown planning request schema %q", req.Schema)
	}
	switch req.Mode {
	case "discover":
		proposal := discover(req)
		return lab.WriteJSONStdout(proposal)
	case "draft":
		if req.Discovery == nil {
			return errors.New("draft mode requires a sealed discovery result")
		}
		draft := draftFromResult(req)
		return lab.WriteJSONStdout(draft)
	case "propose":
		if req.Context == nil {
			return errors.New("propose mode requires a planner context")
		}
		proposal := propose(*req.Context)
		return lab.WriteJSONStdout(proposal)
	default:
		return fmt.Errorf("unknown planning mode %q", req.Mode)
	}
}

func safeFindingID(repo string) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, repo)
	clean = strings.Trim(clean, "-_")
	if clean == "" {
		clean = "repo"
	}
	id := "finding-" + clean
	if len(id) > 96 {
		sum := sha256.Sum256([]byte(repo))
		suffix := hex.EncodeToString(sum[:4])
		base := clean
		if len(base) > 80 {
			base = base[:80]
		}
		id = "finding-" + base + "-" + suffix
	}
	return id
}

func safeTaskID(repo string) string {
	id := "task-" + repo
	if len(id) <= 96 && regexpOK(id) {
		return id
	}
	sum := sha256.Sum256([]byte(repo))
	suffix := hex.EncodeToString(sum[:4])
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, repo)
	clean = strings.Trim(clean, "-_")
	if clean == "" {
		clean = "repo"
	}
	if len(clean) > 75 {
		clean = clean[:75]
	}
	return "task-" + clean + "-" + suffix
}

func regexpOK(id string) bool {
	if id == "" || len(id) > 96 {
		return false
	}
	for i, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			if i == 0 && r >= '0' && r <= '9' {
				continue
			}
		default:
			return false
		}
	}
	first := id[0]
	return (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')
}

func discover(req factory.V2PlanningProgramRequest) factory.V2DiscoveryProposal {
	sourceRoot := req.SourceRoot
	if strings.TrimSpace(sourceRoot) == "" {
		sourceRoot = lab.Workspace + "/sources"
	}
	pathsByRepo := map[string]map[string]bool{}
	repos := map[string]bool{}
	if req.Input != nil {
		for _, repo := range req.Input.Repositories {
			repos[repo] = true
		}
	}
	for _, entry := range req.Sources {
		if entry.Repository == "" || entry.Path == "" {
			continue
		}
		repoSet := pathsByRepo[entry.Repository]
		if repoSet == nil {
			repoSet = map[string]bool{}
			pathsByRepo[entry.Repository] = repoSet
		}
		repoSet[entry.Path] = true
		repos[entry.Repository] = true
	}
	// Fall back to the materialized projection directory when the request
	// omitted the explicit source list.
	if len(req.Sources) == 0 {
		baseInfo, err := os.Lstat(sourceRoot)
		if err == nil && baseInfo.IsDir() {
			entries, _ := os.ReadDir(sourceRoot)
			for _, repoEntry := range entries {
				if !repoEntry.IsDir() {
					continue
				}
				repo := repoEntry.Name()
				root := filepath.Join(sourceRoot, repo)
				_ = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
					if walkErr != nil {
						return nil
					}
					if d.IsDir() {
						if strings.EqualFold(d.Name(), ".git") {
							return filepath.SkipDir
						}
						return nil
					}
					if !d.Type().IsRegular() {
						return nil
					}
					rel, relErr := filepath.Rel(root, path)
					if relErr != nil {
						return nil
					}
					rel = filepath.ToSlash(rel)
					if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") {
						return nil
					}
					repoSet := pathsByRepo[repo]
					if repoSet == nil {
						repoSet = map[string]bool{}
						pathsByRepo[repo] = repoSet
					}
					repoSet[rel] = true
					repos[repo] = true
					return nil
				})
			}
		}
	}
	repoList := make([]string, 0, len(repos))
	for repo := range repos {
		repoList = append(repoList, repo)
	}
	slices.Sort(repoList)
	var out factory.V2DiscoveryProposal
	for _, repo := range repoList {
		pathSet := pathsByRepo[repo]
		paths := make([]string, 0, len(pathSet))
		for p := range pathSet {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		chosen := ""
		for _, p := range paths {
			full := filepath.Join(sourceRoot, repo, filepath.FromSlash(p))
			data, err := lab.ReadRegularFileBounded(full, 1<<20)
			if err == nil && len(data) > 0 {
				chosen = p
				break
			}
		}
		if chosen == "" && len(paths) > 0 {
			chosen = paths[0]
		}
		citationIndex := -1
		if chosen != "" {
			out.Citations = append(out.Citations, factory.V2DiscoveryCitationDraft{
				Repository: repo, Path: chosen, StartLine: 1, EndLine: 1,
			})
			citationIndex = len(out.Citations) - 1
		}
		if len(out.Findings) >= 64 {
			continue
		}
		finding := factory.V2DiscoveryFinding{
			ID: safeFindingID(repo), Repositories: []string{repo},
		}
		if citationIndex >= 0 {
			finding.Summary = "Repository " + repo + " contains the projected source files for the requested site behavior."
			finding.Citations = []int{citationIndex}
		} else {
			finding.Summary = "Repository " + repo + " was enrolled but no readable source file was projected."
		}
		if len(finding.Summary) > 4096 {
			finding.Summary = finding.Summary[:4096]
		}
		out.Findings = append(out.Findings, finding)
	}
	return out
}

func draftFromResult(req factory.V2PlanningProgramRequest) factory.V2DiscoveryDraft {
	result := req.Discovery
	repos := map[string]bool{}
	for _, source := range result.Sources {
		if source.Repository != "" {
			repos[source.Repository] = true
		}
	}
	for _, citation := range result.Citations {
		if citation.Repository != "" {
			repos[citation.Repository] = true
		}
	}
	repoList := make([]string, 0, len(repos))
	for repo := range repos {
		repoList = append(repoList, repo)
	}
	sort.Strings(repoList)
	if len(repoList) == 0 {
		repoList = []string{"api"}
	}
	var tasks []factory.V2DiscoveryDraftTask
	for _, repo := range repoList {
		if len(tasks) >= 64 {
			break
		}
		task := factory.V2DiscoveryDraftTask{
			ID: safeTaskID(repo), Repository: repo, Summary: "Change " + repo + " to export the selected site north",
		}
		if len(task.Summary) > 4096 {
			task.Summary = task.Summary[:4096]
		}
		for i, citation := range result.Citations {
			if citation.Repository == repo {
				task.Citations = []int{i}
				break
			}
		}
		tasks = append(tasks, task)
	}
	order := result.Order
	if order == "" {
		order = req.Order
	}
	return factory.V2DiscoveryDraft{
		Schema: factory.V2DiscoveryDraftSchema, Order: order,
		DiscoveryDigest: result.Digest, InputDigest: result.InputDigest,
		Tasks: tasks,
	}
}

func propose(ctx factory.V2PlannerContext) spec.V2Proposal {
	var proposal spec.V2Proposal
	sources := slices.Clone(ctx.Sources)
	sort.Slice(sources, func(i, j int) bool { return sources[i].ID < sources[j].ID })
	requirementSources := []string{}
	for _, src := range sources {
		if src.ID == "request" {
			proposal.Dispositions = append(proposal.Dispositions, spec.V2Disposition{
				Source: src.ID, Kind: "requirement",
			})
			requirementSources = append(requirementSources, src.ID)
			continue
		}
		reason := "Background context supplied with the order"
		if len(reason) > 4096 {
			reason = reason[:4096]
		}
		proposal.Dispositions = append(proposal.Dispositions, spec.V2Disposition{
			Source: src.ID, Kind: "context", Reason: reason,
		})
	}
	repo := chooseRepository(ctx)
	var citation []int
	for i, c := range ctx.Citations {
		if c.Repository == repo {
			citation = []int{i}
			break
		}
	}
	task := spec.V2Task{
		ID: "api-export", Kind: "code", Owner: "alice", Repository: repo,
		Summary: "Serve the selected site north from the API export",
		Reads:   []string{"src/site.txt"}, Writes: []string{"src/site.txt"}, Risk: "human-approval",
	}
	if len(citation) > 0 {
		task.Citations = citation
	}
	proposal.Tasks = []spec.V2Task{task}

	addExample := func(family, id, requirement, given, when, then, expected, unit string) {
		familyDef, ok := ctx.Checks[family]
		if !ok || familyDef.Manual || familyDef.ManualRole != "" {
			return
		}
		if len(requirementSources) == 0 {
			return
		}
		proposal.Examples = append(proposal.Examples, spec.V2Example{
			ID: id, Sources: slices.Clone(requirementSources),
			Requirement: requirement, Given: given, When: when, Then: then,
			Expected: expected, Unit: unit,
			Check: spec.V2CheckRequest{Family: family},
			Tasks: []string{"api-export"},
		})
	}
	addExample("replay", "replay",
		"The candidate serves the selected site north for replay",
		"the candidate package is installed in a fresh target",
		"the verifier reads the running candidate health and serves the replay check",
		"the served site value is north",
		"north", "site")
	addExample("visible-page", "visible-page",
		"The candidate page visibly shows the selected site north",
		"the candidate page is requested through the approved proxy",
		"the observer renders the page and derives its visible text",
		"the visible page contains the selected site north",
		"north shown", "page")
	addManualExample := func(family, id, requirement, given, when, then, expected, unit string) {
		familyDef, ok := ctx.Checks[family]
		if !ok || !familyDef.Manual || familyDef.ManualRole == "" {
			return
		}
		if len(requirementSources) == 0 {
			return
		}
		proposal.Examples = append(proposal.Examples, spec.V2Example{
			ID: id, Sources: slices.Clone(requirementSources),
			Requirement: requirement, Given: given, When: when, Then: then,
			Expected: expected, Unit: unit,
			Check: spec.V2CheckRequest{Family: family},
			Tasks: []string{"api-export"},
		})
	}
	addManualExample("reviewer-review", "reviewer-review",
		"The reviewer confirms the candidate behavior and trial evidence match the approved scope",
		"the candidate package and trial evidence are sealed",
		"the reviewer inspects the candidate display, export and verification evidence",
		"the reviewer records a positive review judgment",
		"reviewed", "judgment")
	addManualExample("operator-review", "operator-review",
		"The operator confirms the sealed candidate evidence supports acceptance",
		"the reviewer trial and machine checks are complete",
		"the operator inspects the package status and trial receipt",
		"the operator records a positive operational judgment",
		"reviewed", "judgment")
	return proposal
}

func chooseRepository(ctx factory.V2PlannerContext) string {
	if _, ok := ctx.Repositories["api"]; ok {
		return "api"
	}
	names := make([]string, 0, len(ctx.Repositories))
	for name := range ctx.Repositories {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 0 {
		return names[0]
	}
	return "api"
}
