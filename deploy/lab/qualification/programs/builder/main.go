// Command builder is the profile-pinned V2 qualification builder for the ESF
// lab. It builds a deterministic candidate package from the materialized
// repository projection and embeds the prebuilt candidate_server binary.
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
)

const maxInput = 4 << 20

type buildSource struct {
	Dir  string
	Base string
	Tree string
}

type buildInput struct {
	Repositories map[string]buildSource
}

type packageResult struct {
	PackageDigest string
}

type fileRecord struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "builder:", err)
		os.Exit(1)
	}
}

func run() error {
	raw, err := lab.ReadStdinBounded(maxInput)
	if err != nil {
		return err
	}
	var input buildInput
	if err := lab.DecodeStrict(raw, &input); err != nil {
		return fmt.Errorf("invalid builder input: %w", err)
	}
	if len(input.Repositories) == 0 {
		return fmt.Errorf("builder input has no repositories")
	}
	repoNames := make([]string, 0, len(input.Repositories))
	for name := range input.Repositories {
		repoNames = append(repoNames, name)
	}
	sort.Strings(repoNames)

	files := map[string][]byte{}
	records := map[string][]fileRecord{}
	for _, name := range repoNames {
		source := input.Repositories[name]
		if source.Dir == "" || !filepath.IsAbs(source.Dir) {
			return fmt.Errorf("repository %q has no absolute projection directory", name)
		}
		info, statErr := os.Lstat(source.Dir)
		if statErr != nil || !info.IsDir() {
			return fmt.Errorf("repository %q projection directory is unavailable", name)
		}
		var repoFiles []fileRecord
		err := filepath.WalkDir(source.Dir, func(full string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.EqualFold(d.Name(), ".git") && full != source.Dir {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			rel, relErr := filepath.Rel(source.Dir, full)
			if relErr != nil {
				return relErr
			}
			rel = filepath.ToSlash(rel)
			if rel == "" || rel == "." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
				return fmt.Errorf("repository %q projection path %q escapes its root", name, rel)
			}
			for _, segment := range strings.Split(rel, "/") {
				if strings.EqualFold(segment, ".git") {
					return nil
				}
			}
			data, readErr := lab.ReadRegularFileBounded(full, lab.MaxPackageBytes)
			if readErr != nil {
				return fmt.Errorf("read %s/%s: %w", name, rel, readErr)
			}
			if _, exists := files[rel]; exists {
				return fmt.Errorf("repository projections collide on path %q", rel)
			}
			files[rel] = data
			repoFiles = append(repoFiles, fileRecord{Path: rel, Size: int64(len(data)), Digest: lab.DigestBytes(data)})
			return nil
		})
		if err != nil {
			return err
		}
		sort.Slice(repoFiles, func(i, j int) bool { return repoFiles[i].Path < repoFiles[j].Path })
		records[name] = repoFiles
	}

	candidate, err := lab.ReadRegularFileBounded(lab.CandidateServerGuestPath, lab.MaxPackageBytes)
	if err != nil {
		return fmt.Errorf("prebuilt candidate server is unavailable: %w", err)
	}
	pkg, pkgDigest, err := lab.BuildPackage(files, candidate)
	if err != nil {
		return err
	}
	if err := os.WriteFile(lab.Workspace+"/package.bin", pkg, 0644); err != nil {
		return err
	}

	// Deterministic supporting documents. They are rebuilt from the same
	// sorted file/record sets and the exact package digest.
	var allFiles []fileRecord
	for _, name := range repoNames {
		allFiles = append(allFiles, records[name]...)
	}
	sort.Slice(allFiles, func(i, j int) bool { return allFiles[i].Path < allFiles[j].Path })

	sbom := struct {
		Schema     string       `json:"schema"`
		Format     string       `json:"format"`
		Component  string       `json:"component"`
		Package    string       `json:"package_digest"`
		Files      []fileRecord `json:"files"`
		Candidate  fileRecord   `json:"candidate_server"`
		Count      int          `json:"file_count"`
		Generated  string       `json:"generated_by"`
		SourceMode string       `json:"source_mode"`
	}{
		Schema: "esf-lab-sbom/v1", Format: "CycloneDX-like lab manifest",
		Component: "api-candidate", Package: pkgDigest, Files: allFiles,
		Candidate: fileRecord{
			Path: lab.CandidateServerInstallEntry, Size: int64(len(candidate)), Digest: lab.DigestBytes(candidate),
		},
		Count: len(allFiles) + 1, Generated: "deploy/lab/qualification/programs/builder", SourceMode: "projection-only",
	}
	if err := lab.WriteJSONFile(lab.Workspace+"/sbom.json", sbom); err != nil {
		return err
	}

	type repoProvenance struct {
		Name  string       `json:"name"`
		Dir   string       `json:"dir"`
		Base  string       `json:"base"`
		Tree  string       `json:"tree"`
		Files []fileRecord `json:"files"`
	}
	repos := make([]repoProvenance, 0, len(repoNames))
	for _, name := range repoNames {
		source := input.Repositories[name]
		repos = append(repos, repoProvenance{Name: name, Dir: source.Dir, Base: source.Base, Tree: source.Tree, Files: records[name]})
	}
	provenance := struct {
		Schema     string           `json:"schema"`
		Project    string           `json:"project"`
		Package    string           `json:"package_digest"`
		PackageLen int              `json:"package_bytes"`
		Repos      []repoProvenance `json:"repositories"`
		Candidate  fileRecord       `json:"candidate_server"`
		Builder    string           `json:"builder"`
		Mode       string           `json:"mode"`
	}{
		Schema: "esf-lab-provenance/v1", Project: "power", Package: pkgDigest, PackageLen: len(pkg),
		Repos: repos,
		Candidate: fileRecord{
			Path: lab.CandidateServerInstallEntry, Size: int64(len(candidate)), Digest: lab.DigestBytes(candidate),
		},
		Builder: "builder", Mode: "pinned qualification guest",
	}
	if err := lab.WriteJSONFile(lab.Workspace+"/provenance.json", provenance); err != nil {
		return err
	}

	reproduction := struct {
		Schema        string   `json:"schema"`
		Package       string   `json:"package_digest"`
		InputsDigest  string   `json:"inputs_digest"`
		Toolchain     string   `json:"toolchain"`
		CandidatePath string   `json:"candidate_server_source"`
		Steps         []string `json:"steps"`
	}{
		Schema: "esf-lab-reproduction/v1", Package: pkgDigest,
		InputsDigest:  lab.DigestBytes([]byte(fmt.Sprintf("%v", repos))),
		Toolchain:     "Go static linux/amd64 (CGO_ENABLED=0), deterministic USTAR archive",
		CandidatePath: lab.CandidateServerGuestPath,
		Steps: []string{
			"Materialize each repository projection at its approved pinned base; exclude .git metadata.",
			"Copy /opt/esf/qualification/candidate_server as bin/candidate_server (mode 0755).",
			"Sort all package entries, normalize modes/timestamps/uid/gid and write manifest.json with sha256 digests.",
			"Write the USTAR archive to /workspace/package.bin and report its sha256 digest.",
		},
	}
	if err := lab.WriteJSONFile(lab.Workspace+"/reproduction.json", reproduction); err != nil {
		return err
	}

	runbook := fmt.Sprintf(`# Lab candidate runbook

Package digest: %s

## Install and start
1. Verify /workspace/package.bin matches the package digest.
2. Extract the package to /workspace/install.
3. Start /workspace/install/bin/candidate_server with ESF_PACKAGE_DIGEST=%s
   and ESF_SITE_FILE=/workspace/install/src/site.txt from /workspace/install.

## Health checks
- GET /health returns the package digest, the trimmed site value and ready=true.
- GET / returns the candidate page showing the selected site.
- GET /export returns the selected site followed by a newline.

## Verification
Confirm the site value is north and the package digest matches this package.
Rollback instructions are in rollback.md.
`, pkgDigest, pkgDigest)
	if err := os.WriteFile(lab.Workspace+"/runbook.md", []byte(runbook), 0644); err != nil {
		return err
	}
	rollback := fmt.Sprintf(`# Lab candidate rollback

Package digest: %s

1. Stop the candidate_server process recorded in /workspace/install/candidate.pid.
2. Remove /workspace/install.
3. Restore the previous verified candidate package and restart it with the same
   ESF_PACKAGE_DIGEST and ESF_SITE_FILE contract.
4. Re-run GET /health and confirm the restored package digest before accepting
   any observation.
`, pkgDigest)
	if err := os.WriteFile(lab.Workspace+"/rollback.md", []byte(rollback), 0644); err != nil {
		return err
	}

	return lab.WriteJSONStdout(packageResult{PackageDigest: pkgDigest})
}
