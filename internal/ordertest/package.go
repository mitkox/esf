// Package ordertest builds synthetic work order documents for tests of the
// verifier, coordinator and CLI. It has no dependency on the verifier.
package ordertest

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

func encode(value any) json.RawMessage {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return raw
}
func digest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

type object = map[string]any

// Scope supplies a machine criterion and a separate human judgment.
func Scope() (details, machine, manual json.RawMessage) {
	machine = encode(object{"ID": "replay", "Check": "store", "Expected": "one", "Unit": "row", "Items": []string{"storage"}})
	manual = encode(object{"ID": "review", "Check": "manual", "Expected": "found", "Unit": "section", "Items": []string{"storage"}})
	checks := object{
		"store":  object{"Expected": "one", "Unit": "row", "ToolDigest": Tool(), "FixtureDigest": digest(encode("fixture")), "Mandatory": true},
		"format": object{"ReturnFor": "replay", "Expected": "old", "Unit": "format", "ToolDigest": Tool(), "FixtureDigest": digest(encode("fixture"))},
		"manual": object{"ManualRole": "operator", "Rubric": "find recovery steps", "Expected": "found", "Unit": "section"},
	}
	task := object{"ID": "storage", "Repository": "api", "Criteria": []string{"replay", "review"}, "Paths": []string{"src"}}
	details = encode(object{"Checks": checks, "Options": object{"B": "format"}, "Repositories": object{"api": object{"Base": Base()}},
		"BuilderDigest": digest(encode("build")), "InstallerDigest": digest(encode("install")), "VerifierDigest": Tool(),
		"Draft": object{"Criteria": []json.RawMessage{machine, manual}, "Graph": []object{task}}, "Context": digest(encode("private"))})
	return
}
func Base() string { return strings.Repeat("a", 40) }
func Tool() string { return digest(encode("verify")) }

func observation(id string) object {
	report := object{"cube_id": id}
	return object{"Isolation": object{"report": report}, "Usage": object{"completion": object{"report": object{
		"request": report, "cost": "reconciled", "integrity": "pass", "behavior": "pass",
	}}}}
}

// Package includes the same single task and repository used by the order
// decision fixture. Generate fresh maps before each substitution test.
func Package(base, tool string) (map[string][]byte, json.RawMessage) {
	pkg := []byte("installable package")
	patch := []byte("diff --git a/src/store b/src/store\n--- a/src/store\n+++ b/src/store\n@@ -1 +1 @@\n-two\n+one\n")
	tree := strings.Repeat("b", 40)
	details := encode(object{
		"Repositories":  object{"api": object{"Dir": "/workspace/repo-api", "Base": base, "Tree": tree}},
		"SourceDigests": object{"api": digest(patch)},
		"BuilderCubeID": "builder", "TargetCubeID": "target", "VerifierCubeID": "verifier", "Challenge": "challenge",
		"BuilderDigest": digest(encode("build")), "InstallerDigest": digest(encode("install")), "VerifierDigest": tool, "PackageDigest": digest(pkg),
	})
	attempt := encode(object{"Packet": digest(encode("task")), "Observations": object{"agent": observation("worker")},
		"Delta": object{"ItemID": "storage", "InputTree": strings.Repeat("c", 40), "OutputTree": tree, "Paths": []string{"src/store"}, "AllowedPaths": []string{"src"}, "Patch": patch, "PatchSHA256": strings.TrimPrefix(digest(patch), "sha256:")}})
	audit := encode(object{"PolicyAdmitted": true, "Qualification": object{"builder": observation("builder"), "target": observation("target"), "verifier": observation("verifier")},
		"Risk": object{"tier": "human-approval"}, "ReservedMicros": 150, "Grant": []object{{"reviewer": "ana"}}})
	return map[string][]byte{"package.bin": pkg, "source-api.patch": patch, "execution.json": audit, "attempt-storage.json": attempt,
		"runbook.md": []byte("Check the service"), "rollback.md": []byte("Restore snapshot"),
		"sbom.json": encode(object{"components": []string{"store"}}), "provenance.json": encode(object{"package": digest(pkg)}), "reproduction.json": encode(object{"build": "build store"})}, details
}

func Manifest(files map[string][]byte) map[string]string {
	result := map[string]string{}
	for name, data := range files {
		result[name] = digest(data)
	}
	return result
}

// Measurement adds the raw proof and fixture used by one observation.
func Measurement(files map[string][]byte, id, actual, unit, tool string) json.RawMessage {
	proof := encode(object{"ID": id, "Actual": actual, "Unit": unit})
	fixture := encode("fixture")
	files["proof-"+id+".bin"] = proof
	files["fixture-"+id+".bin"] = fixture
	return encode(object{"Actual": actual, "Unit": unit, "ToolDigest": tool,
		"FixtureDigest": digest(fixture), "ProofDigest": digest(proof), "PackageDigest": digest(files["package.bin"])})
}
func Pending(files map[string][]byte) json.RawMessage {
	return encode(object{"PackageDigest": digest(files["package.bin"]), "Actual": "", "Unit": "", "ToolDigest": "", "FixtureDigest": "", "ProofDigest": ""})
}
func Feedback(id string) json.RawMessage {
	return encode(object{"ID": id, "Text": "retain old format", "Criterion": "replay", "Check": "format", "Option": "B", "Item": "storage"})
}
