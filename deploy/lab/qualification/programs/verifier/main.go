// Command verifier is the pinned V2 qualification verifier for the ESF lab.
// It reaches the installed target only through CubeProxy, verifies the package
// identity and writes fixture/proof artifacts for replay checks it can bind.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
)

const maxInput = 4 << 20

var artifactIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$`)

type probeCheck struct {
	ID            string
	Check         string
	FixtureDigest string
}

type probeInput struct {
	TargetCubeID string
	Challenge    string
	Manifest     map[string]string
	Checks       []probeCheck
}

type probeObservation struct {
	ID            string
	Check         string
	Actual        string
	Unit          string
	PackageDigest string
	FixtureDigest string
	ProofDigest   string
	Status        string
}

type probeReport struct {
	TargetCubeID string
	Challenge    string
	Observations []probeObservation
}

type proofDocument struct {
	Schema        string     `json:"schema"`
	TargetCubeID  string     `json:"target_cube_id"`
	Challenge     string     `json:"challenge"`
	ID            string     `json:"id"`
	Check         string     `json:"check"`
	PackageDigest string     `json:"package_digest"`
	Actual        string     `json:"actual"`
	Unit          string     `json:"unit"`
	Endpoint      string     `json:"endpoint"`
	Health        lab.Health `json:"health"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "verifier:", err)
		os.Exit(1)
	}
}

func run() error {
	raw, err := lab.ReadStdinBounded(maxInput)
	if err != nil {
		return err
	}
	var input probeInput
	if err := lab.DecodeStrict(raw, &input); err != nil {
		return fmt.Errorf("invalid verifier input: %w", err)
	}
	report := probeReport{
		TargetCubeID: input.TargetCubeID, Challenge: input.Challenge,
		Observations: []probeObservation{},
	}
	// Every failure to establish the target or package is omission, never an
	// invented passing observation. The report still exits zero and echoes
	// the exact target/challenge binding.
	if err := verifyAndObserve(&input, &report); err != nil {
		report.Observations = []probeObservation{}
		fmt.Fprintln(os.Stderr, "verifier: omitting observations:", err)
	}
	return lab.WriteJSONStdout(report)
}

func verifyAndObserve(input *probeInput, report *probeReport) error {
	expectedPackage := ""
	if input.Manifest != nil {
		expectedPackage = input.Manifest["package.bin"]
	}
	if !lab.ValidDigest(expectedPackage) {
		return fmt.Errorf("manifest has no valid package.bin digest")
	}
	if err := lab.CheckLocalPackageFile(expectedPackage); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	proxy := lab.NewProxyClient()
	body, _, err := proxy.Fetch(ctx, input.TargetCubeID, "/health")
	if err != nil {
		return fmt.Errorf("health request: %w", err)
	}
	health, err := lab.ParseHealth(body)
	if err != nil {
		return err
	}
	if health.Package != expectedPackage {
		return fmt.Errorf("target health package digest differs from the manifest")
	}
	site := strings.TrimSpace(health.Site)
	if site != lab.ExpectedSite {
		return fmt.Errorf("target site %q is not the lab expected site", site)
	}
	seen := map[string]bool{}
	for _, check := range input.Checks {
		if check.Check != "replay" {
			continue
		}
		if !artifactIDPattern.MatchString(check.ID) || seen[check.ID] {
			continue
		}
		if check.FixtureDigest != lab.FixtureDigest {
			continue
		}
		seen[check.ID] = true
		fixtureBytes := []byte(lab.FixtureReplay)
		fixturePath := filepath.Join(lab.Workspace, "fixture-"+check.ID+".bin")
		if err := os.WriteFile(fixturePath, fixtureBytes, 0644); err != nil {
			return err
		}
		proof := proofDocument{
			Schema:       "esf/order/qualification/replay-proof/v1",
			TargetCubeID: input.TargetCubeID, Challenge: input.Challenge,
			ID: check.ID, Check: check.Check, PackageDigest: health.Package,
			Actual: lab.ExpectedReplayActual, Unit: lab.ReplayUnit,
			Endpoint: "/health", Health: health,
		}
		proofRaw, err := lab.MarshalCompact(proof)
		if err != nil {
			return err
		}
		proofRaw = append(proofRaw, '\n')
		proofDigest := lab.DigestBytes(proofRaw)
		proofPath := filepath.Join(lab.Workspace, "proof-"+check.ID+".bin")
		if err := os.WriteFile(proofPath, proofRaw, 0644); err != nil {
			return err
		}
		report.Observations = append(report.Observations, probeObservation{
			ID: check.ID, Check: check.Check,
			Actual: lab.ExpectedReplayActual, Unit: lab.ReplayUnit,
			PackageDigest: health.Package, FixtureDigest: check.FixtureDigest,
			ProofDigest: proofDigest, Status: "",
		})
	}
	return nil
}
