// Command observer is the pinned V2 visible capture program for the ESF lab.
// It reaches the installed target only through CubeProxy, derives visible page
// text, writes the fixture and a private raw capture and reports capture rows.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
)

const maxInput = 4 << 20

var (
	captureIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	rawNamePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

type probeCheck struct {
	ID            string
	Check         string
	FixtureDigest string
}

type captureInput struct {
	TargetCubeID string
	Challenge    string
	Manifest     map[string]string
	Checks       []probeCheck
}

type captureRow struct {
	ID            string
	Check         string
	FixtureDigest string
	RawFile       string
	RawDigest     string
	Actual        string
	Unit          string
	PackageDigest string
	Status        string
}

type captureReport struct {
	TargetCubeID string
	Challenge    string
	Captures     []captureRow
}

type rawCaptureDoc struct {
	Schema        string     `json:"schema"`
	TargetCubeID  string     `json:"target_cube_id"`
	Challenge     string     `json:"challenge"`
	ID            string     `json:"id"`
	Check         string     `json:"check"`
	PackageDigest string     `json:"package_digest"`
	FixtureDigest string     `json:"fixture_digest"`
	Actual        string     `json:"actual"`
	Unit          string     `json:"unit"`
	Endpoint      string     `json:"endpoint"`
	Health        lab.Health `json:"health"`
	VisibleText   string     `json:"visible_text"`
	PageHTML      string     `json:"page_html"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "observer:", err)
		os.Exit(1)
	}
}

func run() error {
	raw, err := lab.ReadStdinBounded(maxInput)
	if err != nil {
		return err
	}
	var input captureInput
	if err := lab.DecodeStrict(raw, &input); err != nil {
		return fmt.Errorf("invalid observer input: %w", err)
	}
	report := captureReport{
		TargetCubeID: input.TargetCubeID, Challenge: input.Challenge,
		Captures: []captureRow{},
	}
	if err := observe(&input, &report); err != nil {
		report.Captures = []captureRow{}
		fmt.Fprintln(os.Stderr, "observer: omitting captures:", err)
	}
	return lab.WriteJSONStdout(report)
}

func observe(input *captureInput, report *captureReport) error {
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
	healthBody, _, err := proxy.Fetch(ctx, input.TargetCubeID, "/health")
	if err != nil {
		return fmt.Errorf("health request: %w", err)
	}
	health, err := lab.ParseHealth(healthBody)
	if err != nil {
		return err
	}
	if health.Package != expectedPackage {
		return fmt.Errorf("target health package digest differs from the manifest")
	}
	page, _, err := proxy.Fetch(ctx, input.TargetCubeID, "/")
	if err != nil {
		return fmt.Errorf("page request: %w", err)
	}
	visible := lab.VisibleText(page)
	if !strings.Contains(visible, lab.ExpectedSite) {
		return fmt.Errorf("visible page text does not contain the selected site")
	}
	if strings.TrimSpace(health.Site) != lab.ExpectedSite {
		return fmt.Errorf("target health site is not the lab expected site")
	}
	seen := map[string]bool{}
	for _, check := range input.Checks {
		if check.Check != "visible-page" {
			continue
		}
		if !captureIDPattern.MatchString(check.ID) || seen[check.ID] {
			continue
		}
		if check.FixtureDigest != lab.FixtureDigest {
			continue
		}
		seen[check.ID] = true
		rawFile := rawFileName(check.ID)
		rawDoc := rawCaptureDoc{
			Schema:       "esf/order/qualification/visible-raw/v1",
			TargetCubeID: input.TargetCubeID, Challenge: input.Challenge,
			ID: check.ID, Check: check.Check, PackageDigest: health.Package,
			FixtureDigest: check.FixtureDigest,
			Actual:        lab.ExpectedVisibleActual, Unit: lab.VisibleUnit,
			Endpoint: "/", Health: health, VisibleText: visible, PageHTML: string(page),
		}
		rawBytes, err := lab.MarshalCompact(rawDoc)
		if err != nil {
			return err
		}
		rawBytes = append(rawBytes, '\n')
		rawDigest := lab.DigestBytes(rawBytes)
		if err := os.WriteFile(filepath.Join(lab.Workspace, rawFile), rawBytes, 0644); err != nil {
			return err
		}
		fixturePath := filepath.Join(lab.Workspace, "fixture-"+check.ID+".bin")
		if err := os.WriteFile(fixturePath, []byte(lab.FixtureReplay), 0644); err != nil {
			return err
		}
		report.Captures = append(report.Captures, captureRow{
			ID: check.ID, Check: check.Check, FixtureDigest: check.FixtureDigest,
			RawFile: rawFile, RawDigest: rawDigest,
			Actual: lab.ExpectedVisibleActual, Unit: lab.VisibleUnit,
			PackageDigest: health.Package, Status: "",
		})
	}
	return nil
}

// rawFileName builds a bounded file name matching orderV2QualifRawFile:
// "raw-" prefix, no slash, <=128 bytes and matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$.
func rawFileName(id string) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		default:
			return '-'
		}
	}, id)
	if clean == "" {
		clean = "criterion"
	}
	name := "raw-" + clean
	if len(name) <= 64 && rawNamePattern.MatchString(name) {
		return name
	}
	sum := sha256.Sum256([]byte(id))
	short := hex.EncodeToString(sum[:4])
	base := clean
	if len(base) > 64-4-1-8 {
		base = base[:64-4-1-8]
	}
	name = "raw-" + base + "-" + short
	if !rawNamePattern.MatchString(name) {
		return "raw-criterion-" + short
	}
	return name
}
