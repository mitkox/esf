// Command trial_browser renders the candidate package's page/export text for
// the pinned guest-side trial client. It is invoked as:
//
//	trial_browser --package <path> --instructions <path>
package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
)

type browserOutput struct {
	Display string `json:"Display"`
	Export  string `json:"Export"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "trial_browser:", err)
		os.Exit(1)
	}
}

func run() error {
	flags := flag.NewFlagSet("trial_browser", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	packagePath := flags.String("package", "", "candidate package path")
	instructionsPath := flags.String("instructions", "", "trial instructions path")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*packagePath) == "" || strings.TrimSpace(*instructionsPath) == "" {
		return errors.New("--package and --instructions are required")
	}
	if _, err := lab.ReadRegularFileBounded(*instructionsPath, 1<<20); err != nil {
		return fmt.Errorf("read instructions: %w", err)
	}
	pkgBytes, err := lab.ReadRegularFileBounded(*packagePath, lab.MaxPackageBytes)
	if err != nil {
		return fmt.Errorf("read package: %w", err)
	}
	contents, err := lab.ReadPackage(pkgBytes)
	if err != nil {
		return err
	}
	if _, ok := contents.Files[lab.CandidateServerInstallEntry]; !ok {
		return errors.New("package has no candidate server binary")
	}
	siteBytes, ok := contents.Files["src/site.txt"]
	if !ok {
		return errors.New("package has no src/site.txt")
	}
	site := strings.TrimSpace(string(siteBytes))
	if site == "" {
		return errors.New("candidate site value is empty")
	}
	var export bytes.Buffer
	writer := csv.NewWriter(&export)
	if err := writer.Write([]string{"criterion", "value"}); err != nil {
		return err
	}
	if err := writer.Write([]string{"selected_site", site}); err != nil {
		return err
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return err
	}
	out := browserOutput{
		Display: "ESF Lab Candidate UI\nSelected site: " + site + "\n",
		Export:  export.String(),
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(raw, '\n'))
	return err
}
