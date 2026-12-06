package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitkox/esf/internal/factory"
)

// The identity command reports what service credentials are configured and
// whether their files are usable. It never prints a token value: the operator
// needs to know which role is broken and where its file lives, not the secret.
//
// There is deliberately no `identity approve` or any other mutating subcommand.
// Lifecycle approvals are provider-verified forge or Teams decisions; a service
// token cannot mint one.

// identityRoleReport is the safe-to-print view of one configured role slot.
type identityRoleReport struct {
	Role      string
	TokenFile string
	Valid     bool
	Problem   string
}

// identityReport is the shared view used by `factory identity status` and
// `factory doctor`. Token values never enter it.
type identityReport struct {
	Enabled           bool
	AutomationSponsor string
	SponsorValid      bool
	Roles             []identityRoleReport
}

// identityReportFor builds the identity report from configuration. A disabled
// section is reported without touching any file.
func identityReportFor(cfg factory.Config) identityReport {
	report := identityReport{
		Enabled:           cfg.Identity.Enabled,
		AutomationSponsor: strings.TrimSpace(cfg.Identity.AutomationSponsor),
	}
	if !report.Enabled {
		return report
	}
	report.SponsorValid = report.AutomationSponsor != ""
	for _, status := range cfg.Identity.CredentialStatus() {
		report.Roles = append(report.Roles, identityRoleReport{
			Role:      string(status.Role),
			TokenFile: status.Path,
			Valid:     status.Valid,
			Problem:   status.Problem,
		})
	}
	return report
}

// valid reports whether an enabled identity section is fully usable. A
// disabled section is valid: it has no requirements.
func (r identityReport) valid() bool {
	if !r.Enabled {
		return true
	}
	if !r.SponsorValid || len(r.Roles) == 0 {
		return false
	}
	for _, role := range r.Roles {
		if !role.Valid {
			return false
		}
	}
	return true
}

// detail is the one-line form used by the structured doctor check. It names
// roles, paths, validity and the sponsor but never a token value.
func (r identityReport) detail() string {
	if !r.Enabled {
		return "disabled"
	}
	parts := make([]string, 0, len(r.Roles)+1)
	for _, role := range r.Roles {
		path := role.TokenFile
		if path == "" {
			path = "(unset)"
		}
		state := "valid"
		if !role.Valid {
			state = "invalid"
			if role.Problem != "" {
				state += ": " + role.Problem
			}
		}
		parts = append(parts, fmt.Sprintf("%s=%s (%s)", role.Role, path, state))
	}
	sponsor := r.AutomationSponsor
	if sponsor == "" {
		sponsor = "(unset)"
	}
	parts = append(parts, "automation_sponsor="+sponsor)
	return strings.Join(parts, "; ")
}

// printIdentityReport writes the operator-facing identity block.
func printIdentityReport(out io.Writer, report identityReport) {
	fmt.Fprintln(out, "Identity:")
	if !report.Enabled {
		fmt.Fprintln(out, "  [skip] disabled; direct-run behavior is unchanged")
		return
	}
	for _, role := range report.Roles {
		marker := "[ok]  "
		if !role.Valid {
			marker = "[FAIL]"
		}
		line := fmt.Sprintf("  %s %-10s %s", marker, role.Role, role.TokenFile)
		if !role.Valid && role.Problem != "" {
			line += " (" + role.Problem + ")"
		}
		fmt.Fprintln(out, line)
	}
	marker := "[ok]  "
	if !report.SponsorValid {
		marker = "[FAIL]"
	}
	sponsor := report.AutomationSponsor
	if sponsor == "" {
		sponsor = "(unset)"
	}
	fmt.Fprintf(out, "  %s automation sponsor: %s\n", marker, sponsor)
}

// identityDoctorCheck is the structured `factory doctor` check for service
// identity. A disabled section is skipped; a configured section fails closed
// when any role file is missing or invalid.
func identityDoctorCheck(cfg factory.Config) doctorCheck {
	report := identityReportFor(cfg)
	if !report.Enabled {
		return doctorCheck{Name: "identity", Status: "skipped", Detail: "disabled"}
	}
	status := "ok"
	if !report.valid() {
		status = "fail"
	}
	return doctorCheck{Name: "identity", Status: status, Detail: report.detail()}
}

func newIdentityCommand(configPath *string) *cobra.Command {
	status := &cobra.Command{
		Use:   "status",
		Short: "Report configured service roles and token file validity",
		Long: `Report the configured identity roles, their token file paths and whether
each file is usable. Token values are never printed.

A disabled [identity] section reports no roles and exits successfully: the
direct-run factory review path keeps its current local OS-actor behavior.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(*configPath)
			if err != nil {
				return err
			}
			report := identityReportFor(cfg)
			printIdentityReport(cmd.OutOrStdout(), report)
			if !report.valid() {
				return fmt.Errorf("identity configuration is invalid; fix the identity settings reported above")
			}
			return nil
		},
	}
	command := &cobra.Command{
		Use:   "identity",
		Short: "Inspect scoped service identity and audit attribution",
	}
	command.AddCommand(status)
	return command
}
