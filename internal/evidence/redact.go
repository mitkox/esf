package evidence

import (
	"regexp"
	"sort"
	"strings"
)

// Redaction runs on every bundle write. A bundle is durable, portable evidence
// that outlives the run, so a credential-shaped string captured from an agent,
// a gate log or an adapter error must never be persisted into it.
//
// The rules mirror internal/factory/redact.go. They are duplicated here on
// purpose: the factory imports this package to write bundles, so importing the
// factory back would create a cycle, and a portable verifier must not depend on
// factory code. Any change to one rule table needs the same change in the
// other; docs/adr/0013-signed-change-evidence.md records that obligation.
type redactionRule struct {
	name    string
	pattern *regexp.Regexp
	replace string
}

var redactionRules = []redactionRule{
	{
		name:    "bearer-token",
		pattern: regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`),
		replace: "${1} " + RedactionMask,
	},
	{
		name:    "authorization-header",
		pattern: regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*)(\S+)`),
		replace: "${1}" + RedactionMask,
	},
	{
		name:    "openai-style-key",
		pattern: regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`),
		replace: RedactionMask,
	},
	{
		name:    "github-token",
		pattern: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{16,}\b`),
		replace: RedactionMask,
	},
	{
		name:    "slack-token",
		pattern: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		replace: RedactionMask,
	},
	{
		name:    "aws-access-key-id",
		pattern: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		replace: RedactionMask,
	},
	{
		name:    "google-api-key",
		pattern: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		replace: RedactionMask,
	},
	{
		name:    "url-embedded-credentials",
		pattern: regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`),
		replace: "${1}" + RedactionMask + "@",
	},
	{
		name:    "sensitive-assignment",
		pattern: regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)\s*[:=]\s*["']?[^\s"']{4,}`),
		replace: "${1}=" + RedactionMask,
	},
}

// Redactor scrubs known secret values and credential-shaped substrings from
// text before it is persisted or printed.
type Redactor struct {
	values []string
}

// NewRedactor creates a redactor for the given secret values.
func NewRedactor(secrets ...string) *Redactor {
	r := &Redactor{}
	r.Add(secrets...)
	return r
}

// Add registers more literal secret values. Values shorter than four characters
// are ignored: masking them would corrupt unrelated text.
func (r *Redactor) Add(secrets ...string) {
	if r == nil {
		return
	}
	for _, secret := range secrets {
		trimmed := strings.TrimSpace(secret)
		if len(trimmed) < 4 {
			continue
		}
		r.values = append(r.values, trimmed)
	}
	// Longest first, so a longer value is not partially masked by a shorter
	// one that happens to be its prefix.
	sort.Slice(r.values, func(i, j int) bool { return len(r.values[i]) > len(r.values[j]) })
}

// Redact returns text with every known secret and credential-shaped substring
// replaced by the mask.
func (r *Redactor) Redact(text string) string {
	if text == "" {
		return ""
	}
	if r != nil {
		for _, value := range r.values {
			if strings.Contains(text, value) {
				text = strings.ReplaceAll(text, value, RedactionMask)
			}
		}
	}
	for _, rule := range redactionRules {
		text = rule.pattern.ReplaceAllString(text, rule.replace)
	}
	return text
}

// RedactText applies the built-in rules only. The CLI uses it for display so a
// bundle value is never printed unredacted.
func RedactText(text string) string {
	return NewRedactor().Redact(text)
}

// redactValue walks a decoded JSON tree and redacts every string value. Object
// keys are the fixed schema and are never redacted.
func redactValue(value any, redactor *Redactor) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			typed[key] = redactValue(child, redactor)
		}
		return typed
	case []any:
		for index, child := range typed {
			typed[index] = redactValue(child, redactor)
		}
		return typed
	case string:
		return redactor.Redact(typed)
	default:
		return value
	}
}
