package forge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxTeamInputBytes bounds the entire signed export, including base64 fixtures.
const MaxTeamInputBytes = 1 << 20

// TeamPolicy binds an operator-registered team signing key to its source roles.
type TeamPolicy struct {
	Owner         string `json:"owner"`
	Requester     string `json:"requester"`
	Sponsor       string `json:"sponsor"`
	PublicKey     []byte `json:"public_key"`
	MaxAgeSeconds int64  `json:"max_age_seconds"`
}

// Statement identifies an exact text or Markdown section within a source revision.
type Statement struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	Mandatory bool   `json:"mandatory"`
}

// TeamAttachment embeds an inert JSON contract fixture. Path is a reference
// within the export and never names a file to open on the importing machine.
type TeamAttachment struct {
	Path string `json:"path"`
	Data []byte `json:"data"`
}

// TeamInput is a self-contained, versioned export for one team in one order.
// The wire format is the exact encoding/json.Marshal representation below.
type TeamInput struct {
	Version        int              `json:"version"`
	Order          string           `json:"order"`
	Project        string           `json:"project"`
	Team           string           `json:"team"`
	Source         string           `json:"source"`
	Owner          string           `json:"owner"`
	Requester      string           `json:"requester"`
	Sponsor        string           `json:"sponsor"`
	Classification string           `json:"classification"`
	Revision       uint64           `json:"revision"`
	Supersedes     uint64           `json:"supersedes"`
	SignedAt       time.Time        `json:"signed_at"`
	Statements     []Statement      `json:"statements"`
	Attachments    []TeamAttachment `json:"attachments,omitempty"`
	Digest         string           `json:"digest,omitempty"`
	Signature      []byte           `json:"signature,omitempty"`
}

const teamSignatureDomain = "esf/order/team/v1\x00"

func (in TeamInput) contentDigest() (string, error) {
	in.Digest, in.Signature = "", nil
	raw, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), nil
}

// Sign seals an offline export. Only ImportTeam can check its operator mapping.
func (in *TeamInput) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("invalid team signing key")
	}
	in.Version = 1
	digest, err := in.contentDigest()
	if err != nil {
		return err
	}
	in.Digest = digest
	in.Signature = ed25519.Sign(key, []byte(teamSignatureDomain+digest))
	return nil
}

// Fresh can be rechecked as the order advances without refreshing the snapshot.
func (in TeamInput) Fresh(policy TeamPolicy, now time.Time) bool {
	if in.SignedAt.IsZero() || now.Before(in.SignedAt) || policy.MaxAgeSeconds <= 0 ||
		policy.MaxAgeSeconds > int64((1<<63-1)/time.Second) {
		return false
	}
	return !now.After(in.SignedAt.Add(time.Duration(policy.MaxAgeSeconds) * time.Second))
}

// ImportTeam verifies an export against the current registry and the last
// accepted revision for each team. The caller commits the returned snapshot.
func ImportTeam(data []byte, order, project string, teams map[string]TeamPolicy, previous map[string]TeamInput, now time.Time) (TeamInput, error) {
	var in TeamInput
	if len(data) > MaxTeamInputBytes || json.Unmarshal(data, &in) != nil || in.Version != 1 {
		return TeamInput{}, errors.New("invalid, oversized or unsupported team export")
	}
	// One encoding keeps signed bytes reproducible after storage and rejects
	// unknown selectors, duplicate keys and case-insensitive field aliases.
	raw, err := json.Marshal(in)
	if err != nil || !bytes.Equal(raw, data) {
		return TeamInput{}, errors.New("team export differs from the signed manifest format")
	}
	policy, ok := teams[in.Team]
	if !ok || order == "" || project == "" || in.Order != order || in.Project != project ||
		!operationIDPattern.MatchString(in.Team) || len(policy.PublicKey) != ed25519.PublicKeySize ||
		in.Owner != policy.Owner || in.Requester != policy.Requester || in.Sponsor != policy.Sponsor ||
		strings.TrimSpace(in.Owner) == "" || strings.TrimSpace(in.Requester) == "" || strings.TrimSpace(in.Sponsor) == "" {
		return TeamInput{}, errors.New("team export does not match registered order, project, team or source roles")
	}
	digest, err := in.contentDigest()
	if err != nil || in.Digest != digest || !ed25519.Verify(policy.PublicKey, []byte(teamSignatureDomain+digest), in.Signature) {
		return TeamInput{}, errors.New("unverified team export")
	}
	if !in.Fresh(policy, now) {
		return TeamInput{}, errors.New("team export timestamp is outside its freshness window")
	}
	if err := in.validateContent(); err != nil {
		return TeamInput{}, err
	}
	prior, exists := previous[in.Team]
	if exists && in.Revision == prior.Revision {
		if in.Digest != prior.Digest || !bytes.Equal(in.Signature, prior.Signature) {
			return TeamInput{}, errors.New("team revision already accepted with different bytes")
		}
		return in, nil
	}
	if in.Revision <= prior.Revision || in.Supersedes != prior.Revision || (exists && in.Source != prior.Source) {
		return TeamInput{}, errors.New("team revision must supersede the latest revision of the same source")
	}
	return in, nil
}

func (in TeamInput) validateContent() error {
	if !operationIDPattern.MatchString(in.Source) || !operationIDPattern.MatchString(in.Classification) || len(in.Statements) == 0 {
		return errors.New("team export requires a source, classification and addressed statements")
	}
	sections := make(map[string]bool)
	for _, s := range in.Statements {
		if !operationIDPattern.MatchString(s.ID) || sections[s.ID] || strings.TrimSpace(s.Text) == "" {
			return errors.New("missing, duplicate or empty team statement")
		}
		sections[s.ID] = true
	}
	paths := make(map[string]bool)
	for _, a := range in.Attachments {
		if !fs.ValidPath(a.Path) || strings.ContainsAny(a.Path, "\\:\x00\r\n") || paths[a.Path] ||
			!strings.HasSuffix(a.Path, ".json") || len(a.Data) > 256<<10 || !utf8.Valid(a.Data) || !json.Valid(a.Data) {
			return errors.New("invalid, duplicate, oversized or unsupported team attachment")
		}
		paths[a.Path] = true
	}
	return nil
}

// MaxTeamIntakeText bounds one rendered team statement so it fits the V2
// journal's per-contribution limit.
const MaxTeamIntakeText = 1 << 20

// TeamPrincipal is the non-person principal that authored a signed team
// statement. It proves team origin only, so it can never satisfy a personal
// action or decision.
func (in TeamInput) TeamPrincipal() (string, error) {
	if !operationIDPattern.MatchString(in.Team) {
		return "", errors.New("invalid team export origin")
	}
	return "team:" + in.Team, nil
}

// IntakeText preserves the signed statement text as one bounded contribution
// body, in signed order. The caller records the team as author; no individual
// author is invented for an imported statement.
func (in TeamInput) IntakeText() (string, error) {
	if !operationIDPattern.MatchString(in.Team) {
		return "", errors.New("invalid team export origin")
	}
	if len(in.Statements) == 0 {
		return "", errors.New("team export has no statements")
	}
	var b strings.Builder
	for _, s := range in.Statements {
		if strings.TrimSpace(s.Text) == "" {
			return "", errors.New("team export has an empty statement")
		}
		if b.Len() > 0 {
			if b.Len()+2+len(s.Text) > MaxTeamIntakeText {
				return "", errors.New("team statement text exceeds the intake limit")
			}
			b.WriteString("\n\n")
		} else if len(s.Text) > MaxTeamIntakeText {
			return "", errors.New("team statement text exceeds the intake limit")
		}
		b.WriteString(s.Text)
	}
	return b.String(), nil
}
