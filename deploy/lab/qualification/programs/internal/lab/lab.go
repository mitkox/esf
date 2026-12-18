// Package lab holds the shared wire constants and small helpers for the ESF V2
// dedicated-lab qualification programs. It is imported only by those programs.
package lab

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

const (
	// ExpectedSite is the candidate site value the lab fixture requires.
	ExpectedSite = "north"
	// ExpectedReplayActual / ReplayUnit are the replay check observation.
	ExpectedReplayActual = "north"
	ReplayUnit           = "site"
	// ExpectedVisibleActual / VisibleUnit are the visible-page observation.
	ExpectedVisibleActual = "north shown"
	VisibleUnit           = "page"

	// FixtureReplay is the exact fixture bytes pinned for both lab check
	// families. The profile and policy FixtureDigest must equal its SHA-256:
	// sha256:1f8899a38096c6cd5e49ee3b1a27f77835361d00bc261afc32d5fd1924037e68
	FixtureReplay = "ESF V2 lab replay fixture v1\n"

	// CubeProxyAddr is the lab CubeProxy HTTP endpoint. Target guests are
	// addressed by Host header only; guest DNS is never consulted.
	CubeProxyAddr     = "192.168.0.16:80"
	CubeProxyHostBase = "8080-"
	CubeProxyHostTail = ".cube.app"

	// Workspace is the program working root inside a qualifying guest.
	Workspace = "/workspace"

	// CandidateServerGuestPath is where the template installs the prebuilt
	// candidate server binary the builder embeds in package.bin.
	CandidateServerGuestPath = "/opt/esf/qualification/candidate_server"
	// CandidateServerInstallEntry is the package entry the installer runs.
	CandidateServerInstallEntry = "bin/candidate_server"
	// TrialCAFile is the lab CA bundle the trial client trusts for a TLS relay.
	TrialCAFile = "/etc/esf/lab-ca.pem"
	// TrialManifestPath is the launch manifest path supplied by the worker.
	TrialManifestPath = "/run/esf/trial/manifest.json"
	// TrialPackagePath and TrialInstructionsPath are fixed by the worker.
	TrialPackagePath      = "/workspace/package.bin"
	TrialInstructionsPath = "/workspace/trial.md"
)

// FixtureDigest is the SHA-256 digest of FixtureReplay.
var FixtureDigest = DigestBytes([]byte(FixtureReplay))

var digestShape = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// DigestBytes returns the sha256:<hex> digest of data.
func DigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ValidDigest reports whether s is a well-formed sha256 digest.
func ValidDigest(s string) bool { return digestShape.MatchString(s) }

// ReadBounded reads at most max bytes from r and rejects oversized input.
func ReadBounded(r io.Reader, max int64) ([]byte, error) {
	if max <= 0 {
		return nil, errors.New("invalid read bound")
	}
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("input exceeds %d bytes", max)
	}
	return data, nil
}

// ReadStdinBounded reads standard input up to max bytes.
func ReadStdinBounded(max int64) ([]byte, error) { return ReadBounded(os.Stdin, max) }

// ReadRegularFileBounded reads a nonempty bounded regular file without
// following a final symlink.
func ReadRegularFileBounded(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() < 0 || info.Size() > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, max)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := ReadBounded(f, max)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() {
		return nil, fmt.Errorf("%s changed while reading", path)
	}
	return data, nil
}

// DecodeStrict decodes one JSON value, refusing unknown fields and trailing
// data. It accepts an empty input as an error.
func DecodeStrict(data []byte, dst any) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("empty JSON input")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON data")
		}
		return err
	}
	return nil
}

// MarshalCompact encodes one JSON value without HTML escaping and without the
// trailing newline an Encoder adds.
func MarshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// WriteJSONStdout writes one compact JSON value followed by a newline.
func WriteJSONStdout(v any) error {
	raw, err := MarshalCompact(v)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(raw, '\n'))
	return err
}

// WriteJSONFile writes one compact JSON value (with trailing newline) to path.
func WriteJSONFile(path string, v any) error {
	raw, err := MarshalCompact(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0644)
}

// TrimSite normalizes a site value read from a file.
func TrimSite(data []byte) string { return strings.TrimSpace(string(data)) }
