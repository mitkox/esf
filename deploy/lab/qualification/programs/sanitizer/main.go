// Command sanitizer is the pinned V2 media sanitizer for the ESF lab. It
// verifies the raw capture digest and writes a small deterministic redacted
// PNG derivative with a nonempty redaction count.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
)

const (
	maxInput   = 1 << 20
	maxRaw     = 128 << 20
	redactions = 1
)

var (
	rawFilePattern    = regexp.MustCompile(`^raw-[A-Za-z0-9._-]{1,60}$`)
	derivativePattern = regexp.MustCompile(`^media-[A-Za-z0-9][A-Za-z0-9._-]{0,57}\.png$`)
)

type sanitizeInput struct {
	Criterion  string
	RawFile    string
	RawDigest  string
	Derivative string
}

type sanitizeReport struct {
	Derivative      string
	SanitizedDigest string
	Redactions      int
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sanitizer:", err)
		os.Exit(1)
	}
}

func run() error {
	rawIn, err := lab.ReadStdinBounded(maxInput)
	if err != nil {
		return err
	}
	var input sanitizeInput
	if err := lab.DecodeStrict(rawIn, &input); err != nil {
		return fmt.Errorf("invalid sanitizer input: %w", err)
	}
	if !rawFilePattern.MatchString(input.RawFile) || len(input.RawFile) > 128 ||
		!lab.ValidDigest(input.RawDigest) {
		return fmt.Errorf("invalid raw capture reference")
	}
	if input.Criterion == "" || len(input.Criterion) > 96 {
		return fmt.Errorf("invalid criterion")
	}
	if !validDerivative(input.Derivative) {
		return fmt.Errorf("invalid derivative path %q", input.Derivative)
	}
	rawPath := filepath.Join(lab.Workspace, input.RawFile)
	raw, err := lab.ReadRegularFileBounded(rawPath, maxRaw)
	if err != nil {
		return fmt.Errorf("read raw capture: %w", err)
	}
	if len(raw) == 0 {
		return fmt.Errorf("raw capture is empty")
	}
	if lab.DigestBytes(raw) != input.RawDigest {
		return fmt.Errorf("raw capture digest mismatch")
	}
	derivative, err := renderDerivative()
	if err != nil {
		return err
	}
	sanitizedDigest := lab.DigestBytes(derivative)
	if sanitizedDigest == input.RawDigest || bytes.Equal(derivative, raw) {
		return fmt.Errorf("sanitized derivative does not differ from raw capture")
	}
	target := filepath.Join(lab.Workspace, input.Derivative)
	if err := os.WriteFile(target, derivative, 0644); err != nil {
		return err
	}
	report := sanitizeReport{
		Derivative: input.Derivative, SanitizedDigest: sanitizedDigest, Redactions: redactions,
	}
	rawOut, err := json.Marshal(report)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(rawOut, '\n'))
	return err
}

func validDerivative(name string) bool {
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "/\\\x00\r\n\t") ||
		filepath.Base(name) != name || filepath.Clean(name) != name {
		return false
	}
	return derivativePattern.MatchString(name)
}

func renderDerivative() ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, 64, 24))
	background := color.RGBA{R: 238, G: 238, B: 238, A: 255}
	redaction := color.RGBA{R: 176, G: 0, B: 32, A: 255}
	for y := 0; y < 24; y++ {
		for x := 0; x < 64; x++ {
			c := background
			if x >= 4 && x < 60 && y >= 8 && y < 16 {
				c = redaction
			}
			img.SetRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.DefaultCompression}
	if err := enc.Encode(&buf, img); err != nil {
		return nil, err
	}
	if buf.Len() == 0 {
		return nil, fmt.Errorf("empty PNG derivative")
	}
	return buf.Bytes(), nil
}
