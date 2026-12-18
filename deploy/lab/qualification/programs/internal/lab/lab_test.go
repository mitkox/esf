package lab

import (
	"bytes"
	"testing"
)

func TestFixtureDigest(t *testing.T) {
	if FixtureDigest != "sha256:1f8899a38096c6cd5e49ee3b1a27f77835361d00bc261afc32d5fd1924037e68" {
		t.Fatalf("fixture digest = %s", FixtureDigest)
	}
}

func TestPackageRoundTripDeterministic(t *testing.T) {
	files := map[string][]byte{
		"src/site.txt":  []byte("north\n"),
		"docs/guide.md": []byte("# guide\n"),
	}
	candidate := []byte("candidate-server-binary")
	first, digest, err := BuildPackage(files, candidate)
	if err != nil {
		t.Fatal(err)
	}
	second, digest2, err := BuildPackage(files, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) || digest != digest2 || digest != DigestBytes(first) {
		t.Fatalf("package build is not deterministic (%s vs %s)", digest, digest2)
	}
	contents, err := ReadPackage(first)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(contents.Files["src/site.txt"], []byte("north\n")) ||
		!bytes.Equal(contents.Files[CandidateServerInstallEntry], candidate) {
		t.Fatalf("package contents differ: %#v", contents.Files)
	}
	tampered := append([]byte(nil), first...)
	tampered[len(tampered)-600] ^= 0xff
	if _, err := ReadPackage(tampered); err == nil {
		t.Fatal("tampered package was accepted")
	}
}

func TestVisibleText(t *testing.T) {
	page := []byte(`<html><head><title>ESF Lab Candidate API</title><style>x{}</style></head><body><script>secret()</script><h1>ESF Lab Candidate UI</h1><p id="site">north</p></body></html>`)
	text := VisibleText(page)
	if text == "" || !bytes.Contains([]byte(text), []byte("north")) || bytes.Contains([]byte(text), []byte("secret")) {
		t.Fatalf("visible text = %q", text)
	}
}
