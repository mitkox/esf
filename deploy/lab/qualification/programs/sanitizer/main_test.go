package main

import (
	"bytes"
	"image/png"
	"testing"
)

func TestDerivativeIsDeterministicPNG(t *testing.T) {
	first, err := renderDerivative()
	if err != nil {
		t.Fatal(err)
	}
	second, err := renderDerivative()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) == 0 || !bytes.Equal(first, second) {
		t.Fatalf("derivative is empty or nondeterministic")
	}
	if _, err := png.Decode(bytes.NewReader(first)); err != nil {
		t.Fatalf("derivative is not valid PNG: %v", err)
	}
	if !validDerivative("media-visible-page.png") || validDerivative("../media-x.png") {
		t.Fatal("derivative path validation failed")
	}
}
