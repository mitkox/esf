package main

import (
	"bytes"
	"testing"
)

func TestUnifiedDiffShape(t *testing.T) {
	patch, err := unifiedDiff("src/site.txt", []byte("south\n"), true, []byte("north\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := "diff --git a/src/site.txt b/src/site.txt\n--- a/src/site.txt\n+++ b/src/site.txt\n@@ -1,1 +1,1 @@\n-south\n+north\n"
	if string(patch) != want {
		t.Fatalf("patch = %q, want %q", patch, want)
	}
	if !pathWithin("src/site.txt", []string{"src/site.txt"}) || !pathWithin("src/site.txt", []string{"src"}) || pathWithin("docs/guide.md", []string{"src"}) {
		t.Fatal("write scope check failed")
	}
	if bytes.Contains(patch, []byte("docs/guide.md")) {
		t.Fatal("patch touches docs/guide.md")
	}
}
