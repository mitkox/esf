package main

import (
	"strings"
	"testing"
)

func TestOrderImportHasNoExecutionSelectors(t *testing.T) {
	c, _, e := rootCommand().Find([]string{"order", "import"})
	if e != nil || c.Name() != "import" {
		t.Fatal("missing order import command")
	}
	for _, f := range []string{"repo", "harness", "exec", "model", "approve", "allow-internet"} {
		if c.Flags().Lookup(f) != nil {
			t.Fatalf("import accepts execution selector %s", f)
		}
	}
	if e = c.Args(c, []string{"order"}); e == nil || !strings.Contains(e.Error(), "2") {
		t.Fatal("import needs order and file")
	}
}
