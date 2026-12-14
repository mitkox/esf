package spec

import (
	"reflect"
	"testing"
)

// Graph order must stay stable across input order and parallel completion
// order; the V2 proposal compiler relies on the same helpers.
func TestGraphOrdersItemsDeterministically(t *testing.T) {
	criteria := []Criterion{
		{ID: "export", Items: []string{"second", "first"}},
		{ID: "replay", Items: []string{"first"}},
	}
	items := map[string]Item{
		"first":  {Repository: "api", Paths: []string{"first"}},
		"second": {Repository: "api", Paths: []string{"second"}, Depends: []string{"first"}},
		"unused": {Repository: "api", Paths: []string{"unused"}},
	}
	tasks, err := graph(criteria, items)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, task := range tasks {
		ids = append(ids, task.ID)
	}
	if want := []string{"first", "second"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("graph order %v, want %v", ids, want)
	}
	if !reflect.DeepEqual(tasks[0].Criteria, []string{"export", "replay"}) || !reflect.DeepEqual(tasks[1].Criteria, []string{"export"}) {
		t.Fatalf("criteria were not traced: %+v", tasks)
	}
	if !reflect.DeepEqual(tasks[1].Ancestors, []string{"first"}) {
		t.Fatalf("ancestry was not recorded: %+v", tasks[1])
	}
	// Input order must not change the result.
	criteria[0].Items = []string{"first", "second"}
	again, err := graph(criteria, items)
	if err != nil || !reflect.DeepEqual(tasks, again) {
		t.Fatalf("graph depends on input order: %v", err)
	}
}

func TestGraphRejectsUnsafeScopes(t *testing.T) {
	criteria := []Criterion{{ID: "one", Items: []string{"task"}}}
	for _, tc := range []struct {
		name  string
		items map[string]Item
	}{
		{"unsafe path", map[string]Item{"task": {Repository: "api", Paths: []string{"../escape"}}}},
		{"git path", map[string]Item{"task": {Repository: "api", Paths: []string{".git/config"}}}},
		{"missing repository", map[string]Item{"task": {Paths: []string{"safe"}}}},
		{"cycle", map[string]Item{
			"task":  {Repository: "api", Paths: []string{"one"}, Depends: []string{"other"}},
			"other": {Repository: "api", Paths: []string{"two"}, Depends: []string{"task"}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := graph(criteria, tc.items); err == nil {
				t.Fatal("unsafe graph accepted")
			}
		})
	}
}

func TestWorkPathFootprints(t *testing.T) {
	for _, path := range []string{"web/src/app.jsx", "internal/ingest/replay.go", "docs"} {
		if !validWorkPath(path) {
			t.Fatalf("safe path %q rejected", path)
		}
	}
	for _, path := range []string{"", ".", "/absolute", "../up", "a/../b", ".git/config", "nested/.git/objects/x", `back\slash`, "nul\x00byte"} {
		if validWorkPath(path) {
			t.Fatalf("unsafe path %q accepted", path)
		}
	}
	if !workPathsOverlap([]string{"web/src"}, []string{"web/src/export.js"}) {
		t.Fatal("nested write footprints were not overlapping")
	}
	if workPathsOverlap([]string{"web/src/export.js"}, []string{"web/src/site.jsx"}) {
		t.Fatal("sibling write footprints overlap")
	}
	if workPathsOverlap([]string{"web"}, []string{"webhooks"}) {
		t.Fatal("prefix without a path boundary overlaps")
	}
}
