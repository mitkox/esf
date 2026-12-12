package spec

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
)

type Item struct {
	Repository     string
	Paths, Depends []string
	Provides       string
	Requires       map[string]string
}
type Task struct {
	ID string
	Item
	Criteria, Ancestors []string
}

// Graph order is stable across input order and parallel completion order.
func graph(criteria []Criterion, items map[string]Item) ([]Task, error) {
	tasks := map[string]*Task{}
	var assign func(string, string, map[string]bool) error
	assign = func(id, criterion string, stack map[string]bool) error {
		item, ok := items[id]
		if !ok || !validID.MatchString(id) || !validID.MatchString(item.Repository) || len(item.Paths) == 0 || stack[id] {
			return fmt.Errorf("unknown, invalid or cyclic item %q", id)
		}
		for _, p := range item.Paths {
			if !fs.ValidPath(p) || p == "." || strings.ContainsAny(p, "\\\x00") || strings.Contains("/"+p+"/", "/.git/") {
				return errors.New("unsafe work scope")
			}
		}
		t := tasks[id]
		if t == nil {
			t = &Task{Item: item, ID: id}
			tasks[id] = t
		}
		if slices.Contains(t.Criteria, criterion) {
			return nil
		}
		t.Criteria = append(t.Criteria, criterion)
		for dep, v := range item.Requires {
			if v == "" || !slices.Contains(item.Depends, dep) || items[dep].Provides != v {
				return fmt.Errorf("%s: incompatible contract for %s", id, dep)
			}
		}
		stack[id] = true
		defer delete(stack, id)
		for _, dep := range item.Depends {
			if err := assign(dep, criterion, stack); err != nil {
				return err
			}
		}
		return nil
	}
	for _, r := range criteria {
		for _, id := range r.Items {
			if err := assign(id, r.ID, map[string]bool{}); err != nil {
				return nil, err
			}
		}
	}
	var out []Task
	ids := slices.Sorted(maps.Keys(tasks))
	for len(out) < len(tasks) {
		progress := false
		for _, id := range ids {
			t := tasks[id]
			if t.Ancestors != nil {
				continue
			}
			ready := true
			deps := map[string]bool{}
			for _, dep := range t.Depends {
				if tasks[dep].Ancestors == nil {
					ready = false
					break
				}
				deps[dep] = true
				for _, a := range tasks[dep].Ancestors {
					deps[a] = true
				}
			}
			if !ready {
				continue
			}
			t.Ancestors = []string{}
			for _, prior := range out {
				if deps[prior.ID] {
					t.Ancestors = append(t.Ancestors, prior.ID)
					continue
				}
				if prior.Repository != t.Repository {
					continue
				}
				for _, p := range prior.Paths {
					for _, q := range t.Paths {
						if strings.HasPrefix(p+"/", q+"/") || strings.HasPrefix(q+"/", p+"/") {
							return nil, fmt.Errorf("unordered writes by %s and %s", prior.ID, t.ID)
						}
					}
				}
			}
			slices.Sort(t.Criteria)
			out = append(out, *t)
			progress = true
			break
		}
		if !progress {
			return nil, errors.New("cyclic graph")
		}
	}
	return out, nil
}
