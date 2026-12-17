// Command feedback is the profile-pinned lab feedback triage program. The
// current lifecycle triage producer is nil; this program still runs in a fresh
// guest and emits one deterministic attributed triage-shaped JSON object.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
)

const maxInput = 1 << 20

type triageRequest struct {
	Schema        string `json:"schema"`
	Order         string `json:"order"`
	Contributions []struct {
		ID     string `json:"id"`
		Author string `json:"author"`
		Text   string `json:"text"`
	} `json:"contributions"`
}

type triageResponse struct {
	Schema        string               `json:"schema"`
	Order         string               `json:"order"`
	Contributions []string             `json:"contributions"`
	Claim         map[string]any       `json:"claim"`
	Advice        map[string]any       `json:"advice"`
	Attribution   []triageContribution `json:"attribution,omitempty"`
}

type triageContribution struct {
	ID     string `json:"id"`
	Author string `json:"author"`
}

func main() {
	raw, err := lab.ReadBounded(os.Stdin, maxInput)
	if err != nil {
		fmt.Fprintln(os.Stderr, "feedback:", err)
		os.Exit(1)
	}
	var req triageRequest
	if len(strings.TrimSpace(string(raw))) > 0 {
		_ = json.Unmarshal(raw, &req)
	}
	ids := make([]string, 0, len(req.Contributions))
	attribution := make([]triageContribution, 0, len(req.Contributions))
	seen := map[string]bool{}
	for _, c := range req.Contributions {
		id := strings.TrimSpace(c.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
		attribution = append(attribution, triageContribution{ID: id, Author: c.Author})
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		ids = []string{"request"}
	}
	resp := triageResponse{
		Schema: "esf/order/feedback/triage/v2", Order: req.Order,
		Contributions: ids,
		Claim: map[string]any{
			"contributions": ids,
			"kind":          "interpretation",
			"requirement":   "Review the attributed feedback against the authorized scope before any work is dispatched.",
		},
		Advice: map[string]any{
			"recommendation": "Route this attributed feedback to the responsible owner for review.",
			"consequence":    "The affected work stays held until an owner classifies the feedback.",
			"recipient":      "carol",
			"team":           "power",
		},
		Attribution: attribution,
	}
	rawOut, err := lab.MarshalCompact(resp)
	if err != nil {
		fmt.Fprintln(os.Stderr, "feedback:", err)
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(append(rawOut, '\n')); err != nil {
		fmt.Fprintln(os.Stderr, "feedback:", err)
		os.Exit(1)
	}
}
