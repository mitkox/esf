// Command agent is the lab's generic harness executable. It is run by the V2
// attempt host with the worker packet on stdin and the repository checkout as
// its working directory. It changes only src/site.txt (inside the allowed
// write grant) to "north\n".
//
// When stdin is a V2 worker packet it emits the strict V2WorkerReport JSON
// with the unified patch for the change. When invoked without a worker packet
// (for example a simple smoke invocation), it performs the same single-file
// edit and prints nothing.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
)

const (
	maxInput      = 4 << 20
	maxOldFile    = 4 << 20
	relativeSite  = "src/site.txt"
	newSiteValue  = "north\n"
	workerPacket  = "esf/order/packet/v2"
	workerResult  = "esf/order/worker-result/v2"
	workerOutcome = "change"
)

type workerPacketFields struct {
	Schema     string   `json:"schema"`
	Order      string   `json:"order"`
	Attempt    string   `json:"attempt"`
	Task       string   `json:"task"`
	Kind       string   `json:"kind"`
	Repository string   `json:"repository"`
	Writes     []string `json:"writes"`
	Digest     string   `json:"digest"`
	Lease      string   `json:"lease"`
}

type workerReport struct {
	Schema  string `json:"schema"`
	Attempt string `json:"attempt"`
	Packet  string `json:"packet"`
	Lease   string `json:"lease"`
	Outcome string `json:"outcome"`
	Patch   []byte `json:"patch,omitempty"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}
}

func run() error {
	rawInput, err := lab.ReadBounded(os.Stdin, maxInput)
	if err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	var packet workerPacketFields
	reportMode := false
	if len(bytes.TrimSpace(rawInput)) > 0 {
		if json.Unmarshal(rawInput, &packet) == nil &&
			packet.Schema == workerPacket && packet.Attempt != "" &&
			packet.Digest != "" && packet.Lease != "" {
			reportMode = true
		}
	}
	allowed := []string{relativeSite}
	if reportMode && len(packet.Writes) > 0 {
		allowed = packet.Writes
	}
	if !pathWithin(relativeSite, allowed) {
		return errors.New("src/site.txt is outside the authorized write grant")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	if info, statErr := os.Stat(cwd); statErr != nil || !info.IsDir() {
		return errors.New("working directory is not a repository checkout")
	}
	if err := rejectSymlinks(cwd, relativeSite); err != nil {
		return err
	}
	target := filepath.Join(cwd, filepath.FromSlash(relativeSite))
	oldData := []byte(nil)
	oldExists := false
	if info, statErr := os.Lstat(target); statErr == nil {
		if !info.Mode().IsRegular() {
			return errors.New("src/site.txt is not a regular file")
		}
		if info.Size() > maxOldFile {
			return errors.New("src/site.txt is oversized")
		}
		oldData, err = os.ReadFile(target)
		if err != nil {
			return err
		}
		oldExists = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	newData := []byte(newSiteValue)
	if oldExists && bytes.Equal(oldData, newData) {
		return errors.New("src/site.txt already contains the proposed site value")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	// Replace the projected file rather than truncating it in place: a
	// mounted/projected file can be readable but not writable by this user,
	// while the staged directory remains replaceable. The replay checks the
	// same allowed path and patch delta either way.
	if oldExists {
		if err := os.Remove(target); err != nil {
			return err
		}
	}
	if err := os.WriteFile(target, newData, 0644); err != nil {
		return err
	}
	if !reportMode {
		return nil
	}
	patch, err := unifiedDiff(relativeSite, oldData, oldExists, newData)
	if err != nil {
		return err
	}
	report := workerReport{
		Schema: workerResult, Attempt: packet.Attempt, Packet: packet.Digest,
		Lease: packet.Lease, Outcome: workerOutcome, Patch: patch,
	}
	raw, err := lab.MarshalCompact(report)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(raw, '\n'))
	return err
}

func pathWithin(target string, allowed []string) bool {
	for _, root := range allowed {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		if target == root || strings.HasPrefix(target, strings.TrimSuffix(root, "/")+"/") {
			return true
		}
	}
	return false
}

func rejectSymlinks(cwd, relative string) error {
	parts := strings.Split(relative, "/")
	current := cwd
	for _, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink at %s", strings.Join(parts, "/"))
		}
	}
	return nil
}

func splitLines(data []byte) (lines []string, trailingNewline bool) {
	if len(data) == 0 {
		return nil, false
	}
	trailingNewline = data[len(data)-1] == '\n'
	text := string(data)
	if trailingNewline {
		text = strings.TrimSuffix(text, "\n")
	}
	if text == "" {
		return []string{""}, trailingNewline
	}
	return strings.Split(text, "\n"), trailingNewline
}

func unifiedDiff(path string, oldData []byte, oldExists bool, newData []byte) ([]byte, error) {
	if strings.ContainsAny(path, "\r\n\x00") || strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return nil, errors.New("invalid patch path")
	}
	newLines, _ := splitLines(newData)
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "diff --git a/%s b/%s\n", path, path)
	if !oldExists {
		fmt.Fprintf(&buf, "new file mode 100644\n--- /dev/null\n+++ b/%s\n", path)
		fmt.Fprintf(&buf, "@@ -0,0 +1,%d @@\n", len(newLines))
		for _, line := range newLines {
			fmt.Fprintf(&buf, "+%s\n", line)
		}
		return buf.Bytes(), nil
	}
	oldLines, oldNewline := splitLines(oldData)
	fmt.Fprintf(&buf, "--- a/%s\n+++ b/%s\n", path, path)
	oldStart := 1
	if len(oldLines) == 0 {
		oldStart = 0
	}
	fmt.Fprintf(&buf, "@@ -%d,%d +1,%d @@\n", oldStart, len(oldLines), len(newLines))
	for i, line := range oldLines {
		fmt.Fprintf(&buf, "-%s\n", line)
		if i == len(oldLines)-1 && !oldNewline {
			buf.WriteString("\\ No newline at end of file\n")
		}
	}
	for _, line := range newLines {
		fmt.Fprintf(&buf, "+%s\n", line)
	}
	return buf.Bytes(), nil
}
