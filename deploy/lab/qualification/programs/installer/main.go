// Command installer verifies, extracts and starts the exact lab candidate
// package in a fresh target guest, then exits while the service keeps running.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
)

const (
	maxInput  = 1 << 20
	installTo = "/workspace/install"
)

type installerInput struct {
	PackageDigest string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "installer:", err)
		os.Exit(1)
	}
}

func run() error {
	raw, err := lab.ReadStdinBounded(maxInput)
	if err != nil {
		return err
	}
	var input installerInput
	if err := lab.DecodeStrict(raw, &input); err != nil {
		return fmt.Errorf("invalid installer input: %w", err)
	}
	if !lab.ValidDigest(input.PackageDigest) {
		return errors.New("installer input has no valid package digest")
	}
	pkg, err := lab.ReadRegularFileBounded(lab.Workspace+"/package.bin", lab.MaxPackageBytes)
	if err != nil {
		return fmt.Errorf("read package.bin: %w", err)
	}
	if lab.DigestBytes(pkg) != input.PackageDigest {
		return errors.New("package.bin digest differs from the requested package digest")
	}
	contents, err := lab.ReadPackage(pkg)
	if err != nil {
		return err
	}
	if _, ok := contents.Files[lab.CandidateServerInstallEntry]; !ok {
		return errors.New("package does not contain the candidate server binary")
	}
	sitePath, ok := contents.Files["src/site.txt"]
	if !ok || len(sitePath) == 0 {
		return errors.New("package does not contain the candidate site src/site.txt")
	}
	if strings.TrimSpace(lab.TrimSite(sitePath)) == "" {
		return errors.New("package site value is empty")
	}

	if info, statErr := os.Lstat(installTo); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("install directory is a symlink")
		}
		if err := os.RemoveAll(installTo); err != nil {
			return err
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if err := os.MkdirAll(installTo, 0700); err != nil {
		return err
	}
	names := make([]string, 0, len(contents.Files))
	for name := range contents.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		data := contents.Files[name]
		target := filepath.Join(installTo, filepath.FromSlash(name))
		rel, relErr := filepath.Rel(installTo, target)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("package entry %q escapes the install directory", name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		mode := os.FileMode(0644)
		if name == lab.CandidateServerInstallEntry {
			mode = 0755
		}
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		if err := os.Chmod(target, mode); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(installTo, "package.digest"), []byte(input.PackageDigest+"\n"), 0644); err != nil {
		return err
	}

	binPath := filepath.Join(installTo, filepath.FromSlash(lab.CandidateServerInstallEntry))
	if info, statErr := os.Lstat(binPath); statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("extracted candidate server binary is not executable")
	}
	logFile, err := os.OpenFile(filepath.Join(installTo, "candidate.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer logFile.Close()
	devNull, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer devNull.Close()

	env := make([]string, 0, len(os.Environ())+2)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "ESF_PACKAGE_DIGEST=") || strings.HasPrefix(entry, "ESF_SITE_FILE=") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "ESF_PACKAGE_DIGEST="+input.PackageDigest)
	env = append(env, "ESF_SITE_FILE="+filepath.Join(installTo, "src/site.txt"))

	cmd := exec.Command(binPath)
	cmd.Dir = installTo
	cmd.Env = env
	cmd.Stdin = devNull
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start candidate server: %w", err)
	}
	pidPath := filepath.Join(installTo, "candidate.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0644); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	readyErr := waitReady(input.PackageDigest)
	if readyErr != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return readyErr
	}
	if err := cmd.Process.Release(); err != nil {
		return err
	}
	return nil
}

func waitReady(packageDigest string) error {
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(10 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://127.0.0.1:8080/health")
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK {
				var health struct {
					Package string `json:"package"`
					Site    string `json:"site"`
					Ready   bool   `json:"ready"`
				}
				if json.Unmarshal(body, &health) == nil && health.Ready &&
					health.Package == packageDigest && strings.TrimSpace(health.Site) != "" {
					return nil
				}
			}
			lastErr = fmt.Errorf("candidate health not ready (HTTP %d)", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = contextDeadlineError
	}
	return fmt.Errorf("candidate server did not become ready: %w", lastErr)
}

var contextDeadlineError = errors.New("readiness deadline expired")
