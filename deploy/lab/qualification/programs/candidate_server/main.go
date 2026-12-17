// Command candidate_server is the lab candidate HTTP service installed from
// package.bin. It listens on 0.0.0.0:8080 and serves the candidate page, health
// and export endpoints from its working directory's src/site.txt (or
// ESF_SITE_FILE).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const listenAddr = "0.0.0.0:8080"

type healthResponse struct {
	Package string `json:"package"`
	Site    string `json:"site"`
	Ready   bool   `json:"ready"`
}

func main() {
	packageDigest := strings.TrimSpace(os.Getenv("ESF_PACKAGE_DIGEST"))
	if packageDigest == "" {
		if raw, err := os.ReadFile(filepath.Join("package.digest")); err == nil {
			packageDigest = strings.TrimSpace(string(raw))
		}
	}
	sitePath := strings.TrimSpace(os.Getenv("ESF_SITE_FILE"))
	if sitePath == "" {
		sitePath = filepath.Join("src", "site.txt")
	}
	log.SetOutput(os.Stderr)
	log.Printf("candidate_server starting: site_file=%s package=%s", sitePath, packageDigest)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		site, err := readSite(sitePath)
		if err != nil {
			log.Printf("read site for /: %v", err)
			http.Error(w, "site unavailable", http.StatusInternalServerError)
			return
		}
		escaped := html.EscapeString(site)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>ESF Lab Candidate API</title></head>
<body>
<h1>ESF Lab Candidate UI</h1>
<p id="site">%s</p>
<p>Selected site export for the power project.</p>
</body>
</html>
`, escaped)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		site, err := readSite(sitePath)
		if err != nil {
			log.Printf("read site for /health: %v", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(healthResponse{Package: packageDigest, Site: "", Ready: false})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(healthResponse{Package: packageDigest, Site: site, Ready: true})
	})
	mux.HandleFunc("/export", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		site, err := readSite(sitePath)
		if err != nil {
			log.Printf("read site for /export: %v", err)
			http.Error(w, "site unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "%s\n", site)
	})
	server := &http.Server{Addr: listenAddr, Handler: mux}
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("candidate_server listen: %v", err)
	}
}

func readSite(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("site file is not a regular file")
	}
	if info.Size() <= 0 || info.Size() > 1<<20 {
		return "", errors.New("site file is empty or oversized")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	site := strings.TrimSpace(string(raw))
	if site == "" {
		return "", errors.New("site file is empty")
	}
	return site, nil
}
