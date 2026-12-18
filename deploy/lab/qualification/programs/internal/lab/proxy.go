package lab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// Health is the candidate server's /health response.
type Health struct {
	Package string `json:"package"`
	Site    string `json:"site"`
	Ready   bool   `json:"ready"`
}

// ProxyClient reaches a target Cube only through the lab CubeProxy using the
// "8080-<cube>.cube.app" Host header. It never resolves the synthetic host.
type ProxyClient struct {
	Addr     string
	Attempts int
	Timeout  time.Duration
	Backoff  time.Duration
}

// NewProxyClient returns the lab default CubeProxy client.
func NewProxyClient() *ProxyClient {
	return &ProxyClient{
		Addr: CubeProxyAddr, Attempts: 6, Timeout: 10 * time.Second, Backoff: 500 * time.Millisecond,
	}
}

const maxProxyBody = 4 << 20

// TargetHost returns the Host header for targetCubeID.
func TargetHost(targetCubeID string) (string, error) {
	if targetCubeID == "" || len(targetCubeID) > 256 ||
		strings.ContainsAny(targetCubeID, " \t\r\n\x00/\\@") {
		return "", errors.New("invalid target cube id")
	}
	return CubeProxyHostBase + targetCubeID + CubeProxyHostTail, nil
}

// Fetch performs a bounded GET against path on the target through CubeProxy,
// retrying briefly for installation startup.
func (c *ProxyClient) Fetch(ctx context.Context, targetCubeID, urlPath string) ([]byte, int, error) {
	if c == nil {
		c = NewProxyClient()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.Addr == "" {
		c.Addr = CubeProxyAddr
	}
	if c.Attempts < 1 {
		c.Attempts = 1
	}
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}
	if c.Backoff <= 0 {
		c.Backoff = 500 * time.Millisecond
	}
	if !strings.HasPrefix(urlPath, "/") {
		return nil, 0, errors.New("proxy path must be absolute")
	}
	host, err := TargetHost(targetCubeID)
	if err != nil {
		return nil, 0, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, c.Addr)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   c.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var lastErr error
	for attempt := 0; attempt < c.Attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.Addr+urlPath, nil)
		if reqErr != nil {
			return nil, 0, reqErr
		}
		req.Host = host
		resp, doErr := client.Do(req)
		if doErr == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProxyBody+1))
			_ = resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK && len(body) <= maxProxyBody {
				return body, resp.StatusCode, nil
			}
			if readErr != nil {
				lastErr = readErr
			} else if len(body) > maxProxyBody {
				lastErr = errors.New("proxy response exceeds bound")
			} else {
				lastErr = fmt.Errorf("proxy returned HTTP %d", resp.StatusCode)
			}
		} else {
			lastErr = doErr
		}
		if attempt+1 < c.Attempts {
			timer := time.NewTimer(c.Backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, 0, ctx.Err()
			case <-timer.C:
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("proxy fetch failed")
	}
	return nil, 0, lastErr
}

// ParseHealth decodes and validates one /health response.
func ParseHealth(body []byte) (Health, error) {
	var health Health
	if err := json.Unmarshal(body, &health); err != nil {
		return Health{}, fmt.Errorf("invalid health JSON: %w", err)
	}
	if !health.Ready || strings.TrimSpace(health.Package) == "" || strings.TrimSpace(health.Site) == "" {
		return Health{}, errors.New("health response is not ready or incomplete")
	}
	return health, nil
}

// CheckLocalPackageFile verifies /workspace/package.bin when present (the
// qualification transfers the exact package into verifier/capture guests). A
// missing file is tolerated for direct standalone runs; a present mismatch is
// refused.
func CheckLocalPackageFile(expectedDigest string) error {
	path := Workspace + "/package.bin"
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > MaxPackageBytes {
		return errors.New("local package.bin is not a valid regular file")
	}
	data, err := ReadRegularFileBounded(path, MaxPackageBytes)
	if err != nil {
		return err
	}
	if DigestBytes(data) != expectedDigest {
		return errors.New("local package.bin digest differs from the manifest")
	}
	return nil
}

var (
	scriptStyleRE = regexp.MustCompile(`(?is)<(script|style)\b[^>]*>.*?</(script|style)\s*>`)
	tagRE         = regexp.MustCompile(`(?s)<[^>]*>`)
)

// VisibleText renders a bounded HTML response as visible plain text. It drops
// scripts/styles, replaces tags with whitespace, unescapes entities and
// collapses whitespace.
func VisibleText(page []byte) string {
	text := scriptStyleRE.ReplaceAllString(string(page), " ")
	text = tagRE.ReplaceAllString(text, " ")
	text = html.UnescapeString(text)
	return strings.Join(strings.Fields(text), " ")
}
