package registrydemo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// The local servers advertise HTTPS .test URLs without terminating TLS.
// This development-only transport sends public reads to the selected loopback
// listener, preserving Host. It never forwards credentials or follows redirects.
type localTransport struct{ base *url.URL }

func localPublicClient(rawURL string) (*http.Client, error) {
	base, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(base.Hostname())
	if ip == nil || !ip.IsLoopback() || base.Scheme != "http" || base.Path != "" {
		return nil, errors.New("these development examples require an HTTP loopback IP URL, e.g. http://127.0.0.1:8080")
	}
	return &http.Client{
		Transport: localTransport{base}, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (t localTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.URL.User != nil {
		return nil, errors.New("local public transport accepts only GET without userinfo")
	}
	copy := req.Clone(req.Context())
	copy.Host = req.URL.Host
	copy.URL.Scheme, copy.URL.Host = t.base.Scheme, t.base.Host
	copy.Header.Del("Authorization")
	copy.Header.Del("Cookie")
	return http.DefaultTransport.RoundTrip(copy)
}

func cachedDocument(ctx context.Context, client *http.Client, path, rawURL string) ([]byte, error) {
	if data, err := os.ReadFile(path); err == nil {
		return data, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("reading %s: HTTP %d", rawURL, resp.StatusCode)
	}
	const maximum = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maximum+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maximum {
		return nil, fmt.Errorf("document at %s exceeds 1 MiB", rawURL)
	}
	return data, saveFile(path, data)
}
