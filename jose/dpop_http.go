package jose

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/dnsid-ai/dnsid-go/internal/httputil"
	"github.com/dnsid-ai/dnsid-go/internal/joseutil"
	"golang.org/x/net/http/httpguts"
)

var (
	dpopPath       = regexp.MustCompile(`^[-A-Za-z0-9._~!$&'()*+,;=:@%/]*$`)
	token68        = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)
	nonceSyntax    = regexp.MustCompile(`^[\x21\x23-\x2b\x2d-\x5b\x5d-\x7e]+$`)
	errTarget      = errors.New("DPoP: invalid absolute HTTPS URI")
	errCredentials = errors.New("DPoP: missing, duplicate or invalid credentials")
)

func dpopTarget(raw string, preserve bool) (string, error) {
	if len(raw) > joseutil.MaxTokenBytes || strings.ContainsAny(raw, " \t\\") || !httpguts.ValidHeaderFieldValue(raw) {
		return "", errTarget
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.HasSuffix(u.Host, ":") || strings.Contains(u.Host, "%") {
		return "", errTarget
	}
	if strings.ContainsAny(u.Hostname(), ":[]") || strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.Is6() || !strings.HasPrefix(u.Host, "[") {
			return "", errTarget
		}
	} else if !httpguts.ValidHostHeader(u.Host) {
		return "", errTarget
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", errTarget
		}
	}
	u.Host = strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	path := u.EscapedPath()
	// EscapedPath may repair illegal input. Require the actual original path.
	base, _, _ := strings.Cut(raw, "?")
	base, _, _ = strings.Cut(base, "#")
	if !dpopPath.MatchString(path) || !strings.HasSuffix(base, path) {
		return "", errTarget
	}
	if !preserve {
		return httputil.NormalizedTarget(u), nil
	}
	if path == "" {
		path = "/"
	}
	return "https://" + u.Host + path, nil
}

// ValidDPoPAccessToken checks token68 syntax, not token authenticity.
func ValidDPoPAccessToken(token string) bool {
	return len(token) <= joseutil.MaxTokenBytes && token68.MatchString(token)
}
func validNonce(n string) bool { return len(n) <= 1024 && nonceSyntax.MatchString(n) }

// Check map keys too: Header.Get misses noncanonical keys and empty fields.
func singleField(h http.Header, name string) (string, bool, error) {
	var value string
	found := false
	for k, v := range h {
		if strings.EqualFold(k, name) {
			if found || len(v) != 1 {
				return "", true, errCredentials
			}
			found, value = true, v[0]
		}
	}
	return value, found, nil
}

func dpopCredentials(h http.Header, purpose DPoPPurpose, limit int) (string, string, error) {
	count, size := 0, 0
	for k, values := range h {
		count += max(1, len(values))
		if count > 1024 || !httpguts.ValidHeaderFieldName(k) {
			return "", "", errCredentials
		}
		for _, v := range values {
			size += len(k) + len(v)
			if size > 2<<20 || !httpguts.ValidHeaderFieldValue(v) {
				return "", "", errCredentials
			}
		}
	}
	proof, _, err := singleField(h, "DPoP")
	if err != nil || len(proof) > limit || strings.Count(proof, ".") != 2 {
		return "", "", errCredentials
	}
	auth, present, err := singleField(h, "Authorization")
	if err != nil {
		return "", "", err
	}
	switch purpose {
	case DPoPStandalone:
		if present {
			return "", "", errCredentials
		}
	case DPoPTokenEndpoint:
		scheme, _, _ := strings.Cut(strings.TrimSpace(auth), " ")
		if present && (!httpguts.ValidHeaderFieldName(scheme) || strings.EqualFold(scheme, "DPoP") || strings.EqualFold(scheme, "Bearer") || strings.Contains(auth, ",")) {
			return "", "", errCredentials
		}
	case DPoPProtectedResource:
		scheme, rest, _ := strings.Cut(auth, " ")
		token := strings.TrimLeft(rest, " ")
		if !strings.EqualFold(scheme, "DPoP") || !ValidDPoPAccessToken(token) {
			return "", "", errCredentials
		}
		return proof, token, nil
	}
	return proof, "", nil
}

// ReadDPoPNonce returns a single response nonce, or empty if absent.
func ReadDPoPNonce(h http.Header) (string, error) {
	n, present, err := singleField(h, "DPoP-Nonce")
	if err != nil || present && !validNonce(n) {
		return "", errors.New("DPoP: invalid or duplicate nonce")
	}
	return n, nil
}

// DPoPResourceState belongs to one resource server, never an authorization server.
type DPoPResourceState struct {
	Origin, Nonce, Error string
	Algorithms           []string
}

func resourceOrigin(req *http.Request) (string, error) {
	if req == nil || req.URL == nil || req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) || req.URL.User != nil || req.URL.Opaque != "" {
		return "", errTarget
	}
	target, err := dpopTarget(req.URL.String(), true)
	if err != nil {
		return "", err
	}
	authority, _, _ := strings.Cut(strings.TrimPrefix(target, "https://"), "/")
	return "https://" + authority, nil
}

// AttachDPoPProof returns a signed clone after client defaults have been applied.
// Send it once with a redirect-disabled client. A retry requires a fresh proof.
func AttachDPoPProof(req *http.Request, signer DPoPSigner, token string, state *DPoPResourceState) (*http.Request, error) {
	origin, err := resourceOrigin(req)
	if err != nil {
		return nil, err
	}
	if signer.ExpectedJKT == "" {
		return nil, errors.New("DPoP: missing credential thumbprint")
	}
	for _, name := range []string{"Authorization", "DPoP"} {
		if _, present, _ := singleField(req.Header, name); present {
			return nil, errCredentials
		}
	}
	out := req.Clone(req.Context())
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	if out.Method == "" {
		out.Method = http.MethodGet
	}
	opts := CreateDPoPProofOptions{Purpose: DPoPProtectedResource, Signer: signer, Method: out.Method, URI: out.URL.String(), AccessToken: token}
	if state != nil {
		if origin != state.Origin {
			return nil, errors.New("DPoP: resource origin mismatch")
		}
		opts.Nonce, opts.AdvertisedAlgorithms = state.Nonce, state.Algorithms
	}
	proof, err := CreateDPoPProof(out.Context(), opts)
	if err != nil {
		return nil, err
	}
	out.Header.Set("Authorization", "DPoP "+token)
	out.Header.Set("DPoP", proof.Compact)
	return out, nil
}

// ReadDPoPResourceResponse updates nonce and algorithm hints without retrying.
// Pass the response from a redirect-disabled client and that server's prior state.
func ReadDPoPResourceResponse(resp *http.Response, previous *DPoPResourceState) (*DPoPResourceState, error) {
	if resp == nil || resp.Request == nil || resp.Request.Response != nil || resp.StatusCode/100 == 3 {
		return nil, errors.New("DPoP: missing request or redirect")
	}
	origin, err := resourceOrigin(resp.Request)
	if err != nil {
		return nil, err
	}
	s := &DPoPResourceState{Origin: origin}
	if previous != nil {
		if previous.Origin != origin {
			return nil, errors.New("DPoP: resource origin mismatch")
		}
		s.Nonce, s.Algorithms = previous.Nonce, slices.Clone(previous.Algorithms)
	}
	nonce, err := ReadDPoPNonce(resp.Header)
	if err != nil {
		return nil, err
	}
	if nonce != "" {
		s.Nonce = nonce
	}
	if resp.StatusCode == http.StatusUnauthorized {
		params, err := dpopChallenge(resp.Header)
		if err != nil {
			return nil, err
		}
		s.Error = params["error"]
		if s.Error == "use_dpop_nonce" && nonce == "" {
			return nil, errors.New("DPoP: missing challenge nonce")
		}
		if algs, ok := params["algs"]; ok {
			s.Algorithms = strings.Split(algs, " ")
		}
	}
	return s, nil
}

// A comma can separate challenges or parameters, or occur inside a quoted value.
func dpopChallenge(h http.Header) (map[string]string, error) {
	params := map[string]string{}
	invalid := errors.New("DPoP: invalid resource challenge")
	budget := 16384
	seen := false
	for name, values := range h {
		if !strings.EqualFold(name, "WWW-Authenticate") {
			continue
		}
		for _, line := range values {
			budget -= len(line) + 1
			if budget < 0 {
				return nil, invalid
			}
			active := false
			for line != "" {
				quoted := false
				end := len(line)
				for i := 0; i < len(line); i++ {
					if quoted && line[i] == '\\' {
						i++
						continue
					}
					if line[i] == '"' {
						quoted = !quoted
					}
					if !quoted && line[i] == ',' {
						end = i
						break
					}
				}
				if quoted {
					return nil, invalid
				}
				field := strings.TrimSpace(line[:end])
				line = line[min(end+1, len(line)):]
				if field == "" {
					continue
				}
				i := strings.IndexAny(field, " \t=")
				if i < 0 {
					i = len(field)
				}
				if i == 0 {
					return nil, invalid
				}
				rest := strings.TrimSpace(field[i:])
				if !strings.HasPrefix(rest, "=") {
					active = strings.EqualFold(field[:i], "DPoP")
					if active && seen {
						return nil, invalid
					}
					seen = seen || active
					field = rest
				}
				if !active || field == "" {
					continue
				}
				k, v, ok := strings.Cut(field, "=")
				k = strings.ToLower(strings.TrimSpace(k))
				v = strings.TrimSpace(v)
				if _, dup := params[k]; dup || !ok || !httpguts.ValidHeaderFieldName(k) {
					return nil, invalid
				}
				if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
					var b strings.Builder
					for i := 1; i < len(v)-1; i++ {
						if v[i] == '"' {
							return nil, invalid
						}
						if v[i] == '\\' {
							i++
							if i == len(v)-1 {
								return nil, invalid
							}
						}
						b.WriteByte(v[i])
					}
					v = b.String()
				} else if !httpguts.ValidHeaderFieldName(v) {
					return nil, invalid
				}
				params[k] = v
			}
		}
	}
	return params, nil
}
