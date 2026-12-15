package httputil

import (
	"net/url"
	"strconv"
	"strings"
)

// NormalizedTarget applies RFC 3986 syntax normalization without query or fragment.
func NormalizedTarget(target *url.URL) string {
	u := *target
	u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = "", "", "", false
	path := []byte(u.EscapedPath())
	out := path[:0]
	for i := 0; i < len(path); i++ {
		if path[i] != '%' {
			out = append(out, path[i])
			continue
		}
		v, _ := strconv.ParseUint(string(path[i+1:i+3]), 16, 8)
		c := byte(v)
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", rune(c)) {
			out = append(out, c)
		} else {
			const hex = "0123456789ABCDEF"
			out = append(out, '%', hex[c>>4], hex[c&15])
		}
		i += 2
	}
	if len(out) == 0 {
		out = []byte("/")
	}
	u.RawPath = string(out)
	u.Path, _ = url.PathUnescape(u.RawPath)
	return u.ResolveReference(&url.URL{Path: u.Path, RawPath: u.RawPath}).String()
}
