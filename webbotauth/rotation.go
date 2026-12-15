package webbotauth

import (
	"net/url"
	"time"

	"github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/internal/httputil"
)

// normalizedIdentifier applies RFC 3986 syntax normalization without query/fragment.
func normalizedIdentifier(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return httputil.NormalizedTarget(u)
}

func currentKeyMatches(vd *dnsid.VerifiedDomain, domain, endpoint, keyID string) (bool, error) {
	if vd == nil || vd.Domain() != domain || vd.KeySet() == nil || vd.Record() == nil {
		return false, wbaError("missing DNSid identity")
	}
	if normalizedIdentifier(endpoint) == normalizedIdentifier(vd.Record().KeyURI) {
		return false, wbaError("discovery identifies authenticated ku")
	}
	current, err := vd.KeySet().CurrentOperationalSigningKey(vd.Record().Version)
	if err != nil {
		return false, err
	}
	thumb, err := current.Thumbprint()
	return err == nil && thumb == keyID && current.Alg() == dnsid.JoseAlgEdDSA, err
}

func (p *Profile) allowKeyRefresh(domain string) bool {
	p.retryMu.Lock()
	defer p.retryMu.Unlock()
	now := p.currentTime()
	if now.Before(p.retryAt[domain]) {
		return false
	}
	for key, until := range p.retryAt {
		if !now.Before(until) {
			delete(p.retryAt, key)
		}
	}
	if len(p.retryAt) >= 1024 {
		return false
	}
	if p.retryAt == nil {
		p.retryAt = make(map[string]time.Time)
	}
	p.retryAt[domain] = now.Add(5 * time.Second)
	return true
}
