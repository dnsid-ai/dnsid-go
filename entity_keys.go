package dnsid

import (
	"fmt"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// DNSid JWK key roles carried in the "dnsid_role" member of keys served at
// the ek endpoint.
const (
	// DNSidRoleMaster marks the accountable entity master key.
	DNSidRoleMaster = "master"
	// DNSidRoleCurrent marks the single current record-signing key.
	DNSidRoleCurrent = "current"
	// DNSidRoleSuperseded marks a superseded key of the current signing-key
	// chain.
	DNSidRoleSuperseded = "superseded"
)

// DNSid JWK member names registered by draft 01.
const (
	// JWKParamDNSidRole is the JWK member carrying a served key's role.
	JWKParamDNSidRole = "dnsid_role"
	// JWKParamDNSidCert is the JWK member carrying a served signing key's
	// certificate as a compact JWS: the master certificate for the chain
	// root, the predecessor's succession certificate otherwise.
	JWKParamDNSidCert = "dnsid_cert"
)

// EntityKeyChainStatus is the canonical signing-key chain status, defined in
// the log package (which this package imports). Re-exported here so callers
// can use dnsid.EntityKeyChainStatus without importing the log package
// directly.
type EntityKeyChainStatus = dnsidlog.EntityKeyChainStatus

// Typed chain-status constants for callers that want the
// EntityKeyChainStatus type.
const (
	EntityKeyStatusCurrent    = dnsidlog.EntityKeyStatusCurrent
	EntityKeyStatusSuperseded = dnsidlog.EntityKeyStatusSuperseded
	EntityKeyStatusReplaced   = dnsidlog.EntityKeyStatusReplaced
	EntityKeyStatusUnknown    = dnsidlog.EntityKeyStatusUnknown
)

// servedEntityKey is one key served at the ek endpoint, with its DNSid role
// and, when present, the certificate served in dnsid_cert.
type servedEntityKey struct {
	key         jwk.Key
	kid         string
	thumbprint  string
	alg         JoseAlg
	role        string
	certCompact string
}

// servedEntityKeys is the parsed, structurally validated ek key set: the
// master key, exactly one current record-signing key, and every superseded
// key of the current chain.
type servedEntityKeys struct {
	master     *servedEntityKey
	current    *servedEntityKey
	superseded []*servedEntityKey

	byThumbprint map[string]*servedEntityKey
}

// locate returns the served record-signing key with the given RFC 7638
// thumbprint, or nil. The master key is not a record-signing key and is
// never returned.
func (s *servedEntityKeys) locate(thumbprint string) *servedEntityKey {
	key := s.byThumbprint[thumbprint]
	if key == nil || key.role == DNSidRoleMaster {
		return nil
	}
	return key
}

// signingKeys returns the served record-signing keys: the current key and
// every superseded key, master excluded.
func (s *servedEntityKeys) signingKeys() []*servedEntityKey {
	keys := make([]*servedEntityKey, 0, len(s.superseded)+1)
	keys = append(keys, s.current)
	keys = append(keys, s.superseded...)
	return keys
}

// thumbprints returns the set of all served key thumbprints, master
// included.
func (s *servedEntityKeys) thumbprints() map[string]bool {
	set := make(map[string]bool, len(s.byThumbprint))
	for thumb := range s.byThumbprint {
		set[thumb] = true
	}
	return set
}

// parseServedEntityKeys validates the structural ek endpoint requirements of
// draft 01 over an already-parsed JWK set: every key carries kid, an explicit
// alg consistent with its key type, and a dnsid_role; the set holds the
// master key, exactly one current record-signing key, and any superseded
// keys; and all served keys are pairwise distinct by RFC 7638 thumbprint
// (Key Role Separation).
func parseServedEntityKeys(set jwk.Set) (*servedEntityKeys, error) {
	if set == nil || set.Len() == 0 {
		return nil, fmt.Errorf("dnsid: entity key set is empty")
	}
	parsed := &servedEntityKeys{byThumbprint: make(map[string]*servedEntityKey, set.Len())}
	for i := range set.Len() {
		key, _ := set.Key(i)
		if key == nil {
			return nil, fmt.Errorf("dnsid: entity key set holds a nil key")
		}
		if !signingKeyEligible(key) {
			return nil, fmt.Errorf("dnsid: entity key at index %d is not eligible for signing", i)
		}
		kid, ok := key.KeyID()
		if !ok || kid == "" {
			return nil, fmt.Errorf("dnsid: entity key at index %d is missing kid", i)
		}
		alg, ok := jwkAlg(key)
		if !ok || !alg.Valid() {
			return nil, fmt.Errorf("dnsid: entity key %q must include alg", kid)
		}
		if inferred, supported := algForJWK(key); !supported || inferred != alg {
			return nil, fmt.Errorf("dnsid: entity key %q alg %q is inconsistent with its key type", kid, alg)
		}
		if !key.Has(JWKParamDNSidRole) {
			return nil, fmt.Errorf("dnsid: entity key %q is missing %s", kid, JWKParamDNSidRole)
		}
		var role string
		if err := key.Get(JWKParamDNSidRole, &role); err != nil {
			return nil, fmt.Errorf("dnsid: entity key %q %s: %w", kid, JWKParamDNSidRole, err)
		}
		var certCompact string
		if key.Has(JWKParamDNSidCert) {
			if err := key.Get(JWKParamDNSidCert, &certCompact); err != nil {
				return nil, fmt.Errorf("dnsid: entity key %q %s: %w", kid, JWKParamDNSidCert, err)
			}
			if certCompact == "" {
				return nil, fmt.Errorf("dnsid: entity key %q carries an empty %s", kid, JWKParamDNSidCert)
			}
		}
		thumbprint, err := (&JWK{key: key}).Thumbprint()
		if err != nil {
			return nil, fmt.Errorf("dnsid: entity key %q thumbprint: %w", kid, err)
		}
		if parsed.byThumbprint[thumbprint] != nil {
			return nil, fmt.Errorf("dnsid: entity key set serves two keys with thumbprint %q", thumbprint)
		}
		served := &servedEntityKey{
			key:         key,
			kid:         kid,
			thumbprint:  thumbprint,
			alg:         alg,
			role:        role,
			certCompact: certCompact,
		}
		switch role {
		case DNSidRoleMaster:
			if parsed.master != nil {
				return nil, fmt.Errorf("dnsid: entity key set serves more than one master key")
			}
			parsed.master = served
		case DNSidRoleCurrent:
			if parsed.current != nil {
				return nil, fmt.Errorf("dnsid: entity key set serves more than one current record-signing key")
			}
			parsed.current = served
		case DNSidRoleSuperseded:
			parsed.superseded = append(parsed.superseded, served)
		default:
			return nil, fmt.Errorf("dnsid: entity key %q has unsupported %s %q", kid, JWKParamDNSidRole, role)
		}
		parsed.byThumbprint[thumbprint] = served
	}
	if parsed.master == nil {
		return nil, fmt.Errorf("dnsid: entity key set is missing the master key")
	}
	if parsed.current == nil {
		return nil, fmt.Errorf("dnsid: entity key set is missing a current record-signing key")
	}
	return parsed, nil
}

// entityKeyCertResolver resolves the certificate (compact JWS) for a served
// record-signing key when the key's dnsid_cert member is absent. A nil
// resolver means the only source is dnsid_cert.
type entityKeyCertResolver func(key *servedEntityKey) (string, error)

// validateChainPath validates the signing-key chain from the located
// record-signing key back to the chain root per the draft 01 certificate
// validation procedure, and returns the validated chain root key. Every
// certificate on the path is checked for its position: the chain root's
// master certificate against the served master key, and each succession
// certificate against its predecessor, with the gi binding enforced on all
// of them.
func (s *servedEntityKeys) validateChainPath(located *servedEntityKey, governanceID string, resolve entityKeyCertResolver) (*servedEntityKey, error) {
	if located == nil {
		return nil, fmt.Errorf("dnsid: no record-signing key to validate")
	}
	type pathStep struct {
		key  *servedEntityKey
		cert *entityKeyCertificate
	}
	var path []pathStep
	visited := make(map[string]bool)
	cur := located
	var root *servedEntityKey
	for {
		if visited[cur.thumbprint] {
			return nil, fmt.Errorf("dnsid: entity key chain contains a cycle")
		}
		visited[cur.thumbprint] = true
		compact := cur.certCompact
		if compact == "" {
			if resolve == nil {
				return nil, fmt.Errorf("dnsid: entity key %q has no certificate and no log is available to resolve one", cur.kid)
			}
			resolved, err := resolve(cur)
			if err != nil {
				return nil, fmt.Errorf("dnsid: resolving certificate for entity key %q: %w", cur.kid, err)
			}
			if resolved == "" {
				return nil, fmt.Errorf("dnsid: no certificate recorded for entity key %q", cur.kid)
			}
			compact = resolved
		}
		cert, err := parseEntityKeyCertificate(compact)
		if err != nil {
			return nil, err
		}
		path = append(path, pathStep{key: cur, cert: cert})
		if cert.typ == CertificateTypeMaster {
			root = cur
			break
		}
		predecessor := s.locate(cert.predecessorThumbprint)
		if predecessor == nil {
			return nil, fmt.Errorf("dnsid: entity key %q names a predecessor that is not served", cur.kid)
		}
		cur = predecessor
	}
	for _, step := range path {
		signer := s.master.key
		chainRoot := step.key == root
		if !chainRoot {
			signer = s.byThumbprint[step.cert.predecessorThumbprint].key
		}
		if err := step.cert.validateForPosition(signer, step.key.key, chainRoot, governanceID, root.thumbprint); err != nil {
			return nil, err
		}
	}
	return root, nil
}
