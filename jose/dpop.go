package jose

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/internal/cryptoutil"
	"github.com/dnsid-ai/dnsid-go/internal/joseutil"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"golang.org/x/net/http/httpguts"
)

// DPoPPurpose is selected by the application, never inferred from the proof.
type DPoPPurpose string

const (
	// DPoPStandalone proves possession without presenting OAuth credentials.
	DPoPStandalone DPoPPurpose = "standalone"
	// DPoPTokenEndpoint permits separate OAuth client authentication.
	DPoPTokenEndpoint DPoPPurpose = "token-endpoint"
	// DPoPProtectedResource requires an access token and authenticated binding.
	DPoPProtectedResource DPoPPurpose = "protected-resource"
)

// DPoPProof contains the original signed objects, including Header["jwk"].
// BeforeSignature receives an untrusted, isolated copy.
type DPoPProof struct {
	Header, Claims map[string]any
	JWK            map[string]any
}

// VerifiedDPoPProof establishes key possession, not identity or authorization.
type VerifiedDPoPProof struct {
	DPoPProof
	JKT string
}

// DPoPRequestProof is an isolated snapshot for application trust and replay checks.
type DPoPRequestProof struct {
	VerifiedDPoPProof
	Purpose     DPoPPurpose
	Method, URI string
	Headers     http.Header
}

// DPoPPolicy applies to one operation. Nil durations select defaults; skew and
// grace may be explicitly zero. Checks return an exclusive validity deadline
// (zero for no additional deadline) and must not consume replay state.
// BeforeSignature checks structure only. AfterSignature must finish trust
// and content checks before returning. ReplayKey defaults to JKT + ":" + jti.
type DPoPPolicy struct {
	Algorithms                      []dnsid.JoseAlg // nil permits EdDSA and ES256
	MaxAge, FutureSkew, ReplayGrace *time.Duration  // defaults: 120s, 30s, 5s
	MaxProofBytes, MaxJTIBytes      int             // defaults: 8192, 128
	RawPath                         bool            // preserve dot segments and escapes; require exact htu
	AllowedHeaders, AllowedClaims   []string        // signing extensions only
	BeforeSignature                 func(context.Context, DPoPProof) (time.Time, error)
	AfterSignature                  func(context.Context, DPoPRequestProof) (time.Time, error)
	ReplayKey                       func(context.Context, DPoPRequestProof) (string, error)
}

// DPoPSigner explicitly selects the proof key. Persist ExpectedJKT with bound
// credentials and supply it on every use, including refresh and retries.
type DPoPSigner struct {
	KeyProvider               dnsid.KeyProvider
	ExpectedJKT               string
	Policy                    DPoPPolicy
	ExtraHeaders, ExtraClaims map[string]any
}

// CreateDPoPProofOptions describes the outgoing HTTPS request.
type CreateDPoPProofOptions struct {
	Purpose              DPoPPurpose
	Method, URI          string
	Signer               DPoPSigner
	Nonce, AccessToken   string
	AdvertisedAlgorithms []string // nil when the recipient did not advertise
}

// DPoPTokenEvidence must come from authenticated validation of the exact
// access token, including issuer, audience, activity and required permissions.
type DPoPTokenEvidence struct {
	JKT        string    // authenticated cnf.jkt
	ValidUntil time.Time // required, exclusive
}

// VerifyDPoPProofOptions must contain the original uncombined request headers
// and the external HTTPS URI from trusted configuration and the actual path.
type VerifyDPoPProofOptions struct {
	Purpose       DPoPPurpose
	Method, URI   string
	Headers       http.Header
	Policy        DPoPPolicy
	ExpectedNonce string                                                   // empty rejects unsolicited nonces
	ValidateNonce func(context.Context, string) (time.Time, error)         // instead of ExpectedNonce
	ValidateToken func(context.Context, string) (DPoPTokenEvidence, error) // resource only
	// Atomically insert if absent through the inclusive deadline. Scope the store
	// to the protection space and share it across replicas. Fail closed on capacity.
	CheckAndRecord func(ctx context.Context, key string, retainUntil time.Time) (bool, error)
}

type dpopConfig struct {
	DPoPPolicy
	target           string
	age, skew, grace time.Duration
}

func configureDPoP(p DPoPPolicy, purpose DPoPPurpose, method, uri string) (dpopConfig, error) {
	c := dpopConfig{DPoPPolicy: p, age: 120 * time.Second, skew: 30 * time.Second, grace: 5 * time.Second}
	if p.MaxAge != nil {
		c.age = *p.MaxAge
	}
	if p.FutureSkew != nil {
		c.skew = *p.FutureSkew
	}
	if p.ReplayGrace != nil {
		c.grace = *p.ReplayGrace
	}
	if c.MaxProofBytes == 0 {
		c.MaxProofBytes = 8192
	}
	if c.MaxJTIBytes == 0 {
		c.MaxJTIBytes = 128
	}
	if c.age <= 0 || c.skew < 0 || c.grace < 0 || c.MaxProofBytes < 1 || c.MaxProofBytes > joseutil.MaxTokenBytes || c.MaxJTIBytes < 1 {
		return c, errors.New("DPoP: invalid limits")
	}
	if purpose != DPoPStandalone && purpose != DPoPTokenEndpoint && purpose != DPoPProtectedResource || !httpguts.ValidHeaderFieldName(method) {
		return c, errors.New("DPoP: invalid purpose or method")
	}
	c.Algorithms = slices.Clone(p.Algorithms)
	if c.Algorithms == nil {
		c.Algorithms = []dnsid.JoseAlg{dnsid.JoseAlgEdDSA, dnsid.JoseAlgES256}
	}
	if len(c.Algorithms) == 0 || slices.ContainsFunc(c.Algorithms, func(a dnsid.JoseAlg) bool { return !a.Valid() }) {
		return c, errors.New("DPoP: invalid algorithms")
	}
	for _, names := range [][]string{p.AllowedHeaders, p.AllowedClaims} {
		seen := map[string]bool{}
		for _, name := range names {
			if name == "" || seen[name] {
				return c, errors.New("DPoP: invalid extension names")
			}
			seen[name] = true
		}
	}
	target, err := dpopTarget(uri, p.RawPath)
	c.target = target
	return c, err
}

func (c dpopConfig) fresh(ctx context.Context, issued, until time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	if deadline, ok := ctx.Deadline(); ok && !now.Before(deadline) {
		return context.DeadlineExceeded
	}
	if issued.After(now.Add(c.skew)) || now.After(issued.Add(c.age)) || !until.IsZero() && !now.Before(until) {
		return errors.New("DPoP: stale proof or evidence")
	}
	return nil
}

func tokenHash(token string) string {
	hash := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func dpopExtensions(extra map[string]any, allowed []string, reserved ...string) (map[string]any, error) {
	fields := make(map[string]any, len(extra))
	for name, v := range extra {
		if !slices.Contains(allowed, name) || slices.Contains(reserved, name) {
			return nil, errors.New("DPoP: disallowed extension")
		}
		fields[name] = v
	}
	return fields, nil
}

// CreatedDPoPProof pairs the compact JWT with its actual signing key thumbprint.
type CreatedDPoPProof struct{ Compact, JKT string }

// CreateDPoPProof signs one fresh request. It verifies the result against the
// embedded key so a concurrent provider rotation cannot produce a mismatched proof.
func CreateDPoPProof(ctx context.Context, o CreateDPoPProofOptions) (*CreatedDPoPProof, error) {
	ctx, cancel := dnsid.VerificationContext(ctx)
	defer cancel()
	s := o.Signer
	c, err := configureDPoP(s.Policy, o.Purpose, o.Method, o.URI)
	if err != nil {
		return nil, err
	}
	if s.KeyProvider == nil || (o.Purpose == DPoPProtectedResource) != (o.AccessToken != "") ||
		o.AccessToken != "" && !ValidDPoPAccessToken(o.AccessToken) ||
		o.Nonce != "" && !validNonce(o.Nonce) {
		return nil, errors.New("DPoP: invalid signer, token or nonce")
	}
	h, err := dpopExtensions(s.ExtraHeaders, c.AllowedHeaders, "alg", "typ", "jwk", "kid", "crit", "b64", "jku", "x5u")
	if err != nil {
		return nil, err
	}
	claims, err := dpopExtensions(s.ExtraClaims, c.AllowedClaims, "jti", "iat", "htm", "htu", "ath", "nonce")
	if err != nil {
		return nil, err
	}
	advertised := slices.Clone(o.AdvertisedAlgorithms)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(s.KeyProvider.JWK())
	if err != nil || len(raw) > joseutil.MaxHeaderBytes {
		return nil, errDPoPKey
	}
	fields, err := joseutil.DecodeObject(raw)
	if err != nil {
		return nil, errDPoPKey
	}
	key, err := c.publicKey(fields)
	if err != nil {
		return nil, err
	}
	if advertised != nil && !slices.Contains(advertised, string(key.alg)) {
		return nil, errors.New("DPoP: algorithm not accepted by recipient")
	}
	if s.ExpectedJKT != "" && key.jkt != s.ExpectedJKT {
		return nil, errors.New("DPoP: credential key mismatch")
	}
	h["typ"], h["alg"], h["jwk"] = "dpop+jwt", key.alg, key.minimal
	id, err := randomJTI()
	if err != nil {
		return nil, err
	}
	issued := time.Now().Truncate(time.Second)
	claims["jti"], claims["iat"], claims["htm"], claims["htu"] = id, issued.Unix(), o.Method, c.target
	if o.Nonce != "" {
		claims["nonce"] = o.Nonce
	}
	if o.AccessToken != "" {
		claims["ath"] = tokenHash(o.AccessToken)
	}
	header, err := json.Marshal(h)
	if err != nil || len(header) > joseutil.MaxHeaderBytes {
		return nil, errors.New("DPoP: invalid header")
	}
	payload, err := json.Marshal(claims)
	if err != nil || len(payload) > joseutil.MaxPayloadBytes {
		return nil, errors.New("DPoP: invalid claims")
	}
	enc := base64.RawURLEncoding
	// Both algorithms encode 64 signature bytes, plus one separator.
	if enc.EncodedLen(len(header))+enc.EncodedLen(len(payload))+88 > c.MaxProofBytes || len(id) > c.MaxJTIBytes {
		return nil, errors.New("DPoP: proof or identifier too large")
	}
	proof, err := decodeDPoP(header, payload)
	if err != nil {
		return nil, err
	}
	var until time.Time
	if c.BeforeSignature != nil {
		until, err = c.BeforeSignature(ctx, proof)
		if err != nil {
			return nil, err
		}
	}
	if err := c.fresh(ctx, issued, until); err != nil {
		return nil, err
	}
	input := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	sig, err := s.KeyProvider.Sign([]byte(input))
	if err != nil {
		return nil, err
	}
	if sig == nil || !key.verify(input, sig.Signature) {
		return nil, errors.New("DPoP: signing key mismatch")
	}
	if err := c.fresh(ctx, issued, until); err != nil {
		return nil, err
	}
	return &CreatedDPoPProof{Compact: input + "." + enc.EncodeToString(sig.Signature), JKT: key.jkt}, nil
}

var errDPoPKey = errors.New("DPoP: invalid or incompatible public key")

type dpopKey struct {
	alg     dnsid.JoseAlg
	minimal map[string]any
	jkt     string
	key     jwk.Key
}

func (k dpopKey) verify(input string, sig []byte) bool {
	return joseutil.VerifySignature(joseutil.ProtectedHeader{Alg: k.alg}, joseutil.SignatureParts{SigningInput: []byte(input), Signature: sig}, []jwk.Key{k.key})
}

func hasField(m map[string]any, k string) bool { _, ok := m[k]; return ok }
func validOptionalKid(m map[string]any) bool {
	_, ok := m["kid"].(string)
	return ok || !hasField(m, "kid")
}

func (c dpopConfig) publicKey(m map[string]any) (dpopKey, error) {
	var k dpopKey
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "n", "e"} {
		if hasField(m, name) {
			return k, errDPoPKey
		}
	}
	coords := []string{"x"}
	switch {
	case m["kty"] == "OKP" && m["crv"] == "Ed25519" && !hasField(m, "y"):
		k.alg = dnsid.JoseAlgEdDSA
	case m["kty"] == "EC" && m["crv"] == "P-256":
		k.alg = dnsid.JoseAlgES256
		coords = append(coords, "y")
	default:
		return k, errDPoPKey
	}
	if !slices.Contains(c.Algorithms, k.alg) || !validOptionalKid(m) || hasField(m, "alg") && m["alg"] != string(k.alg) || hasField(m, "use") && m["use"] != "sig" {
		return k, errDPoPKey
	}
	if v, ok := m["key_ops"]; ok {
		ops, ok := v.([]any)
		if !ok || len(ops) != 1 || ops[0] != "verify" {
			return k, errDPoPKey
		}
	}
	k.minimal = map[string]any{"kty": m["kty"], "crv": m["crv"]}
	for _, name := range coords {
		s, _ := m[name].(string)
		b, err := joseutil.DecodeBase64URL(s)
		if err != nil || len(b) != 32 || k.alg == dnsid.JoseAlgEdDSA && !cryptoutil.ValidEd25519PublicKey(b) {
			return k, errDPoPKey
		}
		k.minimal[name] = s
	}
	canonical, err := json.Marshal(k.minimal)
	if err != nil {
		return k, errDPoPKey
	}
	k.key, err = jwk.ParseKey(canonical)
	if err != nil || k.key.Validate() != nil {
		return k, errDPoPKey
	}
	thumb, err := k.key.Thumbprint(crypto.SHA256)
	if err != nil {
		return k, errDPoPKey
	}
	k.jkt = base64.RawURLEncoding.EncodeToString(thumb)
	return k, nil
}

func decodeDPoP(header, payload []byte) (DPoPProof, error) {
	h, err := joseutil.DecodeObject(header)
	if err != nil {
		return DPoPProof{}, errors.New("DPoP: invalid header JSON")
	}
	claims, err := joseutil.DecodeObject(payload)
	if err != nil {
		return DPoPProof{}, errors.New("DPoP: invalid claims JSON")
	}
	key, _ := h["jwk"].(map[string]any)
	return DPoPProof{Header: h, Claims: claims, JWK: key}, nil
}

var dpopVerifications = make(chan struct{}, 256)

// VerifyDPoPProof checks possession, binding and caller policy before committing
// replay state. It rejects excess work at 256 concurrent verifications per process.
// Callbacks must honor the context (default deadline: 30 seconds).
func VerifyDPoPProof(ctx context.Context, o VerifyDPoPProofOptions) (*VerifiedDPoPProof, error) {
	ctx, cancel := dnsid.VerificationContext(ctx)
	defer cancel()
	select {
	case dpopVerifications <- struct{}{}:
		defer func() { <-dpopVerifications }()
	default:
		return nil, errors.New("DPoP: verification capacity exhausted")
	}
	c, err := configureDPoP(o.Policy, o.Purpose, o.Method, o.URI)
	if err != nil {
		return nil, err
	}
	if o.CheckAndRecord == nil || (o.Purpose == DPoPProtectedResource) != (o.ValidateToken != nil) || o.ExpectedNonce != "" && (o.ValidateNonce != nil || !validNonce(o.ExpectedNonce)) {
		return nil, errors.New("DPoP: invalid verification dependencies")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	compact, token, err := dpopCredentials(o.Headers, o.Purpose, c.MaxProofBytes)
	if err != nil {
		return nil, err
	}
	if c.AfterSignature != nil || c.ReplayKey != nil {
		o.Headers = o.Headers.Clone()
	}
	parts, header, payload, err := joseutil.Compact(compact)
	if err != nil || len(parts[2]) != 86 {
		return nil, errors.New("DPoP: malformed compact JWS")
	}
	proof, err := decodeDPoP(header, payload)
	if err != nil {
		return nil, err
	}
	key, err := c.publicKey(proof.JWK)
	if err != nil {
		return nil, err
	}
	h, m := proof.Header, proof.Claims
	if h["typ"] != "dpop+jwt" || h["alg"] != string(key.alg) || hasField(h, "crit") || hasField(h, "b64") || !validOptionalKid(h) {
		return nil, errors.New("DPoP: invalid protected header")
	}
	id, _ := m["jti"].(string)
	method, _ := m["htm"].(string)
	uri, _ := m["htu"].(string)
	issued, ok := joseutil.NumericDate(m["iat"])
	nonce, _ := m["nonce"].(string)
	_, ath := m["ath"].(string)
	if !ok || id == "" || len(id) > c.MaxJTIBytes || method == "" || uri == "" ||
		hasField(m, "nonce") && !validNonce(nonce) ||
		hasField(m, "ath") != ath || ath != (token != "") {
		return nil, errors.New("DPoP: invalid claims")
	}
	var until time.Time
	// Retain the earliest evidence expiry across all dependencies.
	check := func(end time.Time, err error) error {
		if err != nil {
			return err
		}
		if !end.IsZero() && (until.IsZero() || end.Before(until)) {
			until = end
		}
		return c.fresh(ctx, issued, until)
	}
	if c.BeforeSignature != nil {
		copyProof, _ := decodeDPoP(header, payload)
		if err := check(c.BeforeSignature(ctx, copyProof)); err != nil {
			return nil, err
		}
	}
	sig, _ := joseutil.DecodeBase64URL(parts[2]) // already checked by Compact
	if !key.verify(parts[0]+"."+parts[1], sig) {
		return nil, errors.New("DPoP: invalid signature")
	}
	if method != o.Method || strings.ContainsAny(uri, "?#") {
		return nil, errors.New("DPoP: request mismatch")
	}
	if !c.RawPath {
		uri, err = dpopTarget(uri, false)
	}
	if err != nil || uri != c.target {
		return nil, errors.New("DPoP: target mismatch")
	}
	if token != "" && m["ath"] != tokenHash(token) {
		return nil, errors.New("DPoP: token hash mismatch")
	}
	if err := c.fresh(ctx, issued, until); err != nil {
		return nil, err
	}
	if o.ValidateNonce != nil {
		if nonce == "" {
			return nil, errors.New("DPoP: missing nonce")
		}
		if err := check(o.ValidateNonce(ctx, nonce)); err != nil {
			return nil, err
		}
	} else if nonce != o.ExpectedNonce {
		return nil, errors.New("DPoP: nonce mismatch")
	}
	if o.ValidateToken != nil {
		evidence, err := o.ValidateToken(ctx, token)
		if err != nil {
			return nil, err
		}
		if evidence.JKT != key.jkt || evidence.ValidUntil.IsZero() {
			return nil, errors.New("DPoP: missing or mismatched token binding")
		}
		if err := check(evidence.ValidUntil, nil); err != nil {
			return nil, err
		}
	}
	snapshot := func() DPoPRequestProof {
		copyProof, _ := decodeDPoP(header, payload)
		return DPoPRequestProof{VerifiedDPoPProof: VerifiedDPoPProof{DPoPProof: copyProof, JKT: key.jkt}, Purpose: o.Purpose, Method: o.Method, URI: o.URI, Headers: o.Headers.Clone()}
	}
	if c.AfterSignature != nil {
		if err := check(c.AfterSignature(ctx, snapshot())); err != nil {
			return nil, err
		}
	}
	replay := key.jkt + ":" + id
	if c.ReplayKey != nil {
		replay, err = c.ReplayKey(ctx, snapshot())
		if err != nil {
			return nil, err
		}
	}
	if replay == "" || len(replay) > 8192 {
		return nil, errors.New("DPoP: invalid replay key")
	}
	if err := c.fresh(ctx, issued, until); err != nil {
		return nil, err
	}
	stored, err := o.CheckAndRecord(ctx, replay, issued.Add(c.age).Add(c.grace))
	if err != nil {
		return nil, err
	}
	if !stored {
		return nil, errors.New("DPoP: replay or store unavailable")
	}
	if err := c.fresh(ctx, issued, until); err != nil {
		return nil, err
	}
	return &VerifiedDPoPProof{DPoPProof: proof, JKT: key.jkt}, nil
}
