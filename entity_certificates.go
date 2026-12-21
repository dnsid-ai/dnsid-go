package dnsid

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// The entity-key certificate types of draft 01. Certificates are compact JWS
// objects served in the "dnsid_cert" JWK member at the ek endpoint and
// recorded in entity-key lifecycle events.
const (
	// CertificateTypeMaster is the "typ" of a master certificate: the
	// accountable entity master key certifying a signing-key chain root.
	CertificateTypeMaster = "dnsid-ek-master-cert"
	// CertificateTypeSuccession is the "typ" of a succession certificate: a
	// record-signing key certifying its successor.
	CertificateTypeSuccession = "dnsid-ek-succession"
)

// Size bounds for one compact-JWS entity-key certificate.
const (
	maxCertificateHeaderBytes    = 4 << 10
	maxCertificatePayloadBytes   = 64 << 10
	maxCertificateSignatureBytes = 1 << 10
)

// entityKeyCertificate is one parsed entity-key certificate: a compact JWS
// whose protected header carries exactly alg, kid (the signer's RFC 7638
// thumbprint), and typ, and whose payload members depend on typ.
type entityKeyCertificate struct {
	compact          string
	typ              string
	alg              JoseAlg
	signerThumbprint string

	governanceID string
	issuedAt     time.Time

	// Master certificate members.
	masterThumbprint string  // mkt
	chainRootKey     jwk.Key // crk

	// Succession certificate members.
	predecessorThumbprint string  // pkt
	successorKey          jwk.Key // nk
	chainRootThumbprint   string  // crt

	signingInput []byte
	signature    []byte
}

// certifiedKey returns the public key the certificate certifies: crk for a
// master certificate, nk for a succession certificate.
func (c *entityKeyCertificate) certifiedKey() jwk.Key {
	if c.typ == CertificateTypeMaster {
		return c.chainRootKey
	}
	return c.successorKey
}

// signerThumbprintMember returns the payload member naming the certifying
// key: mkt for a master certificate, pkt for a succession certificate.
func (c *entityKeyCertificate) signerThumbprintMember() string {
	if c.typ == CertificateTypeMaster {
		return c.masterThumbprint
	}
	return c.predecessorThumbprint
}

func decodeCertificateSegment(segment string, limit int, what string) ([]byte, error) {
	if segment == "" {
		return nil, fmt.Errorf("dnsid: certificate %s is empty", what)
	}
	// Go's base64 decoder skips CR and LF even in strict mode; reject them
	// explicitly so only the RFC 7515 unpadded base64url alphabet is accepted.
	if strings.ContainsAny(segment, "=+/\r\n") {
		return nil, fmt.Errorf("dnsid: certificate %s is not unpadded base64url", what)
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(segment)
	if err != nil {
		return nil, fmt.Errorf("dnsid: certificate %s: %w", what, err)
	}
	if len(decoded) > limit {
		return nil, fmt.Errorf("dnsid: certificate %s exceeds %d bytes", what, limit)
	}
	return decoded, nil
}

// publicCertificateJWK parses an embedded certificate JWK, rejecting private
// key material and requiring a supported public signing key.
func publicCertificateJWK(raw json.RawMessage, member string) (jwk.Key, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, fmt.Errorf("dnsid: certificate %q member: %w", member, err)
	}
	for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "k", "oth"} {
		if _, present := members[private]; present {
			return nil, fmt.Errorf("dnsid: certificate %q member carries private key material", member)
		}
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, fmt.Errorf("dnsid: certificate %q member: %w", member, err)
	}
	if _, supported := algForJWK(key); !supported {
		return nil, fmt.Errorf("dnsid: certificate %q member has an unsupported key type", member)
	}
	if err := validateJWKAlgConsistency(key); err != nil {
		return nil, fmt.Errorf("dnsid: certificate %q member: %w", member, err)
	}
	return key, nil
}

// parseEntityKeyCertificate parses one compact-JWS entity-key certificate
// without verifying its signature. The protected header must contain exactly
// alg, kid, and typ; "crit" is rejected with every other extra member, and so
// is the algorithm "none".
func parseEntityKeyCertificate(compact string) (*entityKeyCertificate, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("dnsid: certificate is not a compact JWS")
	}
	headerBytes, err := decodeCertificateSegment(parts[0], maxCertificateHeaderBytes, "header")
	if err != nil {
		return nil, err
	}
	payloadBytes, err := decodeCertificateSegment(parts[1], maxCertificatePayloadBytes, "payload")
	if err != nil {
		return nil, err
	}
	signature, err := decodeCertificateSegment(parts[2], maxCertificateSignatureBytes, "signature")
	if err != nil {
		return nil, err
	}

	var headerMembers map[string]json.RawMessage
	if err := json.Unmarshal(headerBytes, &headerMembers); err != nil {
		return nil, fmt.Errorf("dnsid: certificate header: %w", err)
	}
	for member := range headerMembers {
		switch member {
		case "alg", "kid", "typ":
		default:
			return nil, fmt.Errorf("dnsid: certificate header member %q is not allowed", member)
		}
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("dnsid: certificate header: %w", err)
	}
	alg := JoseAlg(header.Alg)
	if !alg.Valid() {
		return nil, fmt.Errorf("dnsid: certificate algorithm %q is not supported", header.Alg)
	}
	if header.Kid == "" {
		return nil, fmt.Errorf("dnsid: certificate header is missing kid")
	}

	cert := &entityKeyCertificate{
		compact:          compact,
		typ:              header.Typ,
		alg:              alg,
		signerThumbprint: header.Kid,
		signingInput:     []byte(parts[0] + "." + parts[1]),
		signature:        signature,
	}

	payloadDecoder := json.NewDecoder(bytes.NewReader(payloadBytes))
	payloadDecoder.DisallowUnknownFields()
	switch header.Typ {
	case CertificateTypeMaster:
		var payload struct {
			GI  string          `json:"gi"`
			MKT string          `json:"mkt"`
			CRK json.RawMessage `json:"crk"`
			IAT int64           `json:"iat"`
		}
		if err := payloadDecoder.Decode(&payload); err != nil {
			return nil, fmt.Errorf("dnsid: master certificate payload: %w", err)
		}
		if payload.GI == "" || payload.MKT == "" || len(payload.CRK) == 0 || payload.IAT <= 0 {
			return nil, fmt.Errorf("dnsid: master certificate payload is incomplete")
		}
		cert.governanceID = payload.GI
		cert.masterThumbprint = payload.MKT
		cert.issuedAt = time.Unix(payload.IAT, 0).UTC()
		if cert.chainRootKey, err = publicCertificateJWK(payload.CRK, "crk"); err != nil {
			return nil, err
		}
	case CertificateTypeSuccession:
		var payload struct {
			GI  string          `json:"gi"`
			PKT string          `json:"pkt"`
			NK  json.RawMessage `json:"nk"`
			CRT string          `json:"crt"`
			IAT int64           `json:"iat"`
		}
		if err := payloadDecoder.Decode(&payload); err != nil {
			return nil, fmt.Errorf("dnsid: succession certificate payload: %w", err)
		}
		if payload.GI == "" || payload.PKT == "" || len(payload.NK) == 0 || payload.CRT == "" || payload.IAT <= 0 {
			return nil, fmt.Errorf("dnsid: succession certificate payload is incomplete")
		}
		cert.governanceID = payload.GI
		cert.predecessorThumbprint = payload.PKT
		cert.chainRootThumbprint = payload.CRT
		cert.issuedAt = time.Unix(payload.IAT, 0).UTC()
		if cert.successorKey, err = publicCertificateJWK(payload.NK, "nk"); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("dnsid: certificate type %q is not supported", header.Typ)
	}
	return cert, nil
}

// verifySignature verifies the certificate's JWS signature under signer and
// checks the header binding: kid equals the signer's RFC 7638 thumbprint and
// alg equals the signer JWK's algorithm.
func (c *entityKeyCertificate) verifySignature(signer jwk.Key) error {
	signerThumb, err := (&JWK{key: signer}).Thumbprint()
	if err != nil {
		return fmt.Errorf("dnsid: certificate signer thumbprint: %w", err)
	}
	if c.signerThumbprint != signerThumb {
		return fmt.Errorf("dnsid: certificate kid does not name its signing key")
	}
	signerAlg, ok := jwkAlg(signer)
	if !ok || signerAlg != c.alg {
		return fmt.Errorf("dnsid: certificate alg does not match the signer key alg")
	}
	switch c.alg {
	case JoseAlgEdDSA:
		pub, err := exportEd25519PublicKey(signer)
		if err != nil || !verifyEd25519(pub, c.signingInput, c.signature) {
			return fmt.Errorf("dnsid: certificate signature verification failed")
		}
	case JoseAlgES256:
		pub, err := exportES256PublicKey(signer)
		if err != nil || !validES256Signature(c.signature) || !verifyES256(pub, c.signingInput, c.signature) {
			return fmt.Errorf("dnsid: certificate signature verification failed")
		}
	default:
		return fmt.Errorf("dnsid: certificate algorithm %q is not supported", c.alg)
	}
	return nil
}

// validateForPosition applies the draft 01 per-position certificate checks: a
// certificate is valid for its chain position only when its signature
// verifies under the certifying key, typ names the structure for the
// position, the signer thumbprint member equals the certifying key's
// thumbprint, the certified key equals (by thumbprint) the key at the
// position, crt (succession only) equals the chain root's thumbprint, and gi
// equals the governance identifier under which the chain is evaluated.
func (c *entityKeyCertificate) validateForPosition(signer, certified jwk.Key, chainRoot bool, governanceID, chainRootThumbprint string) error {
	wantTyp := CertificateTypeSuccession
	if chainRoot {
		wantTyp = CertificateTypeMaster
	}
	if c.typ != wantTyp {
		return fmt.Errorf("dnsid: certificate type %q is not valid for its chain position", c.typ)
	}
	if err := c.verifySignature(signer); err != nil {
		return err
	}
	signerThumb, err := (&JWK{key: signer}).Thumbprint()
	if err != nil {
		return fmt.Errorf("dnsid: certificate signer thumbprint: %w", err)
	}
	if c.signerThumbprintMember() != signerThumb {
		return fmt.Errorf("dnsid: certificate signer thumbprint member does not name the certifying key")
	}
	certifiedThumb, err := (&JWK{key: certified}).Thumbprint()
	if err != nil {
		return fmt.Errorf("dnsid: certified key thumbprint: %w", err)
	}
	embeddedThumb, err := (&JWK{key: c.certifiedKey()}).Thumbprint()
	if err != nil {
		return fmt.Errorf("dnsid: certificate certified-key thumbprint: %w", err)
	}
	if embeddedThumb != certifiedThumb {
		return fmt.Errorf("dnsid: certificate does not certify the key at its chain position")
	}
	if !chainRoot && c.chainRootThumbprint != chainRootThumbprint {
		return fmt.Errorf("dnsid: certificate chain-root thumbprint does not match the validated chain root")
	}
	if c.governanceID != governanceID {
		return fmt.Errorf("dnsid: certificate governance identifier does not match the evaluated governance identifier")
	}
	return nil
}

func compactJWSSegment(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func signEntityKeyCertificate(kp KeyProvider, signerKid, typ string, payload any) (string, error) {
	signerKey := kp.JWK(signerKid)
	if signerKey == nil {
		return "", NewArgumentError(fmt.Sprintf("dnsid: certificate signing key %q not found", signerKid), nil)
	}
	signerThumb, err := (&JWK{key: signerKey}).Thumbprint()
	if err != nil {
		return "", NewArgumentError("dnsid: certificate signer thumbprint", err)
	}
	alg, ok := jwkAlg(signerKey)
	if !ok || !alg.Valid() {
		return "", NewArgumentError("dnsid: certificate signing key must include alg", nil)
	}
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}{Alg: alg.String(), Kid: signerThumb, Typ: typ})
	if err != nil {
		return "", fmt.Errorf("dnsid: encoding certificate header: %w", err)
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("dnsid: encoding certificate payload: %w", err)
	}
	signingInput := compactJWSSegment(header) + "." + compactJWSSegment(payloadBytes)
	sig, err := kp.SignKey(signerKid, []byte(signingInput))
	if err != nil {
		return "", fmt.Errorf("dnsid: certificate signing failed: %w", err)
	}
	if sig == nil || sig.Alg != alg {
		return "", NewArgumentError("dnsid: certificate signature alg does not match the signing key", nil)
	}
	return signingInput + "." + compactJWSSegment(sig.Signature), nil
}

// buildMasterCertificate signs a master certificate: the master key
// certifying chainRoot as the signing-key chain root for governanceID.
func buildMasterCertificate(master KeyProvider, masterKid string, chainRoot jwk.Key, governanceID string, issuedAt time.Time) (string, error) {
	masterKey := master.JWK(masterKid)
	if masterKey == nil {
		return "", NewArgumentError(fmt.Sprintf("dnsid: master key %q not found", masterKid), nil)
	}
	masterThumb, err := (&JWK{key: masterKey}).Thumbprint()
	if err != nil {
		return "", NewArgumentError("dnsid: master key thumbprint", err)
	}
	rootPublic, err := chainRoot.PublicKey()
	if err != nil {
		return "", fmt.Errorf("dnsid: deriving chain-root public key: %w", err)
	}
	rootJSON, err := json.Marshal(rootPublic)
	if err != nil {
		return "", fmt.Errorf("dnsid: encoding chain-root key: %w", err)
	}
	return signEntityKeyCertificate(master, masterKid, CertificateTypeMaster, struct {
		GI  string          `json:"gi"`
		MKT string          `json:"mkt"`
		CRK json.RawMessage `json:"crk"`
		IAT int64           `json:"iat"`
	}{GI: governanceID, MKT: masterThumb, CRK: rootJSON, IAT: issuedAt.Unix()})
}

// buildSuccessionCertificate signs a succession certificate: the predecessor
// record-signing key certifying successor, bound to the chain root and
// governance identifier.
func buildSuccessionCertificate(entity KeyProvider, predecessorKid string, successor jwk.Key, governanceID, chainRootThumbprint string, issuedAt time.Time) (string, error) {
	predecessor := entity.JWK(predecessorKid)
	if predecessor == nil {
		return "", NewArgumentError(fmt.Sprintf("dnsid: predecessor key %q not found", predecessorKid), nil)
	}
	predecessorThumb, err := (&JWK{key: predecessor}).Thumbprint()
	if err != nil {
		return "", NewArgumentError("dnsid: predecessor key thumbprint", err)
	}
	successorPublic, err := successor.PublicKey()
	if err != nil {
		return "", fmt.Errorf("dnsid: deriving successor public key: %w", err)
	}
	successorJSON, err := json.Marshal(successorPublic)
	if err != nil {
		return "", fmt.Errorf("dnsid: encoding successor key: %w", err)
	}
	return signEntityKeyCertificate(entity, predecessorKid, CertificateTypeSuccession, struct {
		GI  string          `json:"gi"`
		PKT string          `json:"pkt"`
		NK  json.RawMessage `json:"nk"`
		CRT string          `json:"crt"`
		IAT int64           `json:"iat"`
	}{GI: governanceID, PKT: predecessorThumb, NK: successorJSON, CRT: chainRootThumbprint, IAT: issuedAt.Unix()})
}
