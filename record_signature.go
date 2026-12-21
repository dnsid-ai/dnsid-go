package dnsid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// Sentinel causes for _dnsid record-signature verification failures,
// distinguishable with errors.Is: a malformed sg= value, an unusable entity
// JWKS, a signature that the located key does not verify, and a signing-key
// chain that does not validate. They intentionally share the same generic
// message so error text does not expose a verification oracle.
var (
	ErrOwnerSignatureMalformed     = errors.New("dnsid: signature verification failed")
	ErrOwnerSignatureInvalidJWKS   = errors.New("dnsid: signature verification failed")
	ErrOwnerSignatureNoMatchingKey = errors.New("dnsid: signature verification failed")
	ErrOwnerSignatureChainInvalid  = errors.New("dnsid: signature verification failed")
)

// errSigningKeyNotServed reports that the sg signing-key thumbprint matched
// no served record-signing key. It is internal orchestration state: the
// verifier reacts by refetching the JWKS bypassing caches and then by
// resolving the key from the lifecycle log, and only the exhausted fallback
// surfaces a (generic) verification error.
var errSigningKeyNotServed = errors.New("dnsid: record-signing key not served")

// recordSignatureSuffix is the fixed part of the signed-record-input context
// label: the label is the record's v tag value, ":", then this suffix.
const recordSignatureSuffix = "record-sig"

type parsedRecordSignature struct {
	signature  []byte
	thumbprint string
}

// parseRecordSignatureValue splits an sg= value into its two required
// colon-separated components: the base64url (unpadded) record signature and
// the signing-key thumbprint. Unrecognized components after the first two
// are ignored for forward compatibility.
func parseRecordSignatureValue(value string) (*parsedRecordSignature, error) {
	if value == "" {
		return nil, fmt.Errorf("dnsid: empty sg value")
	}
	components := strings.Split(value, ":")
	if len(components) < 2 {
		return nil, fmt.Errorf("dnsid: sg value must carry a signature and a signing-key thumbprint")
	}
	sigComponent, thumbprint := components[0], components[1]
	if sigComponent == "" || thumbprint == "" {
		return nil, fmt.Errorf("dnsid: sg value has an empty component")
	}
	// Go's base64 decoder skips CR and LF even in strict mode; reject them
	// explicitly so only unpadded base64url is accepted.
	if strings.ContainsAny(sigComponent, "=+/\r\n") {
		return nil, fmt.Errorf("dnsid: sg signature is not unpadded base64url")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigComponent)
	if err != nil {
		return nil, fmt.Errorf("dnsid: sg signature: %w", err)
	}
	if err := validateThumbprintSyntax(thumbprint); err != nil {
		return nil, err
	}
	return &parsedRecordSignature{signature: sig, thumbprint: thumbprint}, nil
}

// validateThumbprintSyntax checks that a value is a base64url-encoded SHA-256
// JWK thumbprint (RFC 7638): the unpadded encoding of 32 octets.
func validateThumbprintSyntax(thumbprint string) error {
	if strings.ContainsAny(thumbprint, "=+/\r\n") {
		return fmt.Errorf("dnsid: thumbprint is not unpadded base64url")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(thumbprint)
	if err != nil {
		return fmt.Errorf("dnsid: thumbprint: %w", err)
	}
	if len(decoded) != sha256.Size {
		return fmt.Errorf("dnsid: thumbprint is not a SHA-256 JWK thumbprint")
	}
	return nil
}

// recordSignatureContextLabel returns the signed-record-input context label
// for a record version: the v tag value, ":", then "record-sig". The label is
// bound to the record version and changes exactly when the v value changes.
func recordSignatureContextLabel(version string) string {
	return version + ":" + recordSignatureSuffix
}

// signedRecordInput builds the draft 01 signed record input: the context
// label, the canonical record string, and the chain-root thumbprint, each
// preceded by its length in octets as a 16-bit unsigned integer in network
// byte order.
func signedRecordInput(version string, canonical []byte, chainRootThumbprint string) ([]byte, error) {
	if chainRootThumbprint == "" {
		return nil, fmt.Errorf("dnsid: missing chain-root thumbprint")
	}
	label := recordSignatureContextLabel(version)
	components := [][]byte{[]byte(label), canonical, []byte(chainRootThumbprint)}
	var component_lengths [3]uint16
	size := 0
	for i, component := range components {
		if len(component) > 0xFFFF {
			return nil, fmt.Errorf("dnsid: signed record input component exceeds 65535 octets")
		}
		component_lengths[i] = uint16(len(component)) // #nosec G115 -- value is validated within uint16 bounds above.
		size += 2 + int(component_lengths[i])
	}
	input := make([]byte, 0, size)
	for i, component := range components {
		input = binary.BigEndian.AppendUint16(input, component_lengths[i])
		input = append(input, component...)
	}
	return input, nil
}

// encodeRecordSignatureForProfile encodes an sg= value for the record's wire
// profile: the base64url (unpadded) signature, ":", then the signing key's
// RFC 7638 thumbprint.
func encodeRecordSignatureForProfile(version string, alg JoseAlg, sig []byte, signingKeyThumbprint string) (string, error) {
	profile, ok := profileForVersion(version)
	if !ok {
		return "", fmt.Errorf("dnsid: unsupported signature profile %q", version)
	}
	switch profile.signatureFormat {
	case signatureFormatDraft01:
		if !alg.Valid() {
			return "", fmt.Errorf("dnsid: unsupported JOSE alg %q", alg)
		}
		if err := validateThumbprintSyntax(signingKeyThumbprint); err != nil {
			return "", err
		}
		return base64.RawURLEncoding.EncodeToString(sig) + ":" + signingKeyThumbprint, nil
	default:
		return "", fmt.Errorf("dnsid: unsupported signature format for profile %q", version)
	}
}

// VerifyRecordSignatureWithJWKS verifies a record's sg value against a served
// entity key set with no lifecycle-log fallback: the signing key and every
// certificate of its chain must be served in the set.
func VerifyRecordSignatureWithJWKS(r *TXTRecord, set jwk.Set) error {
	_, _, err := verifiedRecordSigningKey(r, set, nil)
	return err
}

// verifiedRecordSigningKey runs the served-key part of draft 01 sg
// verification: it parses the sg value, locates the signing key by thumbprint
// in the served entity key set, validates the key's certificate chain to the
// served master key, and verifies the signature over the signed record input
// bound to the validated chain root. It returns the signing key and the
// validated chain root.
//
// A located-key miss is reported as [errSigningKeyNotServed] (wrapped in the
// generic verification error) so the caller can refetch the JWKS bypassing
// caches and then fall back to the lifecycle log.
func verifiedRecordSigningKey(r *TXTRecord, set jwk.Set, resolve entityKeyCertResolver) (*servedEntityKey, *servedEntityKey, error) {
	if r == nil || r.Signature == "" {
		return nil, nil, ownerSignatureError(ErrOwnerSignatureMalformed)
	}
	if err := validateJWKSet(set); err != nil {
		return nil, nil, ownerSignatureError(ErrOwnerSignatureInvalidJWKS)
	}
	profile, ok := profileForVersion(r.Version)
	if !ok || profile.signatureFormat != signatureFormatDraft01 {
		return nil, nil, ownerSignatureError(ErrOwnerSignatureMalformed)
	}
	served, err := parseServedEntityKeys(set)
	if err != nil {
		return nil, nil, ownerSignatureError(ErrOwnerSignatureInvalidJWKS)
	}
	parsed, err := parseRecordSignatureValue(r.Signature)
	if err != nil {
		return nil, nil, ownerSignatureError(ErrOwnerSignatureMalformed)
	}
	located := served.locate(parsed.thumbprint)
	if located == nil {
		return nil, nil, ownerSignatureError(errSigningKeyNotServed)
	}
	root, err := served.validateChainPath(located, r.GovernanceID, resolve)
	if err != nil {
		return nil, nil, ownerSignatureError(ErrOwnerSignatureChainInvalid)
	}
	if err := verifyParsedRecordSignature(r, parsed, located.key, root.thumbprint); err != nil {
		return nil, nil, err
	}
	return located, root, nil
}

// verifyParsedRecordSignature verifies a parsed sg signature over the signed
// record input bound to chainRootThumbprint, under key.
func verifyParsedRecordSignature(r *TXTRecord, parsed *parsedRecordSignature, key jwk.Key, chainRootThumbprint string) error {
	alg, ok := jwkAlg(key)
	if !ok {
		return ownerSignatureError(ErrOwnerSignatureInvalidJWKS)
	}
	switch alg {
	case JoseAlgEdDSA:
		if len(parsed.signature) != ed25519.SignatureSize {
			return ownerSignatureError(ErrOwnerSignatureMalformed)
		}
	case JoseAlgES256:
		if !validES256Signature(parsed.signature) {
			return ownerSignatureError(ErrOwnerSignatureMalformed)
		}
	default:
		return ownerSignatureError(ErrOwnerSignatureInvalidJWKS)
	}
	input, err := signedRecordInput(r.Version, r.CanonicalContent(), chainRootThumbprint)
	if err != nil {
		return ownerSignatureError(ErrOwnerSignatureMalformed)
	}
	if !verifySignatureOverInput(alg, key, input, parsed.signature) {
		return ownerSignatureError(ErrOwnerSignatureNoMatchingKey)
	}
	return nil
}

func verifySignatureOverInput(alg JoseAlg, key jwk.Key, input, sig []byte) bool {
	switch alg {
	case JoseAlgEdDSA:
		pub, err := exportEd25519PublicKey(key)
		return err == nil && verifyEd25519(pub, input, sig)
	case JoseAlgES256:
		pub, err := exportES256PublicKey(key)
		return err == nil && verifyES256(pub, input, sig)
	default:
		return false
	}
}

func ownerSignatureError(reason error) error {
	return NewVerificationError(
		VerificationCodeSignatureInvalid,
		false,
		"dnsid: _dnsid owner signature verification failed",
		reason,
	)
}

// singleCurrentSigningKey returns the sole current signing key served by a JWKS,
// enforcing the draft-01 exactly-one-current-key contract for an endpoint whose
// key is not selected via an sg alg (e.g. ku= when checking ek/ku distinctness).
//
// This counts every current usable signing key: the whole set becomes the runtime
// key set, so extra signing keys must not be hidden from the exactly-one and
// ek/ku-distinctness gates.
func singleCurrentSigningKey(set jwk.Set) (jwk.Key, error) {
	if set == nil {
		return nil, fmt.Errorf("dnsid: nil JWKS")
	}
	var keys []jwk.Key
	for i := 0; i < set.Len(); i++ {
		key, ok := set.Key(i)
		if !ok || key == nil {
			continue
		}
		if signingKeyEligible(key) {
			keys = append(keys, key)
		}
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("JWKS must serve exactly one current signing key, got %d", len(keys))
	}
	return keys[0], nil
}

func singleDraft01SigningKey(set jwk.Set) (jwk.Key, error) {
	key, err := singleCurrentSigningKey(set)
	if err != nil {
		return nil, err
	}
	if kid, ok := key.KeyID(); !ok || kid == "" {
		return nil, fmt.Errorf("draft 01 signing key must include kid")
	}
	for i := 0; i < set.Len(); i++ {
		candidate, ok := set.Key(i)
		if !ok || candidate == nil {
			continue
		}
		if alg, ok := candidate.Algorithm(); !ok || alg == nil {
			return nil, fmt.Errorf("draft 01 JWKS key at index %d must include alg", i)
		}
	}
	alg, ok := jwkAlg(key)
	if !ok || !alg.Valid() {
		return nil, fmt.Errorf("draft 01 signing key must include alg")
	}
	if inferred, supported := algForJWK(key); !supported || inferred != alg {
		return nil, fmt.Errorf("draft 01 signing key alg %q is inconsistent with key type", alg)
	}
	return key, nil
}
