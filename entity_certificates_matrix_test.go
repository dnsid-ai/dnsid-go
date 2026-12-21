package dnsid

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

const certTestGI = "example.com"

// signArbitraryCertificate compact-JWS-signs an arbitrary header and payload
// with kp's active key, for negative-parse fixtures the production builders
// refuse to construct.
func signArbitraryCertificate(t *testing.T, kp *LocalKeyProvider, header, payload any) string {
	t.Helper()
	kid, err := activeSigningKid(kp)
	if err != nil {
		t.Fatalf("activeSigningKid: %v", err)
	}
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	p, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	input := compactJWSSegment(h) + "." + compactJWSSegment(p)
	sig, err := kp.SignKey(kid, []byte(input))
	if err != nil {
		t.Fatalf("SignKey: %v", err)
	}
	return input + "." + compactJWSSegment(sig.Signature)
}

func testMasterCertFixture(t *testing.T) (master, root *LocalKeyProvider, compact string) {
	t.Helper()
	master = GenerateEd25519KeyProvider()
	root = GenerateEd25519KeyProvider()
	kid, err := activeSigningKid(master)
	if err != nil {
		t.Fatalf("activeSigningKid: %v", err)
	}
	compact, err = buildMasterCertificate(master, kid, root.JWK(), certTestGI, time.Now().Truncate(time.Second))
	if err != nil {
		t.Fatalf("buildMasterCertificate: %v", err)
	}
	return master, root, compact
}

func thumbOf(t *testing.T, kp *LocalKeyProvider) string {
	t.Helper()
	thumb, err := (&JWK{key: kp.JWK()}).Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	return thumb
}

func TestParseEntityKeyCertificate_MasterRoundTrip(t *testing.T) {
	master, root, compact := testMasterCertFixture(t)
	cert, err := parseEntityKeyCertificate(compact)
	if err != nil {
		t.Fatalf("parseEntityKeyCertificate: %v", err)
	}
	if cert.typ != CertificateTypeMaster || cert.governanceID != certTestGI {
		t.Fatalf("cert = %+v", cert)
	}
	masterThumb := thumbOf(t, master)
	if cert.signerThumbprint != masterThumb || cert.masterThumbprint != masterThumb {
		t.Fatalf("signer binding: kid=%q mkt=%q want %q", cert.signerThumbprint, cert.masterThumbprint, masterThumb)
	}
	certifiedThumb, err := (&JWK{key: cert.certifiedKey()}).Thumbprint()
	if err != nil || certifiedThumb != thumbOf(t, root) {
		t.Fatalf("crk thumbprint = %q (%v), want %q", certifiedThumb, err, thumbOf(t, root))
	}
	if err := cert.validateForPosition(master.JWK(), root.JWK(), true, certTestGI, ""); err != nil {
		t.Fatalf("validateForPosition: %v", err)
	}
}

func TestParseEntityKeyCertificate_SuccessionRoundTrip(t *testing.T) {
	predecessor := GenerateES256KeyProvider()
	successor := GenerateES256KeyProvider()
	kid, err := activeSigningKid(predecessor)
	if err != nil {
		t.Fatalf("activeSigningKid: %v", err)
	}
	rootThumb := thumbOf(t, predecessor) // single-link chain: the predecessor is the root
	compact, err := buildSuccessionCertificate(predecessor, kid, successor.JWK(), certTestGI, rootThumb, time.Now().Truncate(time.Second))
	if err != nil {
		t.Fatalf("buildSuccessionCertificate: %v", err)
	}
	cert, err := parseEntityKeyCertificate(compact)
	if err != nil {
		t.Fatalf("parseEntityKeyCertificate: %v", err)
	}
	if cert.typ != CertificateTypeSuccession || cert.chainRootThumbprint != rootThumb {
		t.Fatalf("cert = %+v", cert)
	}
	if cert.predecessorThumbprint != thumbOf(t, predecessor) {
		t.Fatalf("pkt = %q, want %q", cert.predecessorThumbprint, thumbOf(t, predecessor))
	}
	if err := cert.validateForPosition(predecessor.JWK(), successor.JWK(), false, certTestGI, rootThumb); err != nil {
		t.Fatalf("validateForPosition: %v", err)
	}
}

func TestParseEntityKeyCertificate_Rejections(t *testing.T) {
	master, root, valid := testMasterCertFixture(t)
	parts := strings.Split(valid, ".")
	masterThumb := thumbOf(t, master)
	rootJSON, err := json.Marshal(root.JWK())
	if err != nil {
		t.Fatalf("marshal root: %v", err)
	}
	type masterPayload struct {
		GI  string          `json:"gi"`
		MKT string          `json:"mkt"`
		CRK json.RawMessage `json:"crk"`
		IAT int64           `json:"iat"`
	}
	basePayload := masterPayload{GI: certTestGI, MKT: masterThumb, CRK: rootJSON, IAT: time.Now().Unix()}

	cases := []struct {
		name    string
		compact func(t *testing.T) string
	}{
		{"not compact JWS", func(t *testing.T) string { return parts[0] + "." + parts[1] }},
		{"padded signature segment", func(t *testing.T) string { return parts[0] + "." + parts[1] + "." + parts[2] + "=" }},
		// Go's base64 decoder skips CR/LF even in strict mode; a segment with
		// one would decode to the same bytes while being a byte-distinct,
		// non-RFC7515 string.
		{"newline inside signature segment", func(t *testing.T) string {
			sig := parts[2]
			return parts[0] + "." + parts[1] + "." + sig[:4] + "\n" + sig[4:]
		}},
		{"carriage return inside payload segment", func(t *testing.T) string {
			payload := parts[1]
			return parts[0] + "." + payload[:4] + "\r" + payload[4:] + "." + parts[2]
		}},
		{"empty payload segment", func(t *testing.T) string { return parts[0] + ".." + parts[2] }},
		{"extra header member", func(t *testing.T) string {
			return signArbitraryCertificate(t, master,
				map[string]any{"alg": "EdDSA", "kid": masterThumb, "typ": CertificateTypeMaster, "crit": []string{"kid"}},
				basePayload)
		}},
		{"alg none", func(t *testing.T) string {
			return signArbitraryCertificate(t, master,
				map[string]any{"alg": "none", "kid": masterThumb, "typ": CertificateTypeMaster},
				basePayload)
		}},
		{"missing kid", func(t *testing.T) string {
			return signArbitraryCertificate(t, master,
				map[string]any{"alg": "EdDSA", "typ": CertificateTypeMaster},
				basePayload)
		}},
		{"unknown typ", func(t *testing.T) string {
			return signArbitraryCertificate(t, master,
				map[string]any{"alg": "EdDSA", "kid": masterThumb, "typ": "dnsid-ek-other"},
				basePayload)
		}},
		{"unknown payload member", func(t *testing.T) string {
			p := masterPayload{GI: certTestGI, MKT: masterThumb, CRK: rootJSON, IAT: basePayload.IAT}
			return signArbitraryCertificate(t, master,
				map[string]any{"alg": "EdDSA", "kid": masterThumb, "typ": CertificateTypeMaster},
				struct {
					masterPayload
					Extra string `json:"extra"`
				}{p, "x"})
		}},
		{"zero iat", func(t *testing.T) string {
			p := basePayload
			p.IAT = 0
			return signArbitraryCertificate(t, master,
				map[string]any{"alg": "EdDSA", "kid": masterThumb, "typ": CertificateTypeMaster}, p)
		}},
		{"missing gi", func(t *testing.T) string {
			p := basePayload
			p.GI = ""
			return signArbitraryCertificate(t, master,
				map[string]any{"alg": "EdDSA", "kid": masterThumb, "typ": CertificateTypeMaster}, p)
		}},
		{"private key material in crk", func(t *testing.T) string {
			p := basePayload
			var crk map[string]any
			if err := json.Unmarshal(rootJSON, &crk); err != nil {
				t.Fatalf("unmarshal crk: %v", err)
			}
			crk["d"] = "AAAA"
			withPrivate, err := json.Marshal(crk)
			if err != nil {
				t.Fatalf("marshal crk: %v", err)
			}
			p.CRK = withPrivate
			return signArbitraryCertificate(t, master,
				map[string]any{"alg": "EdDSA", "kid": masterThumb, "typ": CertificateTypeMaster}, p)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseEntityKeyCertificate(tc.compact(t)); err == nil {
				t.Fatal("malformed certificate was accepted")
			}
		})
	}
}

func TestEntityKeyCertificate_ValidateForPositionRejections(t *testing.T) {
	master, root, masterCompact := testMasterCertFixture(t)
	masterCert, err := parseEntityKeyCertificate(masterCompact)
	if err != nil {
		t.Fatalf("parse master cert: %v", err)
	}
	rootKid, err := activeSigningKid(root)
	if err != nil {
		t.Fatalf("activeSigningKid: %v", err)
	}
	successor := GenerateEd25519KeyProvider()
	rootThumb := thumbOf(t, root)
	successionCompact, err := buildSuccessionCertificate(root, rootKid, successor.JWK(), certTestGI, rootThumb, time.Now())
	if err != nil {
		t.Fatalf("buildSuccessionCertificate: %v", err)
	}
	successionCert, err := parseEntityKeyCertificate(successionCompact)
	if err != nil {
		t.Fatalf("parse succession cert: %v", err)
	}
	other := GenerateEd25519KeyProvider()

	cases := []struct {
		name string
		err  func() error
	}{
		{"succession cert at chain-root position", func() error {
			return successionCert.validateForPosition(root.JWK(), successor.JWK(), true, certTestGI, rootThumb)
		}},
		{"master cert at successor position", func() error {
			return masterCert.validateForPosition(master.JWK(), root.JWK(), false, certTestGI, rootThumb)
		}},
		{"wrong signer key", func() error {
			return masterCert.validateForPosition(other.JWK(), root.JWK(), true, certTestGI, "")
		}},
		{"wrong certified key", func() error {
			return masterCert.validateForPosition(master.JWK(), other.JWK(), true, certTestGI, "")
		}},
		{"governance mismatch", func() error {
			return masterCert.validateForPosition(master.JWK(), root.JWK(), true, "other.example", "")
		}},
		{"chain-root thumbprint mismatch", func() error {
			return successionCert.validateForPosition(root.JWK(), successor.JWK(), false, certTestGI, "WRONG")
		}},
		{"tampered signature", func() error {
			tampered := *masterCert
			tampered.signature = append([]byte(nil), masterCert.signature...)
			tampered.signature[0] ^= 0x01
			return tampered.validateForPosition(master.JWK(), root.JWK(), true, certTestGI, "")
		}},
		{"tampered payload", func() error {
			tampered := *masterCert
			tampered.signingInput = append([]byte(nil), masterCert.signingInput...)
			tampered.signingInput[len(tampered.signingInput)-1] ^= 0x01
			return tampered.validateForPosition(master.JWK(), root.JWK(), true, certTestGI, "")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err() == nil {
				t.Fatal("invalid certificate position was accepted")
			}
		})
	}
	// Control: the fixtures validate at their correct positions.
	if err := masterCert.validateForPosition(master.JWK(), root.JWK(), true, certTestGI, ""); err != nil {
		t.Fatalf("control master validation: %v", err)
	}
	if err := successionCert.validateForPosition(root.JWK(), successor.JWK(), false, certTestGI, rootThumb); err != nil {
		t.Fatalf("control succession validation: %v", err)
	}
}

// The certificate builders embed only the public form of the certified key,
// even when a provider hands them private key material.
func TestBuildCertificates_EmbedPublicKeyOnly(t *testing.T) {
	master := GenerateEd25519KeyProvider()
	masterKid, err := activeSigningKid(master)
	if err != nil {
		t.Fatalf("activeSigningKid: %v", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	privateJWK, err := jwk.Import(priv)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if err := privateJWK.Set("alg", "EdDSA"); err != nil {
		t.Fatalf("set alg: %v", err)
	}
	compact, err := buildMasterCertificate(master, masterKid, privateJWK, certTestGI, time.Now().Truncate(time.Second))
	if err != nil {
		t.Fatalf("buildMasterCertificate: %v", err)
	}
	// The parse path rejects private members in crk: parsing succeeding proves
	// the builder stripped them.
	if _, err := parseEntityKeyCertificate(compact); err != nil {
		t.Fatalf("certificate built from a private JWK does not parse as public: %v", err)
	}
	entity := GenerateEd25519KeyProvider()
	entityKid, err := activeSigningKid(entity)
	if err != nil {
		t.Fatalf("activeSigningKid: %v", err)
	}
	succession, err := buildSuccessionCertificate(entity, entityKid, privateJWK, certTestGI, thumbOf(t, entity), time.Now().Truncate(time.Second))
	if err != nil {
		t.Fatalf("buildSuccessionCertificate: %v", err)
	}
	if _, err := parseEntityKeyCertificate(succession); err != nil {
		t.Fatalf("succession certificate built from a private JWK does not parse as public: %v", err)
	}
}

func TestSignedRecordInput_Vector(t *testing.T) {
	input, err := signedRecordInput("v", []byte("ab"), "r")
	if err != nil {
		t.Fatalf("signedRecordInput: %v", err)
	}
	want := []byte{
		0x00, 0x0c, 'v', ':', 'r', 'e', 'c', 'o', 'r', 'd', '-', 's', 'i', 'g',
		0x00, 0x02, 'a', 'b',
		0x00, 0x01, 'r',
	}
	if string(input) != string(want) {
		t.Fatalf("input = %x, want %x", input, want)
	}
	if recordSignatureContextLabel("DNSid1") != "DNSid1:record-sig" {
		t.Fatalf("label = %q", recordSignatureContextLabel("DNSid1"))
	}
	if _, err := signedRecordInput("v", []byte("ab"), ""); err == nil {
		t.Fatal("missing chain-root thumbprint was accepted")
	}
	if _, err := signedRecordInput("v", make([]byte, 0x10000), "r"); err == nil {
		t.Fatal("oversized component was accepted")
	}
}

func TestParseRecordSignatureValue_Matrix(t *testing.T) {
	sig := base64.RawURLEncoding.EncodeToString([]byte("some-signature-bytes"))
	thumb := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	parsed, err := parseRecordSignatureValue(sig + ":" + thumb + ":future-component")
	if err != nil {
		t.Fatalf("parseRecordSignatureValue: %v", err)
	}
	if parsed.thumbprint != thumb || string(parsed.signature) != "some-signature-bytes" {
		t.Fatalf("parsed = %+v", parsed)
	}
	for name, value := range map[string]string{
		"empty":                   "",
		"single component":        sig,
		"empty signature":         ":" + thumb,
		"empty thumbprint":        sig + ":",
		"padded signature":        sig + "=:" + thumb,
		"non-base64url signature": "no+pe:" + thumb,
		"short thumbprint":        sig + ":" + base64.RawURLEncoding.EncodeToString([]byte("short")),
		"padded thumbprint":       sig + ":" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"newline in signature":    sig[:4] + "\n" + sig[4:] + ":" + thumb,
		"newline in thumbprint":   sig + ":" + thumb[:4] + "\n" + thumb[4:],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseRecordSignatureValue(value); err == nil {
				t.Fatalf("malformed sg value %q was accepted", value)
			}
		})
	}
}
