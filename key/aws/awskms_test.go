package awskms

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

type fakeKMS struct {
	keys              map[string]any
	aliases           map[string]string
	created           int
	deleted           []string
	getPublicCalls    int
	signCalls         int
	getPublicErr      error
	deleteErr         error
	beforeDelete      func()
	nextCreatedID     string
	nextCreatedKey    any
	signKeyIDOverride string
}

// independentThumb computes the RFC 7638 SHA-256 thumbprint directly from
// standard-library public key coordinates without calling SDK/jwx thumbprint helpers.
func independentThumb(t *testing.T, priv any) string {
	t.Helper()
	var canonical string
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		x := base64.RawURLEncoding.EncodeToString(k.X.FillBytes(make([]byte, 32)))
		y := base64.RawURLEncoding.EncodeToString(k.Y.FillBytes(make([]byte, 32)))
		canonical = fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, x, y)
	case ed25519.PrivateKey:
		pub := k.Public().(ed25519.PublicKey)
		x := base64.RawURLEncoding.EncodeToString(pub)
		canonical = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, x)
	default:
		t.Fatalf("unsupported key type %T", priv)
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (f *fakeKMS) thumb(t *testing.T, kmsID string) string {
	t.Helper()
	if canonical, ok := f.aliases[kmsID]; ok {
		kmsID = canonical
	}
	priv, ok := f.keys[kmsID]
	if !ok {
		t.Fatalf("missing fake key %q", kmsID)
	}
	return independentThumb(t, priv)
}

func newFakeKMS(t *testing.T, kids ...string) *fakeKMS {
	t.Helper()
	f := &fakeKMS{keys: map[string]any{}, aliases: map[string]string{}}
	for _, kid := range kids {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.keys[kid] = priv
	}
	return f
}

func newFakeEd25519KMS(t *testing.T, kids ...string) *fakeKMS {
	t.Helper()
	f := &fakeKMS{keys: map[string]any{}, aliases: map[string]string{}}
	for _, kid := range kids {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.keys[kid] = priv
	}
	return f
}

func (f *fakeKMS) CreateSigningKey(_ context.Context, in CreateSigningKeyInput) (CreateSigningKeyOutput, error) {
	f.created++
	if f.nextCreatedID != "" {
		kid := f.nextCreatedID
		f.nextCreatedID = ""
		return CreateSigningKeyOutput{KeyID: kid}, nil
	}
	kid := fmt.Sprintf("generated-%d", f.created)
	if f.nextCreatedKey != nil {
		f.keys[kid] = f.nextCreatedKey
		f.nextCreatedKey = nil
		return CreateSigningKeyOutput{KeyID: kid}, nil
	}
	if in.KeySpec == types.KeySpecEccNistEdwards25519 {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return CreateSigningKeyOutput{}, err
		}
		f.keys[kid] = priv
		return CreateSigningKeyOutput{KeyID: kid}, nil
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CreateSigningKeyOutput{}, err
	}
	f.keys[kid] = priv
	return CreateSigningKeyOutput{KeyID: kid}, nil
}

func (f *fakeKMS) GetPublicKey(_ context.Context, in GetPublicKeyInput) (GetPublicKeyOutput, error) {
	f.getPublicCalls++
	if f.getPublicErr != nil {
		return GetPublicKeyOutput{}, f.getPublicErr
	}
	canonical := in.KeyID
	if target, ok := f.aliases[canonical]; ok {
		canonical = target
	}
	priv := f.keys[canonical]
	if priv == nil {
		return GetPublicKeyOutput{}, fmt.Errorf("missing key %s", in.KeyID)
	}
	switch priv := priv.(type) {
	case *ecdsa.PrivateKey:
		spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return GetPublicKeyOutput{}, err
		}
		return GetPublicKeyOutput{KeyID: canonical, PublicKey: spki, KeySpec: types.KeySpecEccNistP256, KeyUsage: types.KeyUsageTypeSignVerify, SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecEcdsaSha256}}, nil
	case ed25519.PrivateKey:
		spki, err := x509.MarshalPKIXPublicKey(priv.Public())
		if err != nil {
			return GetPublicKeyOutput{}, err
		}
		return GetPublicKeyOutput{KeyID: canonical, PublicKey: spki, KeySpec: types.KeySpecEccNistEdwards25519, KeyUsage: types.KeyUsageTypeSignVerify, SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecEd25519Sha512}}, nil
	default:
		return GetPublicKeyOutput{}, fmt.Errorf("bad fake key %T", priv)
	}
}

func (f *fakeKMS) Sign(_ context.Context, in SignInput) (SignOutput, error) {
	f.signCalls++
	canonical := in.KeyID
	if target, ok := f.aliases[canonical]; ok {
		canonical = target
	}
	priv := f.keys[canonical]
	if priv == nil {
		return SignOutput{}, fmt.Errorf("missing key %s", in.KeyID)
	}
	reportedKeyID := canonical
	if f.signKeyIDOverride != "" {
		reportedKeyID = f.signKeyIDOverride
	}
	switch priv := priv.(type) {
	case *ecdsa.PrivateKey:
		digest := in.Message
		if !in.Digest {
			h := sha256.Sum256(in.Message)
			digest = h[:]
		}
		sig, err := ecdsa.SignASN1(rand.Reader, priv, digest)
		if err != nil {
			return SignOutput{}, err
		}
		return SignOutput{KeyID: reportedKeyID, Signature: sig, Algorithm: in.Algorithm}, nil
	case ed25519.PrivateKey:
		return SignOutput{KeyID: reportedKeyID, Signature: ed25519.Sign(priv, in.Message), Algorithm: in.Algorithm}, nil
	default:
		return SignOutput{}, fmt.Errorf("bad fake key %T", priv)
	}
}

func (f *fakeKMS) ScheduleKeyDeletion(_ context.Context, in ScheduleKeyDeletionInput) error {
	if f.beforeDelete != nil {
		f.beforeDelete()
	}
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = append(f.deleted, in.KeyID)
	return nil
}

func TestProviderJWKWithErrorReportsFetchFailure(t *testing.T) {
	kms := newFakeKMS(t, "active", "old")
	p, err := New(context.Background(), kms, Config{State: State{ActiveKeyID: "active", RetainedKeyIDs: []string{"old"}}})
	if err != nil {
		t.Fatal(err)
	}
	oldThumb := kms.thumb(t, "old")
	p.cache = map[string]jwk.Key{}
	kms.getPublicErr = fmt.Errorf("boom")
	key, err := p.JWKWithError(oldThumb)
	if err == nil || key != nil {
		t.Fatalf("JWKWithError(thumb) = (%v, %v), want nil key and error", key, err)
	}
	if key := p.JWK(oldThumb); key != nil {
		t.Fatal("JWK should keep interface-compatible nil on error")
	}
	key, err = p.JWKWithError("old")
	if err == nil || key != nil {
		t.Fatalf("JWKWithError(kmsID) = (%v, %v), want nil key and error", key, err)
	}
}

func TestProviderSignsEd25519(t *testing.T) {
	kms := newFakeEd25519KMS(t, "active")
	p, err := New(context.Background(), kms, Config{
		State:     State{ActiveKeyID: "active"},
		Algorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		t.Fatal(err)
	}
	wantKid := kms.thumb(t, "active")
	if state := p.State(); state.ActiveKeyID != "active" {
		t.Fatalf("State().ActiveKeyID = %q, want %q", state.ActiveKeyID, "active")
	}
	sig, err := p.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if sig.Kid != wantKid || sig.Kid == "active" || sig.Alg != dnsid.JoseAlgEdDSA || len(sig.Signature) != ed25519.SignatureSize {
		t.Fatalf("bad signature metadata: %#v (want kid %q)", sig, wantKid)
	}
	key := p.JWK(wantKid)
	if key == nil {
		t.Fatal("missing JWK by thumbprint")
	}
	if gotKid, _ := key.KeyID(); gotKid != wantKid {
		t.Fatalf("JWK kid = %q, want %q", gotKid, wantKid)
	}
	var pub ed25519.PublicKey
	if err := jwk.Export(key, &pub); err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte("payload"), sig.Signature) {
		t.Fatal("signature does not verify against exported JWK")
	}
}

func TestGenerateKeySchedulesDeletionWhenValidationFails(t *testing.T) {
	kms := newFakeKMS(t, "active")
	p, err := New(context.Background(), kms, Config{
		State:                   State{ActiveKeyID: "active"},
		ScheduleDeletionOnPurge: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	kms.getPublicErr = fmt.Errorf("boom")
	kid, err := p.GenerateKey(dnsid.JoseAlgES256)
	if err == nil || kid != "generated-1" {
		t.Fatalf("GenerateKey = (%q, %v), want generated key ID and error", kid, err)
	}
	if state := p.State(); len(state.PendingKeyIDs) != 0 {
		t.Fatalf("pending = %v, want none", state.PendingKeyIDs)
	}
	if len(kms.deleted) != 1 || kms.deleted[0] != kid {
		t.Fatalf("deleted = %v", kms.deleted)
	}
}

func TestProviderNamedSigningAndSupersede(t *testing.T) {
	kms := newFakeKMS(t, "active", "pending")
	p, err := New(context.Background(), kms, Config{State: State{ActiveKeyID: "active", PendingKeyIDs: []string{"pending"}}})
	if err != nil {
		t.Fatal(err)
	}
	activeThumb := kms.thumb(t, "active")
	pendingThumb := kms.thumb(t, "pending")
	if sig, err := p.SignKey(pendingThumb, []byte("rotation proof")); err != nil || sig.Kid != pendingThumb {
		t.Fatalf("SignKey pending = (%v, %v), want kid %q", sig, err, pendingThumb)
	}
	if err := p.Activate(pendingThumb); err != nil {
		t.Fatal(err)
	}
	if state := p.State(); state.ActiveKeyID != "pending" || !reflect.DeepEqual(state.RetainedKeyIDs, []string{"active"}) || len(state.PendingKeyIDs) != 0 {
		t.Fatalf("state after activate = %#v", state)
	}
	callsBefore := kms.signCalls + kms.getPublicCalls
	_, err = p.SignKey(activeThumb, []byte("too late"))
	var argErr *dnsid.ArgumentError
	if !errors.As(err, &argErr) {
		t.Fatalf("retained key SignKey err = %v, want *dnsid.ArgumentError", err)
	}
	if kms.signCalls+kms.getPublicCalls != callsBefore {
		t.Fatal("retained key SignKey made a KMS API call")
	}
	if err := p.Supersede(activeThumb); err != nil {
		t.Fatal(err)
	}
	if p.JWK(activeThumb) != nil || p.JWK("active") != nil {
		t.Fatal("superseded key remained in provider")
	}
}

func TestProviderAllowsPendingJWKAndPurge(t *testing.T) {
	kms := newFakeKMS(t, "active")
	p, err := New(context.Background(), kms, Config{
		State:                   State{ActiveKeyID: "active"},
		ScheduleDeletionOnPurge: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	kid, err := p.GenerateKey(dnsid.JoseAlgES256)
	if err != nil {
		t.Fatal(err)
	}
	wantThumb := kms.thumb(t, "generated-1")
	if kid != wantThumb || kid == "generated-1" {
		t.Fatalf("GenerateKey = %q, want RFC 7638 thumbprint %q", kid, wantThumb)
	}
	if state := p.State(); !reflect.DeepEqual(state.PendingKeyIDs, []string{"generated-1"}) {
		t.Fatalf("State().PendingKeyIDs = %v, want [generated-1]", state.PendingKeyIDs)
	}
	if key := p.JWK(kid); key == nil {
		t.Fatal("missing pending JWK")
	} else if gotKid, _ := key.KeyID(); gotKid != wantThumb {
		t.Fatalf("pending JWK kid = %q, want %q", gotKid, wantThumb)
	}
	if err := p.Purge(kid); err != nil {
		t.Fatal(err)
	}
	if len(kms.deleted) != 1 || kms.deleted[0] != "generated-1" {
		t.Fatalf("deleted = %v, want [generated-1]", kms.deleted)
	}
	if state := p.State(); len(state.PendingKeyIDs) != 0 {
		t.Fatalf("pending = %v", state.PendingKeyIDs)
	}
	if p.JWK(kid) != nil || p.JWK("generated-1") != nil {
		t.Fatal("purged key remained accessible")
	}
}

func TestPurgeRollbackToleratesConcurrentLifecycleChange(t *testing.T) {
	kms := newFakeKMS(t, "active", "p1", "p2")
	p, err := New(context.Background(), kms, Config{
		State:                   State{ActiveKeyID: "active", PendingKeyIDs: []string{"p1", "p2"}},
		ScheduleDeletionOnPurge: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	p1Thumb := kms.thumb(t, "p1")
	p2Thumb := kms.thumb(t, "p2")
	kms.deleteErr = fmt.Errorf("boom")
	kms.beforeDelete = func() {
		if err := p.Activate(p1Thumb); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Purge(p2Thumb); err == nil {
		t.Fatal("expected purge error")
	}
	if state := p.State(); state.ActiveKeyID != "p1" || !contains(state.PendingKeyIDs, "p2") {
		t.Fatalf("state = %#v", state)
	}
	if key := p.JWK(p2Thumb); key == nil {
		t.Fatal("rollback did not restore thumbprint lookup for p2")
	}
	if sig, err := p.SignKey(p2Thumb, []byte("still pending")); err != nil || sig.Kid != p2Thumb {
		t.Fatalf("SignKey after rollback = (%v, %v), want kid %q", sig, err, p2Thumb)
	}
}

func TestPurgeRetainedRollbackRestoresStateAndListKeyIds(t *testing.T) {
	kms := newFakeEd25519KMS(t, "active", "old")
	p, err := New(context.Background(), kms, Config{
		State:                   State{ActiveKeyID: "active", RetainedKeyIDs: []string{"old"}},
		Algorithm:               types.SigningAlgorithmSpecEd25519Sha512,
		ScheduleDeletionOnPurge: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	activeThumb := kms.thumb(t, "active")
	oldThumb := kms.thumb(t, "old")
	kms.deleteErr = fmt.Errorf("kms unavailable")
	if err := p.Purge(oldThumb); err == nil {
		t.Fatal("expected purge error")
	}
	if state := p.State(); state.ActiveKeyID != "active" || !reflect.DeepEqual(state.RetainedKeyIDs, []string{"old"}) {
		t.Fatalf("state after retained purge rollback = %#v", state)
	}
	if got := p.ListKeyIds(); !reflect.DeepEqual(got, []string{activeThumb, oldThumb}) {
		t.Fatalf("ListKeyIds after rollback = %v, want [%s %s]", got, activeThumb, oldThumb)
	}
	if key := p.JWK(oldThumb); key == nil {
		t.Fatal("rollback did not restore retained JWK lookup")
	}
	kms.deleteErr = nil
	if err := p.Supersede(oldThumb); err != nil {
		t.Fatalf("Supersede after rollback failed: %v", err)
	}
	if !reflect.DeepEqual(kms.deleted, []string{"old"}) {
		t.Fatalf("deleted = %v, want [old]", kms.deleted)
	}
}

func TestProviderJWKReturnsClone(t *testing.T) {
	kms := newFakeKMS(t, "active")
	p, err := New(context.Background(), kms, Config{State: State{ActiveKeyID: "active"}})
	if err != nil {
		t.Fatal(err)
	}
	activeThumb := kms.thumb(t, "active")
	key := p.JWK(activeThumb)
	if key == nil {
		t.Fatal("missing JWK")
	}
	_ = key.Set(jwk.KeyIDKey, "mutated")
	kid, _ := p.JWK(activeThumb).KeyID()
	if kid != activeThumb {
		t.Fatalf("cached kid mutated to %q, want %q", kid, activeThumb)
	}
}

func TestProviderRejectsMismatchedKeySpec(t *testing.T) {
	kms := newFakeKMS(t, "active")
	_, err := New(context.Background(), kms, Config{
		State:     State{ActiveKeyID: "active"},
		Algorithm: types.SigningAlgorithmSpecEcdsaSha256,
		KeySpec:   types.KeySpecEccNistEdwards25519,
	})
	if err == nil {
		t.Fatal("expected mismatched key spec error")
	}
}

func TestProviderSignsAndRotates(t *testing.T) {
	kms := newFakeKMS(t, "active", "old")
	p, err := New(context.Background(), kms, Config{
		State:                   State{ActiveKeyID: "active", RetainedKeyIDs: []string{"old"}},
		Algorithm:               types.SigningAlgorithmSpecEcdsaSha256,
		ScheduleDeletionOnPurge: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	activeThumb := kms.thumb(t, "active")
	oldThumb := kms.thumb(t, "old")
	if got := p.ListKeyIds(); !reflect.DeepEqual(got, []string{activeThumb, oldThumb}) {
		t.Fatalf("ListKeyIds = %v, want [%s %s]", got, activeThumb, oldThumb)
	}
	if key := p.JWK(activeThumb); key == nil {
		t.Fatal("missing active JWK")
	}
	sig, err := p.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if sig.Kid != activeThumb || sig.Alg != dnsid.JoseAlgES256 || len(sig.Signature) != 64 {
		t.Fatalf("bad signature metadata: %#v (want kid %q)", sig, activeThumb)
	}
	var pub ecdsa.PublicKey
	if err := jwk.Export(p.JWK(activeThumb), &pub); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("payload"))
	if !ecdsa.Verify(&pub, h[:], new(big.Int).SetBytes(sig.Signature[:32]), new(big.Int).SetBytes(sig.Signature[32:])) {
		t.Fatal("signature does not verify against exported JWK")
	}

	kid, err := p.GenerateKey(dnsid.JoseAlgES256)
	if err != nil {
		t.Fatal(err)
	}
	newThumb := kms.thumb(t, "generated-1")
	if kid != newThumb {
		t.Fatalf("GenerateKey = %q, want %q", kid, newThumb)
	}
	if err := p.Activate(kid); err != nil {
		t.Fatal(err)
	}
	if got := p.ListKeyIds(); !reflect.DeepEqual(got, []string{kid, oldThumb, activeThumb}) {
		t.Fatalf("after activate ListKeyIds = %v", got)
	}
	if state := p.State(); state.ActiveKeyID != "generated-1" || !reflect.DeepEqual(state.RetainedKeyIDs, []string{"old", "active"}) {
		t.Fatalf("after activate State = %#v", state)
	}
	if err := p.Purge(oldThumb); err != nil {
		t.Fatal(err)
	}
	if len(kms.deleted) != 1 || kms.deleted[0] != "old" {
		t.Fatalf("deleted = %v, want [old]", kms.deleted)
	}

	// Reopening from persisted State restores the exact same thumbprint kids.
	reopened, err := Load(context.Background(), kms, Config{
		State:     p.State(),
		Algorithm: types.SigningAlgorithmSpecEcdsaSha256,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.ListKeyIds(); !reflect.DeepEqual(got, []string{kid, activeThumb}) {
		t.Fatalf("reopened ListKeyIds = %v, want [%s %s]", got, kid, activeThumb)
	}
	reopenedSig, err := reopened.Sign([]byte("after reopen"))
	if err != nil || reopenedSig.Kid != kid {
		t.Fatalf("reopened Sign = (%v, %v), want kid %q", reopenedSig, err, kid)
	}
}

func TestProvider_AliasCanonicalizationAndRetargetSafety(t *testing.T) {
	const canonicalARN = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111"
	const pendingARN = "arn:aws:kms:us-east-1:111122223333:key/22222222-2222-4222-8222-222222222222"
	const replacementARN = "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-4333-8333-333333333333"
	kms := newFakeEd25519KMS(t, canonicalARN, pendingARN, replacementARN)
	kms.aliases["alias/current"] = canonicalARN
	kms.aliases["alias/pending"] = pendingARN

	p, err := Load(context.Background(), kms, Config{
		State:     State{ActiveKeyID: "alias/current", PendingKeyIDs: []string{"alias/pending"}},
		Algorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		t.Fatal(err)
	}
	state := p.State()
	if state.ActiveKeyID != canonicalARN || !reflect.DeepEqual(state.PendingKeyIDs, []string{pendingARN}) {
		t.Fatalf("State not canonicalized to ARNs: %#v", state)
	}
	activeThumb := kms.thumb(t, canonicalARN)
	if !reflect.DeepEqual(p.ListKeyIds(), []string{activeThumb}) {
		t.Fatalf("ListKeyIds = %v, want [%s]", p.ListKeyIds(), activeThumb)
	}
	// Retargeting the alias in KMS must not redirect signing away from the canonical key.
	kms.aliases["alias/current"] = replacementARN
	payload := []byte("alias retargeted")
	sig, err := p.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Kid != activeThumb {
		t.Fatalf("sig.Kid = %q, want %q", sig.Kid, activeThumb)
	}
	origPub := kms.keys[canonicalARN].(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	if !ed25519.Verify(origPub, payload, sig.Signature) {
		t.Fatal("signature did not verify against original canonical key")
	}
}

func TestProvider_RejectsDuplicatePublicKeyAcrossDistinctKMSIDs(t *testing.T) {
	const arnA = "arn:aws:kms:us-east-1:111122223333:key/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const arnB = "arn:aws:kms:us-east-1:111122223333:key/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	kms := newFakeEd25519KMS(t, arnA)
	kms.keys[arnB] = kms.keys[arnA]

	_, err := Load(context.Background(), kms, Config{
		State:     State{ActiveKeyID: arnA, RetainedKeyIDs: []string{arnB}},
		Algorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	var argErr *dnsid.ArgumentError
	if !errors.As(err, &argErr) {
		t.Fatalf("Load duplicate public key err = %v, want *dnsid.ArgumentError", err)
	}

	p, err := Load(context.Background(), kms, Config{
		State:                   State{ActiveKeyID: arnA},
		Algorithm:               types.SigningAlgorithmSpecEd25519Sha512,
		ScheduleDeletionOnPurge: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	kms.nextCreatedKey = kms.keys[arnA]
	createdID, err := p.GenerateKey(dnsid.JoseAlgEdDSA)
	if err == nil || createdID != "generated-1" {
		t.Fatalf("GenerateKey duplicate public key = (%q, %v), want generated-1 and error", createdID, err)
	}
	if !errors.As(err, &argErr) {
		t.Fatalf("GenerateKey duplicate public key err = %v, want wrapped *dnsid.ArgumentError", err)
	}
	if !reflect.DeepEqual(kms.deleted, []string{"generated-1"}) {
		t.Fatalf("deleted = %v, want [generated-1]", kms.deleted)
	}
	if state := p.State(); state.ActiveKeyID != arnA || len(state.PendingKeyIDs) != 0 {
		t.Fatalf("state mutated on duplicate GenerateKey: %#v", state)
	}
}

func TestProvider_DisallowedLifecycleAndUnknownIDsSkipKMS(t *testing.T) {
	kms := newFakeEd25519KMS(t, "active", "retained", "pending")
	p, err := Load(context.Background(), kms, Config{
		State:     State{ActiveKeyID: "active", RetainedKeyIDs: []string{"retained"}, PendingKeyIDs: []string{"pending"}},
		Algorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		t.Fatal(err)
	}
	activeThumb := kms.thumb(t, "active")
	retainedThumb := kms.thumb(t, "retained")
	pendingThumb := kms.thumb(t, "pending")
	readsBefore := kms.getPublicCalls
	signsBefore := kms.signCalls

	if key, err := p.JWKWithError("unknown"); key != nil || err != nil {
		t.Fatalf("JWKWithError(unknown) = (%v, %v), want (nil, nil)", key, err)
	}
	if key, err := p.JWKWithError(activeThumb, retainedThumb); key != nil || err != nil {
		t.Fatalf("JWKWithError(two args) = (%v, %v), want (nil, nil)", key, err)
	}
	for name, opErr := range map[string]error{
		"SignKey/unknown":   func() error { _, e := p.SignKey("unknown", []byte("x")); return e }(),
		"SignKey/retained":  func() error { _, e := p.SignKey(retainedThumb, []byte("x")); return e }(),
		"Activate/unknown":  p.Activate("unknown"),
		"Activate/active":   p.Activate(activeThumb),
		"Activate/retained": p.Activate(retainedThumb),
		"Supersede/unknown": p.Supersede("unknown"),
		"Supersede/active":  p.Supersede(activeThumb),
		"Supersede/pending": p.Supersede(pendingThumb),
		"Purge/unknown":     p.Purge("unknown"),
		"Purge/active":      p.Purge(activeThumb),
	} {
		var argErr *dnsid.ArgumentError
		if !errors.As(opErr, &argErr) {
			t.Errorf("%s err = %v, want *dnsid.ArgumentError", name, opErr)
		}
	}
	if kms.getPublicCalls != readsBefore || kms.signCalls != signsBefore {
		t.Fatalf("disallowed operations reached KMS: reads=%d->%d signs=%d->%d", readsBefore, kms.getPublicCalls, signsBefore, kms.signCalls)
	}
}

func TestProvider_RejectsUnexpectedSigningKeyID(t *testing.T) {
	kms := newFakeEd25519KMS(t, "active", "other")
	kms.aliases["alias/active"] = "active"
	p, err := Load(context.Background(), kms, Config{
		State:     State{ActiveKeyID: "active"},
		Algorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		t.Fatal(err)
	}
	activeThumb := kms.thumb(t, "active")

	// Mismatched KMS KeyID in Sign response must be rejected with the mismatch error.
	kms.signKeyIDOverride = "other"
	sig, err := p.Sign([]byte("payload"))
	if err == nil || sig != nil || !strings.Contains(err.Error(), "signed with unexpected key") {
		t.Fatalf("Sign mismatched KMS KeyID = (%v, %v), want unexpected key error", sig, err)
	}

	// Positive slow path: Sign response reporting an alias that resolves to the
	// exact canonical key and thumbprint succeeds.
	kms.signKeyIDOverride = "alias/active"
	readsBefore := kms.getPublicCalls
	sig, err = p.Sign([]byte("payload"))
	if err != nil || sig == nil || sig.Kid != activeThumb {
		t.Fatalf("Sign alias slow path = (%v, %v), want kid %q", sig, err, activeThumb)
	}
	if kms.getPublicCalls != readsBefore+1 {
		t.Fatalf("alias slow path GetPublicKey calls = %d, want %d", kms.getPublicCalls, readsBefore+1)
	}
}

func TestGenerateKey_NeverDeletesAlreadyTrackedKey(t *testing.T) {
	const bareID = "11111111-1111-4111-8111-111111111111"
	const arnA = "arn:aws:kms:us-east-1:111122223333:key/" + bareID
	for _, tc := range []struct {
		name         string
		createdID    string
		getPublicErr error
	}{
		{"existing-active-arn", arnA, nil},
		{"existing-active-arn-getpublic-fails", arnA, fmt.Errorf("boom")},
		{"existing-active-bare-id-getpublic-fails", bareID, fmt.Errorf("boom")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kms := newFakeEd25519KMS(t, arnA)
			p, err := Load(context.Background(), kms, Config{
				State:                   State{ActiveKeyID: arnA},
				Algorithm:               types.SigningAlgorithmSpecEd25519Sha512,
				ScheduleDeletionOnPurge: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			before := p.State()
			kms.nextCreatedID = tc.createdID
			kms.getPublicErr = tc.getPublicErr
			gotID, err := p.GenerateKey(dnsid.JoseAlgEdDSA)
			if err == nil || gotID != tc.createdID {
				t.Fatalf("GenerateKey = (%q, %v), want (%q, error)", gotID, err, tc.createdID)
			}
			if len(kms.deleted) != 0 {
				t.Fatalf("GenerateKey scheduled deletion of live tracked key: deleted=%v", kms.deleted)
			}
			if after := p.State(); !reflect.DeepEqual(after, before) {
				t.Fatalf("State mutated = %#v, want %#v", after, before)
			}
		})
	}
}

func TestLoad_RejectsDuplicateCanonicalKMSKeysInState(t *testing.T) {
	const arnA = "arn:aws:kms:us-east-1:111122223333:key/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const arnB = "arn:aws:kms:us-east-1:111122223333:key/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	for _, tc := range []struct {
		name  string
		state State
	}{
		{
			name:  "active-alias-matches-retained-arn",
			state: State{ActiveKeyID: "alias/a", RetainedKeyIDs: []string{arnA}},
		},
		{
			name:  "duplicate-across-retained-and-pending",
			state: State{ActiveKeyID: arnA, RetainedKeyIDs: []string{arnB}, PendingKeyIDs: []string{arnB}},
		},
		{
			name:  "duplicate-within-retained",
			state: State{ActiveKeyID: arnA, RetainedKeyIDs: []string{arnB, arnB}},
		},
		{
			name:  "duplicate-within-pending",
			state: State{ActiveKeyID: arnA, PendingKeyIDs: []string{arnB, arnB}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kms := newFakeEd25519KMS(t, arnA, arnB)
			kms.aliases["alias/a"] = arnA
			p, err := Load(context.Background(), kms, Config{
				State:     tc.state,
				Algorithm: types.SigningAlgorithmSpecEd25519Sha512,
			})
			var argErr *dnsid.ArgumentError
			if p != nil || !errors.As(err, &argErr) {
				t.Fatalf("Load = (%v, %v), want (nil, *dnsid.ArgumentError)", p, err)
			}
		})
	}
}

// existingKeyFaultKMS records attempts before errors, including forbidden mutations.
// Only the four public Client operations are measured; this is not a global fallback spy.
type existingKeyFaultKMS struct {
	*fakeKMS
	boundary  string
	fault     error
	calls     []string
	forbidden int
}

func (f *existingKeyFaultKMS) GetPublicKey(ctx context.Context, in GetPublicKeyInput) (GetPublicKeyOutput, error) {
	f.calls = append(f.calls, "read:"+in.KeyID)
	if f.boundary == "open" {
		return GetPublicKeyOutput{}, f.fault
	}
	return f.fakeKMS.GetPublicKey(ctx, in)
}
func (f *existingKeyFaultKMS) Sign(ctx context.Context, in SignInput) (SignOutput, error) {
	f.calls = append(f.calls, "sign:"+in.KeyID)
	return SignOutput{}, f.fault
}
func (f *existingKeyFaultKMS) CreateSigningKey(context.Context, CreateSigningKeyInput) (CreateSigningKeyOutput, error) {
	f.forbidden++
	return CreateSigningKeyOutput{}, fmt.Errorf("forbidden generation")
}
func (f *existingKeyFaultKMS) ScheduleKeyDeletion(context.Context, ScheduleKeyDeletionInput) error {
	f.forbidden++
	return fmt.Errorf("forbidden deletion")
}

// Mode: fake-only. Given an exact existing Ed25519 ARN, When read/sign fails,
// Then no provider/signature, mutation, other reference or selected-key change escapes.
func TestProvider_ExistingKeyFaultsFailClosed(t *testing.T) {
	const ref = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		name  string
		fault error
	}{
		{"denied", &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied selected existing key"}},
		{"disabled", &types.DisabledException{}},
		{"missing-key", &types.NotFoundException{}},
		{"service-failure", &types.KMSInternalException{}},
	} {
		for _, boundary := range []string{"open", "sign"} {
			t.Run(tc.name+"/"+boundary, func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("HOME", home)
				f := &existingKeyFaultKMS{fakeKMS: newFakeEd25519KMS(t, ref), boundary: boundary, fault: tc.fault}
				p, err := Load(context.Background(), f, Config{State: State{ActiveKeyID: ref}, Algorithm: types.SigningAlgorithmSpecEd25519Sha512})
				want := []string{"read:" + ref}
				if boundary == "open" {
					if err == nil || p != nil {
						t.Fatalf("fault returned provider=%v error=%v", p, err)
					}
				} else {
					if err != nil || p == nil {
						t.Fatalf("healthy open failed: %v", err)
					}
					before, _ := json.Marshal(p.JWK())
					ids := p.ListKeyIds()
					if len(ids) != 1 || p.JWK() == nil {
						t.Fatal("healthy public signer missing")
					}
					sig, err := p.Sign([]byte("must not sign"))
					if err == nil || sig != nil {
						t.Fatalf("fault returned signature=%v error=%v", sig, err)
					}
					after, _ := json.Marshal(p.JWK())
					if string(before) != string(after) || !reflect.DeepEqual(ids, p.ListKeyIds()) {
						t.Fatal("selected public signer changed")
					}
					want = append(want, "sign:"+ref)
				}
				if !reflect.DeepEqual(f.calls, want) || f.forbidden != 0 {
					t.Fatalf("calls=%v want=%v forbidden=%d", f.calls, want, f.forbidden)
				}
				entries, err := os.ReadDir(home)
				if err != nil || len(entries) != 0 {
					t.Fatalf("local files=%v error=%v", entries, err)
				}
			})
		}
	}
}
