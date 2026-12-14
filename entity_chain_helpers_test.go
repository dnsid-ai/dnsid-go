package dnsid

import (
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// testEntityChain is a draft 01 signing-key chain fixture: a master key
// provider, the chain root (the entity provider's active key), and the served
// ek JWK set (master + current with its master certificate).
type testEntityChain struct {
	master      *LocalKeyProvider
	masterThumb string
	rootThumb   string
	rootCert    string
	set         jwk.Set
}

// newTestEntityChain certifies entity's active key as the chain root for gi
// under a fresh Ed25519 master key and returns the served ek set.
func newTestEntityChain(t testing.TB, entity KeyProvider, gi string) *testEntityChain {
	t.Helper()
	return newTestEntityChainWithMaster(t, GenerateEd25519KeyProvider(), entity, gi)
}

// newTestEntityChainWithMaster is newTestEntityChain with a caller-supplied
// master key provider.
func newTestEntityChainWithMaster(t testing.TB, master *LocalKeyProvider, entity KeyProvider, gi string) *testEntityChain {
	t.Helper()
	masterKid, err := activeSigningKid(master)
	if err != nil {
		t.Fatalf("master active kid: %v", err)
	}
	masterThumb, err := (&JWK{key: master.JWK()}).Thumbprint()
	if err != nil {
		t.Fatalf("master thumbprint: %v", err)
	}
	rootKey := entity.JWK()
	if rootKey == nil {
		t.Fatal("entity provider has no active key")
	}
	rootThumb, err := (&JWK{key: rootKey}).Thumbprint()
	if err != nil {
		t.Fatalf("chain root thumbprint: %v", err)
	}
	cert, err := buildMasterCertificate(master, masterKid, rootKey, gi, time.Now().Truncate(time.Second))
	if err != nil {
		t.Fatalf("buildMasterCertificate: %v", err)
	}
	chain := &testEntityChain{master: master, masterThumb: masterThumb, rootThumb: rootThumb, rootCert: cert}
	chain.set = chain.servedSet(t, servedChainKey{key: rootKey, role: DNSidRoleCurrent, cert: cert})
	return chain
}

type servedChainKey struct {
	key  jwk.Key
	role string
	cert string
}

// servedSet builds a served ek JWK set from the chain's master key and the
// given record-signing keys.
func (c *testEntityChain) servedSet(t testing.TB, keys ...servedChainKey) jwk.Set {
	t.Helper()
	set := jwk.NewSet()
	masterServed, err := servedEntityKeyJWK(c.master.JWK(), DNSidRoleMaster, "")
	if err != nil {
		t.Fatalf("serving master key: %v", err)
	}
	if err := set.AddKey(masterServed); err != nil {
		t.Fatalf("adding master key: %v", err)
	}
	for _, k := range keys {
		served, err := servedEntityKeyJWK(k.key, k.role, k.cert)
		if err != nil {
			t.Fatalf("serving %s key: %v", k.role, err)
		}
		if err := set.AddKey(served); err != nil {
			t.Fatalf("adding %s key: %v", k.role, err)
		}
	}
	return set
}

// signTestRecord signs rec with entity's active key bound to the chain root.
func (c *testEntityChain) signTestRecord(t testing.TB, rec *TXTRecord, entity KeyProvider) string {
	t.Helper()
	sig, err := signRecordWithKeyProvider(rec, entity, c.rootThumb)
	if err != nil {
		t.Fatalf("signRecordWithKeyProvider: %v", err)
	}
	return sig
}
