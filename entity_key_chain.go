package dnsid

import (
	"fmt"
	"strings"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// entityChainEntry is one record-signing key of the publisher's signing-key
// chain, with the certificate that authorizes it: the chain root's master
// certificate, or the succession certificate issued by its predecessor.
type entityChainEntry struct {
	kid         string
	key         jwk.Key // public
	thumbprint  string
	certCompact string
	issuedAt    time.Time
}

// entityKeyChainState is the publisher-side signing-key chain: the master
// key that certified the chain root, and the chain entries from root to
// current.
type entityKeyChainState struct {
	masterKid        string
	masterKey        jwk.Key // public
	masterThumbprint string
	entries          []entityChainEntry // root first, current last
}

func (s *entityKeyChainState) root() *entityChainEntry    { return &s.entries[0] }
func (s *entityKeyChainState) current() *entityChainEntry { return &s.entries[len(s.entries)-1] }

// snapshot returns a copy of the chain state that is safe to read after
// entityChainMu is released: commits replace the manager's state and entries
// slice instead of mutating what earlier snapshots still reference.
func (s *entityKeyChainState) snapshot() *entityKeyChainState {
	copied := *s
	copied.entries = append([]entityChainEntry(nil), s.entries...)
	return &copied
}

func publicJWKFor(kp KeyProvider, kid, role string) (jwk.Key, string, error) {
	key := kp.JWK(kid)
	if key == nil {
		return nil, "", NewArgumentError(fmt.Sprintf("dnsid: %s key %q not found", role, kid), nil)
	}
	thumbprint, err := (&JWK{key: key}).Thumbprint()
	if err != nil {
		return nil, "", NewArgumentError(fmt.Sprintf("dnsid: %s key thumbprint", role), err)
	}
	return key, thumbprint, nil
}

// EstablishEntityKeyChain establishes the signing-key chain for this
// identity's entity key provider: the master key certifies the current active
// entity key as the chain root. It fails if a chain is already established.
// The chain root's master certificate is recorded by the ISSUANCE event
// (whose timestamp equals the certificate's iat), so establish the chain
// before generating ISSUANCE.
func (m *IdentityManager) EstablishEntityKeyChain() error {
	if m == nil {
		return NewArgumentError("dnsid: nil IdentityManager", nil)
	}
	m.entityChainMu.Lock()
	defer m.entityChainMu.Unlock()
	if m.entityChain != nil {
		return NewArgumentError("dnsid: entity key chain is already established", nil)
	}
	chain, err := m.establishEntityKeyChainLocked(time.Now().Truncate(time.Second))
	if err != nil {
		return err
	}
	m.entityChain = chain
	return nil
}

// ensureEntityKeyChain returns the established signing-key chain,
// establishing it from the current active entity key when none exists yet.
func (m *IdentityManager) ensureEntityKeyChain() (*entityKeyChainState, error) {
	if m == nil {
		return nil, NewArgumentError("dnsid: nil IdentityManager", nil)
	}
	m.entityChainMu.Lock()
	defer m.entityChainMu.Unlock()
	if m.entityChain != nil {
		return m.entityChain.snapshot(), nil
	}
	chain, err := m.establishEntityKeyChainLocked(time.Now().Truncate(time.Second))
	if err != nil {
		return nil, err
	}
	m.entityChain = chain
	return chain.snapshot(), nil
}

func (m *IdentityManager) establishEntityKeyChainLocked(issuedAt time.Time) (*entityKeyChainState, error) {
	if m.entityKeys == nil {
		return nil, NewArgumentError("dnsid: entity KeyProvider is required to establish a signing-key chain", nil)
	}
	if m.masterKeys == nil {
		return nil, NewArgumentError("dnsid: master KeyProvider is required to establish a signing-key chain", nil)
	}
	if m.identity.GovernanceID == "" {
		return nil, NewArgumentError("dnsid: IdentityConfig.GovernanceID is required to establish a signing-key chain", nil)
	}
	masterKid, err := activeSigningKid(m.masterKeys)
	if err != nil {
		return nil, NewArgumentError("dnsid: invalid master KeyProvider", err)
	}
	masterKey, masterThumb, err := publicJWKFor(m.masterKeys, masterKid, "master")
	if err != nil {
		return nil, err
	}
	rootKid, err := activeSigningKid(m.entityKeys)
	if err != nil {
		return nil, NewArgumentError("dnsid: invalid entity KeyProvider", err)
	}
	rootKey, rootThumb, err := publicJWKFor(m.entityKeys, rootKid, "entity")
	if err != nil {
		return nil, err
	}
	if rootThumb == masterThumb {
		return nil, NewArgumentError("dnsid: master key and record-signing chain root must be distinct keys", nil)
	}
	cert, err := buildMasterCertificate(m.masterKeys, masterKid, rootKey, m.identity.GovernanceID, issuedAt)
	if err != nil {
		return nil, err
	}
	return &entityKeyChainState{
		masterKid:        masterKid,
		masterKey:        masterKey,
		masterThumbprint: masterThumb,
		entries: []entityChainEntry{{
			kid:         rootKid,
			key:         rootKey,
			thumbprint:  rootThumb,
			certCompact: cert,
			issuedAt:    issuedAt,
		}},
	}, nil
}

// EntityKeyRotation is a prepared entity-key rotation: a pending successor
// key, the succession certificate issued by the current key, and the signed
// ENTITY_KEY_ROTATION event. Record the event in the lifecycle log of every
// affected DNSid first, then commit with [IdentityManager.CommitEntityKeyRotation]
// and republish the ek JWKS.
type EntityKeyRotation struct {
	// NewKid is the pending successor key's kid in the entity key provider.
	NewKid string
	// NewKey is the successor's public JWK.
	NewKey jwk.Key
	// NewThumbprint is the successor's RFC 7638 thumbprint.
	NewThumbprint string
	// SuccessionCertificate is the compact JWS issued by the current key over
	// the successor.
	SuccessionCertificate string
	// Event is the ENTITY_KEY_ROTATION event, signed by the current
	// (pre-rotation) record-signing key. Its timestamp equals the succession
	// certificate's iat.
	Event dnsidlog.LogEvent

	previousKid string
}

// RotateEntityKey prepares a record-signing key rotation: it generates a
// pending successor key in the entity key provider, issues the succession
// certificate under the current key, and builds and signs the
// ENTITY_KEY_ROTATION event. Nothing is activated and no endpoint content
// changes; the caller records the event (it must appear in the lifecycle log
// before the ek JWKS changes) and then calls
// [IdentityManager.CommitEntityKeyRotation].
func (m *IdentityManager) RotateEntityKey() (*EntityKeyRotation, error) {
	if err := m.requireLocalIdentity(); err != nil {
		return nil, err
	}
	chain, err := m.ensureEntityKeyChain()
	if err != nil {
		return nil, err
	}
	current := chain.current()
	alg, ok := jwkAlg(current.key)
	if !ok || !alg.Valid() {
		return nil, NewArgumentError("dnsid: current record-signing key must include alg", nil)
	}
	newKid, err := m.entityKeys.GenerateKey(alg)
	if err != nil {
		return nil, NewArgumentError("dnsid: generating successor entity key", err)
	}
	newKey, newThumb, err := publicJWKFor(m.entityKeys, newKid, "successor entity")
	if err != nil {
		return nil, err
	}
	issuedAt := time.Now().Truncate(time.Second)
	cert, err := buildSuccessionCertificate(m.entityKeys, current.kid, newKey, m.identity.GovernanceID, chain.root().thumbprint, issuedAt)
	if err != nil {
		return nil, err
	}
	event := dnsidlog.LogEvent{
		Type:                     dnsidlog.LogEventEntityKeyRotation,
		Domain:                   m.identity.Domain,
		Timestamp:                issuedAt,
		GovernanceID:             m.identity.GovernanceID,
		PreviousEntityKid:        current.kid,
		PreviousEntityThumbprint: current.thumbprint,
		NewEntityKid:             newKid,
		NewEntityPublicKey:       newKey,
		NewEntityThumbprint:      newThumb,
		ChainRootThumbprint:      chain.root().thumbprint,
		SuccessionCertificate:    cert,
	}
	signed, err := m.SignLogEvent(event, LogSignerPreviousEntity)
	if err != nil {
		return nil, err
	}
	return &EntityKeyRotation{
		NewKid:                newKid,
		NewKey:                newKey,
		NewThumbprint:         newThumb,
		SuccessionCertificate: cert,
		Event:                 signed,
		previousKid:           current.kid,
	}, nil
}

// CommitEntityKeyRotation activates a prepared rotation's successor key and
// appends it to the signing-key chain. Call it only after the rotation's
// ENTITY_KEY_ROTATION event is recorded in the lifecycle log of every
// affected DNSid; then republish the ek JWKS, which now serves the previous
// key as superseded. The superseded key's private material is released from
// the provider (the spec recommends destroying it).
func (m *IdentityManager) CommitEntityKeyRotation(rotation *EntityKeyRotation) error {
	if rotation == nil {
		return NewArgumentError("dnsid: nil EntityKeyRotation", nil)
	}
	if m == nil || m.entityKeys == nil {
		return NewArgumentError("dnsid: entity KeyProvider is required", nil)
	}
	m.entityChainMu.Lock()
	defer m.entityChainMu.Unlock()
	chain := m.entityChain
	if chain == nil {
		return NewArgumentError("dnsid: no established entity key chain to rotate", nil)
	}
	current := chain.current()
	if current.kid != rotation.previousKid || current.thumbprint != rotation.Event.PreviousEntityThumbprint {
		return NewArgumentError("dnsid: rotation does not extend the current signing-key chain", nil)
	}
	if err := m.entityKeys.Activate(rotation.NewKid); err != nil {
		return NewArgumentError("dnsid: activating successor entity key", err)
	}
	// Copy-on-write: snapshots handed out by ensureEntityKeyChain may still be
	// read concurrently, so never mutate the entries slice in place.
	next := chain.snapshot()
	next.entries = append(next.entries, entityChainEntry{
		kid:         rotation.NewKid,
		key:         rotation.NewKey,
		thumbprint:  rotation.NewThumbprint,
		certCompact: rotation.SuccessionCertificate,
		issuedAt:    rotation.Event.Timestamp,
	})
	m.entityChain = next
	// The predecessor's public key stays served from the chain state; its
	// private key is no longer needed.
	_ = m.entityKeys.Supersede(rotation.previousKid)
	return nil
}

// EntityKeyReset is a prepared signing-key chain replacement: a pending new
// chain root, its master certificate, and the master-signed ENTITY_KEY_RESET
// event. Record the event in the lifecycle log of every affected DNSid first,
// then commit with [IdentityManager.CommitEntityKeyReset] and republish the
// ek JWKS.
type EntityKeyReset struct {
	// NewKid is the pending new chain root's kid in the entity key provider.
	NewKid string
	// NewKey is the new chain root's public JWK.
	NewKey jwk.Key
	// NewThumbprint is the new chain root's RFC 7638 thumbprint.
	NewThumbprint string
	// MasterCertificate is the compact JWS issued by the master key over the
	// new chain root.
	MasterCertificate string
	// Reason is the reset reason code: "superseded" or "keyCompromise".
	Reason string
	// Event is the ENTITY_KEY_RESET event, signed by the master key. Its
	// timestamp equals the master certificate's iat.
	Event dnsidlog.LogEvent

	previousKids []string
}

// ResetEntityKeyChain prepares a master-authorized replacement of the entire
// signing-key chain: it generates a pending new chain root in the entity key
// provider, issues its master certificate, and builds and signs the
// ENTITY_KEY_RESET event. reason must be one of
// [dnsidlog.EntityKeyResetReasonSuperseded] or
// [dnsidlog.EntityKeyResetReasonKeyCompromise]. Nothing is activated and no
// endpoint content changes; the caller records the event (it must appear in
// the lifecycle log before the ek JWKS changes) and then calls
// [IdentityManager.CommitEntityKeyReset].
func (m *IdentityManager) ResetEntityKeyChain(reason string) (*EntityKeyReset, error) {
	if err := m.requireLocalIdentity(); err != nil {
		return nil, err
	}
	if !dnsidlog.ValidEntityKeyResetReason(reason) {
		return nil, NewArgumentError(fmt.Sprintf("dnsid: invalid ENTITY_KEY_RESET reason %q", reason), nil)
	}
	if m.masterKeys == nil {
		return nil, NewArgumentError("dnsid: master KeyProvider is required to reset the signing-key chain", nil)
	}
	chain, err := m.ensureEntityKeyChain()
	if err != nil {
		return nil, err
	}
	alg, ok := jwkAlg(chain.current().key)
	if !ok || !alg.Valid() {
		return nil, NewArgumentError("dnsid: current record-signing key must include alg", nil)
	}
	newKid, err := m.entityKeys.GenerateKey(alg)
	if err != nil {
		return nil, NewArgumentError("dnsid: generating new chain-root entity key", err)
	}
	newKey, newThumb, err := publicJWKFor(m.entityKeys, newKid, "new chain-root entity")
	if err != nil {
		return nil, err
	}
	if newThumb == chain.masterThumbprint {
		return nil, NewArgumentError("dnsid: master key and record-signing chain root must be distinct keys", nil)
	}
	issuedAt := time.Now().Truncate(time.Second)
	cert, err := buildMasterCertificate(m.masterKeys, chain.masterKid, newKey, m.identity.GovernanceID, issuedAt)
	if err != nil {
		return nil, err
	}
	event := dnsidlog.LogEvent{
		Type:                dnsidlog.LogEventEntityKeyReset,
		Domain:              m.identity.Domain,
		Timestamp:           issuedAt,
		GovernanceID:        m.identity.GovernanceID,
		Reason:              reason,
		MasterKid:           chain.masterKid,
		MasterPublicKey:     chain.masterKey,
		MasterThumbprint:    chain.masterThumbprint,
		MasterCertificate:   cert,
		NewEntityKid:        newKid,
		NewEntityPublicKey:  newKey,
		NewEntityThumbprint: newThumb,
		ChainRootThumbprint: newThumb,
	}
	signed, err := m.SignLogEvent(event, LogSignerMaster)
	if err != nil {
		return nil, err
	}
	var previousKids []string
	for _, entry := range chain.entries {
		previousKids = append(previousKids, entry.kid)
	}
	return &EntityKeyReset{
		NewKid:            newKid,
		NewKey:            newKey,
		NewThumbprint:     newThumb,
		MasterCertificate: cert,
		Reason:            reason,
		Event:             signed,
		previousKids:      previousKids,
	}, nil
}

// CommitEntityKeyReset activates a prepared reset's new chain root and
// replaces the signing-key chain. Call it only after the reset's
// ENTITY_KEY_RESET event is recorded in the lifecycle log of every affected
// DNSid; then republish the ek JWKS, which serves only the master key and the
// new chain root. Replaced keys are released from the provider.
func (m *IdentityManager) CommitEntityKeyReset(reset *EntityKeyReset) error {
	if reset == nil {
		return NewArgumentError("dnsid: nil EntityKeyReset", nil)
	}
	if m == nil || m.entityKeys == nil {
		return NewArgumentError("dnsid: entity KeyProvider is required", nil)
	}
	m.entityChainMu.Lock()
	defer m.entityChainMu.Unlock()
	chain := m.entityChain
	if chain == nil {
		return NewArgumentError("dnsid: no established entity key chain to reset", nil)
	}
	if err := m.entityKeys.Activate(reset.NewKid); err != nil {
		return NewArgumentError("dnsid: activating new chain-root entity key", err)
	}
	for _, kid := range reset.previousKids {
		if kid == reset.NewKid {
			continue
		}
		if err := m.entityKeys.Supersede(kid); err != nil {
			_ = m.entityKeys.Purge(kid)
		}
	}
	m.entityChain = &entityKeyChainState{
		masterKid:        chain.masterKid,
		masterKey:        chain.masterKey,
		masterThumbprint: chain.masterThumbprint,
		entries: []entityChainEntry{{
			kid:         reset.NewKid,
			key:         reset.NewKey,
			thumbprint:  reset.NewThumbprint,
			certCompact: reset.MasterCertificate,
			issuedAt:    reset.Event.Timestamp,
		}},
	}
	return nil
}

// RestoreEntityKeyChain rebuilds the publisher's in-memory signing-key chain
// from this identity's recorded lifecycle events, for process restarts. The
// chain state otherwise lives only in memory: without restoring it, the first
// publication after a restart would lazily establish a NEW chain rooted at the
// provider's active key, diverging from the recorded chain and failing
// verification wherever the lifecycle log is consulted. events must include
// the identity's ISSUANCE and every recorded ENTITY_KEY_ROTATION and
// ENTITY_KEY_RESET (an EntityKeyEventProvider's EntityKeyEvents result
// together with the ISSUANCE, or a full RebuildHistory slice). The restored
// chain's current key must be the entity key provider's active key, and the
// recorded master key must match the master key provider when one is
// configured. It fails if a chain is already established.
func (m *IdentityManager) RestoreEntityKeyChain(events []dnsidlog.LogEvent) error {
	if m == nil {
		return NewArgumentError("dnsid: nil IdentityManager", nil)
	}
	if err := m.requireLocalIdentity(); err != nil {
		return err
	}
	if m.entityKeys == nil {
		return NewArgumentError("dnsid: entity KeyProvider is required to restore a signing-key chain", nil)
	}
	governanceID := m.identity.GovernanceID
	resolution, err := dnsidlog.ResolveEntityKeyChain(events, governanceID, issuanceChainRootFor(events, governanceID))
	if err != nil {
		return NewArgumentError("dnsid: recorded entity-key events do not resolve to a chain", err)
	}
	if resolution.Root == "" {
		return NewArgumentError("dnsid: no recorded signing-key chain to restore", nil)
	}
	currentKid, err := activeSigningKid(m.entityKeys)
	if err != nil {
		return NewArgumentError("dnsid: invalid entity KeyProvider", err)
	}
	_, activeThumb, err := publicJWKFor(m.entityKeys, currentKid, "entity")
	if err != nil {
		return err
	}
	if activeThumb != resolution.CurrentThumbprint() {
		return NewArgumentError("dnsid: entity KeyProvider's active key is not the recorded current record-signing key", nil)
	}
	masterKid, masterKey, masterThumb := recordedMasterKey(events, governanceID)
	if masterKey == nil {
		return NewArgumentError("dnsid: recorded events carry no master key to restore", nil)
	}
	if m.masterKeys != nil {
		providerKid, err := activeSigningKid(m.masterKeys)
		if err != nil {
			return NewArgumentError("dnsid: invalid master KeyProvider", err)
		}
		_, providerThumb, err := publicJWKFor(m.masterKeys, providerKid, "master")
		if err != nil {
			return err
		}
		if providerThumb != masterThumb {
			return NewArgumentError("dnsid: master KeyProvider does not hold the recorded master key", nil)
		}
		masterKid = providerKid
	}
	entries := make([]entityChainEntry, 0, len(resolution.Thumbprints))
	for i, thumbprint := range resolution.Thumbprints {
		key, cert, issuedAt, kid := recordedChainEntry(events, governanceID, thumbprint)
		if key == nil || cert == "" {
			return NewArgumentError(fmt.Sprintf("dnsid: recorded events carry no key material or certificate for chain member %q", thumbprint), nil)
		}
		if i == len(resolution.Thumbprints)-1 {
			// The current key signs: bind it to the provider's kid.
			kid = currentKid
		}
		entries = append(entries, entityChainEntry{
			kid:         kid,
			key:         key,
			thumbprint:  thumbprint,
			certCompact: cert,
			issuedAt:    issuedAt,
		})
	}
	m.entityChainMu.Lock()
	defer m.entityChainMu.Unlock()
	if m.entityChain != nil {
		return NewArgumentError("dnsid: entity key chain is already established", nil)
	}
	m.entityChain = &entityKeyChainState{
		masterKid:        masterKid,
		masterKey:        masterKey,
		masterThumbprint: masterThumb,
		entries:          entries,
	}
	return nil
}

// recordedMasterKey returns the newest recorded master key for a governance
// identifier: from the latest ENTITY_KEY_RESET, else the latest ISSUANCE.
func recordedMasterKey(events []dnsidlog.LogEvent, governanceID string) (kid string, key jwk.Key, thumbprint string) {
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		if !strings.EqualFold(event.GovernanceID, governanceID) || event.MasterPublicKey == nil {
			continue
		}
		if event.Type == dnsidlog.LogEventEntityKeyReset || event.Type == dnsidlog.LogEventIssuance {
			return event.MasterKid, event.MasterPublicKey, event.MasterThumbprint
		}
	}
	return "", nil, ""
}

// recordedChainEntry locates one chain member's recorded key material,
// certificate, recording time, and kid. The newest recording wins.
func recordedChainEntry(events []dnsidlog.LogEvent, governanceID, thumbprint string) (key jwk.Key, cert string, issuedAt time.Time, kid string) {
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		if !strings.EqualFold(event.GovernanceID, governanceID) {
			continue
		}
		switch event.Type {
		case dnsidlog.LogEventEntityKeyRotation:
			if event.NewEntityThumbprint == thumbprint && event.NewEntityPublicKey != nil && event.SuccessionCertificate != "" {
				return event.NewEntityPublicKey, event.SuccessionCertificate, event.Timestamp, event.NewEntityKid
			}
		case dnsidlog.LogEventEntityKeyReset:
			if event.NewEntityThumbprint == thumbprint && event.NewEntityPublicKey != nil && event.MasterCertificate != "" {
				return event.NewEntityPublicKey, event.MasterCertificate, event.Timestamp, event.NewEntityKid
			}
		case dnsidlog.LogEventIssuance:
			if event.ChainRootThumbprint == thumbprint && event.InitialEntityThumbprint == thumbprint && event.InitialEntityPublicKey != nil && event.MasterCertificate != "" {
				return event.InitialEntityPublicKey, event.MasterCertificate, event.Timestamp, event.InitialEntityKid
			}
		}
	}
	return nil, "", time.Time{}, ""
}

// servedEntityKeyJWK clones a public key for ek publication, stamping its
// DNSid role and, when non-empty, its certificate.
func servedEntityKeyJWK(key jwk.Key, role, certCompact string) (jwk.Key, error) {
	public, err := key.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("dnsid: deriving public JWK: %w", err)
	}
	if err := public.Set(JWKParamDNSidRole, role); err != nil {
		return nil, fmt.Errorf("dnsid: setting %s: %w", JWKParamDNSidRole, err)
	}
	if certCompact != "" {
		if err := public.Set(JWKParamDNSidCert, certCompact); err != nil {
			return nil, fmt.Errorf("dnsid: setting %s: %w", JWKParamDNSidCert, err)
		}
	}
	return public, nil
}

// entityKeySetForPublication builds the ek JWK set draft 01 requires: the
// master key, every superseded key of the current chain, and the current
// record-signing key, each with its dnsid_role, and each signing key with its
// certificate in dnsid_cert.
func (m *IdentityManager) entityKeySetForPublication() (*JWKS, error) {
	chain, err := m.ensureEntityKeyChain()
	if err != nil {
		return nil, err
	}
	set := jwk.NewSet()
	masterKey, err := servedEntityKeyJWK(chain.masterKey, DNSidRoleMaster, "")
	if err != nil {
		return nil, err
	}
	if err := set.AddKey(masterKey); err != nil {
		return nil, fmt.Errorf("dnsid: adding master key: %w", err)
	}
	for i, entry := range chain.entries {
		role := DNSidRoleSuperseded
		if i == len(chain.entries)-1 {
			role = DNSidRoleCurrent
		}
		key, err := servedEntityKeyJWK(entry.key, role, entry.certCompact)
		if err != nil {
			return nil, err
		}
		if err := set.AddKey(key); err != nil {
			return nil, fmt.Errorf("dnsid: adding record-signing key: %w", err)
		}
	}
	return NewJWKS(set), nil
}
