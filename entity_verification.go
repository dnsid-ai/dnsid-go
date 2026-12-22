package dnsid

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dnsid-ai/dnsid-go/internal/httputil"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// issuanceChainRootFor returns the ISSUANCE-recorded chain-root thumbprint for
// a governance identifier: the seed for replaying the entity-key events when
// no ENTITY_KEY_RESET is recorded. The newest matching ISSUANCE wins; an
// ISSUANCE recorded before the chain-root extension falls back to its initial
// entity key, which is that identity's chain root.
func issuanceChainRootFor(events []dnsidlog.LogEvent, governanceID string) string {
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		if event.Type != dnsidlog.LogEventIssuance || !strings.EqualFold(event.GovernanceID, governanceID) {
			continue
		}
		if event.ChainRootThumbprint != "" {
			return event.ChainRootThumbprint
		}
		return event.InitialEntityThumbprint
	}
	return ""
}

// verifiedRecordSignature is the outcome of draft 01 sg verification: the
// signing key, the validated chain root, the entity key set that verified it,
// and the signing key's chain status.
type verifiedRecordSignature struct {
	// served is the parsed ek key set the signature verified against; nil when
	// the key was resolved from the lifecycle log.
	served *servedEntityKeys
	// set and tlsCert are the ek JWK set and its TLS certificate (refreshed
	// when verification refetched the endpoint).
	set     jwk.Set
	tlsCert *tls.Certificate

	signingKey           jwk.Key
	signingKeyThumbprint string
	chainRootThumbprint  string
	chainStatus          EntityKeyChainStatus
	// resetReason and resetTime describe the ENTITY_KEY_RESET that replaced
	// the signing key's chain, for replaced-chain results.
	resetReason string
	resetTime   time.Time
	// fromLog reports that the key was resolved from the lifecycle log rather
	// than the live endpoint.
	fromLog bool
}

// entityKeyCertResolverFor returns a resolver that reads record-signing-key
// certificates from the lifecycle log's recorded entity-key events, or nil
// when the bound log method does not provide entity-key events.
func (m *IdentityManager) entityKeyCertResolverFor(ctx context.Context, rec *TXTRecord) entityKeyCertResolver {
	reader, err := m.logReaderFor(rec.LogRef)
	if err != nil {
		return nil
	}
	provider, ok := reader.(dnsidlog.EntityKeyEventProvider)
	if !ok {
		return nil
	}
	return func(key *servedEntityKey) (string, error) {
		events, err := provider.EntityKeyEvents(ctx, rec.GovernanceID)
		if err != nil {
			return "", err
		}
		if cert := recordedCertificateFor(events, key.thumbprint); cert != "" {
			return cert, nil
		}
		return "", fmt.Errorf("dnsid: no certificate recorded for key thumbprint %q", key.thumbprint)
	}
}

// recordedCertificateFor returns the certificate recorded for a key: the
// succession certificate of the ENTITY_KEY_ROTATION that introduced it, or
// the master certificate of the ENTITY_KEY_RESET or ISSUANCE that recorded it
// as a chain root. The newest recording wins.
func recordedCertificateFor(events []dnsidlog.LogEvent, thumbprint string) string {
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		switch event.Type {
		case dnsidlog.LogEventEntityKeyRotation:
			if event.NewEntityThumbprint == thumbprint && event.SuccessionCertificate != "" {
				return event.SuccessionCertificate
			}
		case dnsidlog.LogEventEntityKeyReset:
			if event.NewEntityThumbprint == thumbprint && event.MasterCertificate != "" {
				return event.MasterCertificate
			}
		case dnsidlog.LogEventIssuance:
			if event.ChainRootThumbprint == thumbprint && event.MasterCertificate != "" {
				return event.MasterCertificate
			}
		}
	}
	return ""
}

// verifyRecordSignatureChain performs the draft 01 sg verification procedure
// against the fetched ek key set, with the specified fallbacks: a signing-key
// thumbprint that matches no served key triggers one cache-bypassing refetch
// of the ek endpoint, then resolution from the lifecycle log; a log-resolved
// key's chain status must be established from the recorded entity-key events
// or verification fails.
func (m *IdentityManager) verifyRecordSignatureChain(ctx context.Context, rec *TXTRecord, set jwk.Set, tlsCert *tls.Certificate) (*verifiedRecordSignature, error) {
	resolver := m.entityKeyCertResolverFor(ctx, rec)
	result, err := servedRecordSignatureResult(rec, set, tlsCert, resolver)
	if err == nil {
		return result, nil
	}
	if !errors.Is(err, errSigningKeyNotServed) {
		return nil, err
	}
	// The thumbprint matched no served key: refetch the JWKS bypassing caches.
	freshSet, freshCert, fetchErr := m.fetchJWKS(httputil.WithRevalidation(ctx), rec.EntityKeyURI, rec.GovernanceID, true)
	if fetchErr == nil {
		result, err = servedRecordSignatureResult(rec, freshSet, freshCert, resolver)
		if err == nil {
			return result, nil
		}
		if !errors.Is(err, errSigningKeyNotServed) {
			return nil, err
		}
		set, tlsCert = freshSet, freshCert
	}
	// Still unserved: resolve the key from the lifecycle log.
	return m.verifyRecordSignatureFromLog(ctx, rec, set, tlsCert)
}

func servedRecordSignatureResult(rec *TXTRecord, set jwk.Set, tlsCert *tls.Certificate, resolver entityKeyCertResolver) (*verifiedRecordSignature, error) {
	signer, root, err := verifiedRecordSigningKey(rec, set, resolver)
	if err != nil {
		return nil, err
	}
	status := EntityKeyStatusCurrent
	if signer.role == DNSidRoleSuperseded {
		// The record is stale: it verified under a key the entity has rotated
		// away from. Acceptance is an application decision.
		status = EntityKeyStatusSuperseded
	}
	served, _ := parseServedEntityKeys(set)
	return &verifiedRecordSignature{
		served:               served,
		set:                  set,
		tlsCert:              tlsCert,
		signingKey:           signer.key,
		signingKeyThumbprint: signer.thumbprint,
		chainRootThumbprint:  root.thumbprint,
		chainStatus:          status,
	}, nil
}

// verifyRecordSignatureFromLog resolves the sg signing key from the lifecycle
// log's recorded entity-key events (historical verification), verifies the
// signature under the recorded key material, and establishes the key's chain
// status from the recorded events. It fails closed when the bound log method
// does not provide entity-key events or the chain status cannot be
// established.
func (m *IdentityManager) verifyRecordSignatureFromLog(ctx context.Context, rec *TXTRecord, set jwk.Set, tlsCert *tls.Certificate) (*verifiedRecordSignature, error) {
	parsed, err := parseRecordSignatureValue(rec.Signature)
	if err != nil {
		return nil, ownerSignatureError(ErrOwnerSignatureMalformed)
	}
	reader, err := m.logReaderFor(rec.LogRef)
	if err != nil {
		return nil, ownerSignatureError(ErrOwnerSignatureNoMatchingKey)
	}
	provider, ok := reader.(dnsidlog.EntityKeyEventProvider)
	if !ok {
		// The log method cannot establish chain status for log-resolved keys:
		// fail closed.
		return nil, ownerSignatureError(ErrOwnerSignatureNoMatchingKey)
	}
	events, err := provider.EntityKeyEvents(ctx, rec.GovernanceID)
	if err != nil {
		return nil, logVerificationError(err)
	}
	key, rootThumb := recordedEntityKeyMaterial(events, parsed.thumbprint)
	if key == nil || rootThumb == "" {
		return nil, ownerSignatureError(ErrOwnerSignatureNoMatchingKey)
	}
	if err := verifyParsedRecordSignature(rec, parsed, key, rootThumb); err != nil {
		return nil, err
	}
	resolution, err := dnsidlog.ResolveEntityKeyChain(events, rec.GovernanceID, issuanceChainRootFor(events, rec.GovernanceID))
	if err != nil {
		return nil, entityKeyResolutionError(err)
	}
	status, replaced := resolution.Status(parsed.thumbprint)
	result := &verifiedRecordSignature{
		set:                  set,
		tlsCert:              tlsCert,
		signingKey:           key,
		signingKeyThumbprint: parsed.thumbprint,
		chainRootThumbprint:  rootThumb,
		chainStatus:          status,
		fromLog:              true,
	}
	// The log fallback is reached only after the served ek set parsed: keep it
	// so Key Role Separation and the served-master binding checks still apply.
	if served, parseErr := parseServedEntityKeys(set); parseErr == nil {
		result.served = served
		if served.master.thumbprint == parsed.thumbprint {
			// The master key must not equal any record-signing key.
			return nil, ownerSignatureError(ErrOwnerSignatureChainInvalid)
		}
	}
	switch status {
	case EntityKeyStatusCurrent, EntityKeyStatusSuperseded:
		return result, nil
	case EntityKeyStatusReplaced:
		// Verification under a replaced chain is reported as such, with the
		// reset's reason code and timestamp. After a keyCompromise (or
		// unrecognized-reason) reset the record is rejected by default.
		result.resetReason = replaced.ResetReason
		result.resetTime = replaced.ResetTime
		if replaced.ResetReason != dnsidlog.EntityKeyResetReasonSuperseded {
			return nil, NewVerificationError(VerificationCodeSignatureInvalid, false,
				fmt.Sprintf("dnsid: record signed under a chain replaced for reason %q at %s", replaced.ResetReason, replaced.ResetTime.UTC().Format(time.RFC3339)),
				ErrOwnerSignatureChainInvalid)
		}
		return result, nil
	default:
		// The chain status cannot be established: fail closed.
		return nil, ownerSignatureError(ErrOwnerSignatureNoMatchingKey)
	}
}

// recordedEntityKeyMaterial locates a record-signing key and its chain root
// in the recorded entity-key events: the ENTITY_KEY_ROTATION or
// ENTITY_KEY_RESET that introduced the key, or the ISSUANCE that recorded it
// as a chain root. The newest recording wins.
func recordedEntityKeyMaterial(events []dnsidlog.LogEvent, thumbprint string) (jwk.Key, string) {
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		switch event.Type {
		case dnsidlog.LogEventEntityKeyRotation:
			if event.NewEntityThumbprint == thumbprint && event.NewEntityPublicKey != nil && event.ChainRootThumbprint != "" {
				return event.NewEntityPublicKey, event.ChainRootThumbprint
			}
		case dnsidlog.LogEventEntityKeyReset:
			if event.NewEntityThumbprint == thumbprint && event.NewEntityPublicKey != nil {
				// A reset's new key is its chain's root.
				return event.NewEntityPublicKey, event.NewEntityThumbprint
			}
		case dnsidlog.LogEventIssuance:
			if event.InitialEntityThumbprint == thumbprint && event.InitialEntityPublicKey != nil {
				root := event.ChainRootThumbprint
				if root == "" {
					root = event.InitialEntityThumbprint
				}
				return event.InitialEntityPublicKey, root
			}
		}
	}
	return nil, ""
}

// entityKeyResolutionError surfaces a chain-resolution failure with its
// entity-key verification code (ENTITY_KEY_FORK, ENTITY_KEY_INCONSISTENT)
// preserved instead of the generic log-error code.
func entityKeyResolutionError(err error) error {
	var coded *dnsidlog.VerificationError
	if errors.As(err, &coded) {
		switch coded.Code() {
		case dnsidlog.VerificationCodeEntityKeyFork:
			return NewVerificationError(VerificationCodeEntityKeyFork, false, coded.Message(), err)
		case dnsidlog.VerificationCodeEntityKeyInconsistent:
			return NewVerificationError(VerificationCodeEntityKeyInconsistent, false, coded.Message(), err)
		}
	}
	return logVerificationError(err)
}

// checkServedChainConsistency applies the chain-consistency and fork checks
// that run whenever the lifecycle log is consulted: the recorded entity-key
// events must replay to a single linear chain whose root and current key are
// consistent with what the ek endpoint served during verification.
func (v *VerifiedDomain) checkServedChainConsistency(events []dnsidlog.LogEvent, governanceID string) error {
	resolution, err := dnsidlog.ResolveEntityKeyChain(events, governanceID, issuanceChainRootFor(events, governanceID))
	if err != nil {
		return entityKeyResolutionError(err)
	}
	if resolution.Root == "" {
		// Nothing recorded to cross-check: the log carries neither an ISSUANCE
		// chain root nor entity-key events for this governance identifier.
		return nil
	}
	// Every signing key served at ek must be a member of the recorded current
	// chain: a served key with no recorded authorization is a divergence and a
	// compromise indicator. (The log may be ahead of the endpoint mid-rotation,
	// never behind it: events are recorded before the JWKS changes.)
	if v.recordSigningKeySet != nil {
		if served, parseErr := parseServedEntityKeys(v.recordSigningKeySet.Raw()); parseErr == nil {
			for _, key := range served.signingKeys() {
				if status, _ := resolution.Status(key.thumbprint); status == EntityKeyStatusUnknown {
					return NewVerificationError(VerificationCodeEntityKeyFork, false,
						"dnsid: served signing-key chain diverges from the recorded entity-key events", nil)
				}
			}
		}
	}
	if v.entityKeyFromLog {
		// The log-resolved signing key was already classified against this
		// resolution, and its chain root may legitimately predate a reset.
		return nil
	}
	if v.chainRootThumbprint != resolution.Root {
		return NewVerificationError(VerificationCodeEntityKeyFork, false,
			"dnsid: served signing-key chain root does not match the recorded entity-key events", nil)
	}
	status, _ := resolution.Status(v.signingKeyThumbprint)
	if status == EntityKeyStatusUnknown || status == EntityKeyStatusReplaced {
		return NewVerificationError(VerificationCodeEntityKeyInconsistent, false,
			"dnsid: served record-signing key is inconsistent with the recorded entity-key events", nil)
	}
	return nil
}
