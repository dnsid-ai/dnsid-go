package dnsid

const c2spTLogBinding = "profile=1;tlog-checkpoint=https://c2sp.org/tlog-checkpoint@v1.0.0;tlog-tiles=https://c2sp.org/tlog-tiles@v0.1.0;tlog-proof=ab17a74116563005f908b9167e6421cc929a5c2b;tlog-policy=1896a5aea5559b3203d275d0206d872f59348cf5;tlog-witness=https://c2sp.org/tlog-witness@v1.0.0;tlog-cosignature=https://c2sp.org/tlog-cosignature@v1.0.1;tlog-mirror=d0fe789122c75b903bfc1680b0b8b8dc570f0db3;signed-note=https://c2sp.org/signed-note@v1.0.0;dnsid-method=d5a65d06f76eff4db81e50f8767a600d2ca7fc2a"

// SDKConformanceMetadata describes the exact protocol behavior and log-binding
// revisions implemented by this SDK release.
type SDKConformanceMetadata struct {
	PublishProfile       string            `json:"publishProfile"`
	VerificationProfiles map[string]string `json:"verificationProfiles"`
	SpecificationStatus  string            `json:"specificationStatus"`
	LogBindings          map[string]string `json:"logBindings"`
	KnownDeviations      []string          `json:"knownDeviations"`
}

// SDKConformance returns an immutable snapshot of this release's protocol
// conformance metadata. Callers may mutate the returned maps and slice without
// changing future snapshots.
func SDKConformance() SDKConformanceMetadata {
	return SDKConformanceMetadata{
		PublishProfile: DefaultPublishProfile,
		VerificationProfiles: map[string]string{
			identityRecordDraft01: identityRecordDraft01,
			identityRecordDNSid1:  identityRecordDraft01,
		},
		SpecificationStatus: "internet-draft",
		LogBindings: map[string]string{
			"c2sp-tlog": c2spTLogBinding,
		},
		KnownDeviations: []string{
			// The c2sp-tlog log method implements the core event set of the
			// previous base DNSid revision (its envelope is frozen): it cannot
			// record or serve ENTITY_KEY_ROTATION or ENTITY_KEY_RESET events,
			// the master-signed REVOCATION path, or the extended ISSUANCE
			// fields (master public key material and the chain-root master
			// certificate).
			"c2sp-tlog: entity-key events (ENTITY_KEY_ROTATION, ENTITY_KEY_RESET), master-signed REVOCATION, and extended ISSUANCE master-key fields are not carried; writes carrying them are rejected rather than silently reduced; a method revision covering them is planned",
			// Without recorded entity-key events, the bilateral binding
			// (interactive verification step 5) compares the ISSUANCE-recorded
			// entity key against the validated signing-key chain root or the
			// current record-signing key instead of the base specification's
			// master-key comparison.
			"c2sp-tlog: bilateral binding compares the ISSUANCE-recorded entity key to the validated chain root or current record-signing key; the master-key comparison applies only when events record master key material",
			// Record-signing keys that are no longer served at ek cannot have
			// their chain status established through c2sp-tlog, so sg
			// verification of such records fails closed.
			"c2sp-tlog: log-resolved record-signing keys are unsupported; sg verification under keys absent from the live ek endpoint fails closed",
		},
	}
}
