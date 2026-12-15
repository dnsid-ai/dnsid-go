// Package jose implements the DNSid JOSE profile: creating and verifying
// DNSid JWTs and compact JWS objects signed with an agent's operational key.
//
// The main entry type is Profile. A Profile combines an identity resolver
// (usually a dnsid.IdentityManager), a local agent domain, and a
// dnsid.KeyProvider. The resolver is required for verification; the local
// domain and key provider are required for signing. Config bounds token
// lifetime and clock skew; its zero value applies the profile defaults.
//
// A typical round trip mints a JWT as the local agent and verifies a peer's
// token by resolving the issuer's DNSid identity record from DNS:
//
//	profile := jose.NewFromIdentityManagerKeyProvider(idm, jose.Config{})
//
//	token, err := profile.CreateJWT(jose.JWTOptions{Audience: "bob.example"})
//	// ... send token to bob.example ...
//
//	vd, claims, err := profile.VerifyJWT(ctx, token, jose.VerifyJWTOptions{ExpectedAudience: "bob.example"})
//	// At the receiving side, Bob must verify against its own expected audience.
//	// vd identifies the verified issuer domain; claims holds the parsed JWT.
//
// CreateJWS and VerifyJWS provide the same flow for compact JWS over
// arbitrary payloads.
//
// CreateDPoPProof and VerifyDPoPProof implement RFC 9449 separately from
// Profile. They use an explicit key and an embedded public JWK without DNS
// discovery. Select standalone, token endpoint or protected resource before
// processing the request. Never fall back to another purpose on failure.
// Use distinct targets or a signed discriminator for standalone and token
// endpoint proofs. Bind public-client refresh tokens to the original JKT and
// check that binding in AfterSignature before replay commitment.
//
// Proofs require HTTPS. The default size limit is 8 KiB (maximum 1 MiB).
// Verification accepts at most 1024 request fields totaling 2 MiB. Nonces
// are limited to 1024 bytes. Key providers must bound their signing time.
// Supply an overall context deadline across retries; otherwise each call
// gets a 30-second deadline.
//
// See https://docs.dnsid.ai for protocol guides and account setup.
package jose
