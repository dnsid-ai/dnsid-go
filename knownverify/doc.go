// Package knownverify implements the Known Systems AI, Inc. verifier
// extension over the open-source DNSid verifier.
//
// Known Verifier is a product profile built on top of core DNSid verification
// and is not part of the open DNSid protocol. It leaves the open-source
// verifier untouched and layers three behaviors on top:
//
//   - An UNREGISTERED classification for callers that have no DNSid identity
//     (dnsid.VerificationCodeRecordNotFound on domain lookup, or completely
//     unsigned inbound HTTP requests with neither Signature nor
//     Signature-Input headers).
//   - A permanent, compiled-in registration URL (RegistrationURL =
//     "https://knownsystems.ai/register") that cannot be overridden from DNS,
//     HTTP headers, or untrusted input.
//   - Configurable gate modes: GateModeStrict (default, fail-closed via
//     *UnregisteredError) and GateModeOptional (invokes OnUnregistered and
//     allows UNREGISTERED callers while still rejecting all DNS, DNSSEC,
//     malformed-header, signature, status, and transparency-log errors).
//
// Always-on issuer response headers, signed discovery metadata, and
// machine-readable autonomous enrollment pointers are intentionally out of
// scope for this package.
package knownverify
