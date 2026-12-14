package dnsid

import (
	"context"
	"encoding/json"
	"net/url"
)

// RegistrationError retains recovery data after a creation attempt. Failure
// does not prove that no identity exists. Cause preserves registry errors.
// Persist RegistryURL and RegistryAPI with the request and known creation facts.
// An idempotency key provides replay only under the original registry contract.
type RegistrationError struct {
	Request        json.RawMessage
	IdempotencyKey string
	RegistryURL    string
	RegistryAPI    RegistryAPI
	Creation       *CreateAgentResponse
	Cause          error
}

func (e *RegistrationError) Error() string {
	return "dnsid: registration outcome requires recovery: " + e.Cause.Error()
}
func (e *RegistrationError) Unwrap() error { return e.Cause }

func validateRegistrationCreation(req *CreateAgentRequest, response *CreateAgentResponse) error {
	domain, err := NormalizeFQDN(response.Domain)
	if err != nil {
		return err
	}
	if response.ID == "" || domain != response.Domain || (req.Domain != "" && domain != req.Domain) || (req.RootDomain != "" && (domain == req.RootDomain || !isDomainOrSubdomain(domain, req.RootDomain))) {
		return NewValidationError("dnsid: registry returned mismatched registration identity", nil)
	}
	p := response.PublicationConfig
	if p.PublishProfile != DefaultPublishProfile || p.KeyURL == "" || p.EntityKeyURL == "" {
		return NewValidationError("dnsid: missing or unsupported publication configuration", nil)
	}
	gi, err := NormalizeDNSName(p.GovernanceID)
	if err != nil {
		return err
	}
	if gi != p.GovernanceID || (req.GovernanceDomain != "" && gi != req.GovernanceDomain) {
		return NewValidationError("dnsid: registry returned mismatched governance identifier", nil)
	}
	return (IdentityConfig{Domain: domain, GovernanceID: p.GovernanceID, PublishProfile: p.PublishProfile, KeyURL: p.KeyURL, EntityKeyURL: p.EntityKeyURL, LogRef: p.LogRef, StatusURL: p.StatusURL, CapabilitiesURL: p.CapabilitiesURL, MaxKeyAge: KeyAge(p.MaxKeyAge)}).Validate()
}

// RegisterAgent creates an identity and reads publication authority from
// management detail. The optional key is transport metadata for the original
// registry; RegistryAPIV2 requires it empty and permits anonymous loopback use.
// Creation facts survive a failed detail read in RegistrationError.
func (c *HTTPRegistryClient) RegisterAgent(ctx context.Context, input *AgentRegistrationInput, idempotencyKey string) (*AgentRegistration, error) {
	if input == nil {
		return nil, NewArgumentError("dnsid: registration input is required", nil)
	}
	u, _ := url.Parse(c.baseURL)
	if c.token == "" && (c.api != RegistryAPIV2 || u == nil || !isLoopbackHost(u.Hostname())) {
		return nil, NewArgumentError("dnsid: registration requires an organization credential", nil)
	}
	req := &CreateAgentRequest{Domain: input.Domain, GovernanceDomain: input.GovernanceDomain, RootDomain: input.RootDomain, Name: input.Name, Metadata: input.Metadata, PublicKey: input.PublicKeyJWK, Environment: input.Environment, Managed: input.Managed, ZoneID: input.ZoneID, Tier: input.Tier, CapabilitiesURL: input.CapabilitiesURL}
	var request json.RawMessage
	creation, err := c.createAgent(ctx, req, idempotencyKey, &request)
	if err != nil {
		return nil, err
	}
	registration, err := c.GetRegistration(ctx, creation.Domain)
	if err == nil && (registration.ID != creation.ID || registration.Domain != creation.Domain || (c.api == RegistryAPIV2 && registration.PublicationConfig.LogRef != creation.PublicationConfig.LogRef)) {
		err = NewValidationError("dnsid: registration detail identifies another agent", nil)
	}
	if err != nil {
		return nil, &RegistrationError{Request: request, IdempotencyKey: idempotencyKey, Creation: creation, RegistryURL: c.baseURL, RegistryAPI: c.api, Cause: err}
	}
	registration.PublicationConfig = creation.PublicationConfig
	registration.OIDCIssuerURL = creation.OIDCIssuerURL
	registration.IssuanceEntry = creation.IssuanceEntry
	registration.IssuanceIdempotencyKey = creation.IssuanceIdempotencyKey
	return registration, nil
}
