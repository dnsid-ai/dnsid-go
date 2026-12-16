package dnsid

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Each management adapter owns its wire names and submission semantics.
type registryWire interface {
	creation(*CreateAgentRequest, string) (any, error)
	created([]byte) (*CreateAgentResponse, error)
	detail([]byte) (*AgentDetail, error)
	preparation(string) string
	headers(string) (map[string]string, error)
	events() string
	submissionError(error, string) (*SubmissionResult, error)
	submission([]byte, int, string) (*SubmissionResult, error)
	lifecycle(string, string, RegistryRevocationReason) (string, any, error)
	lifecycleResult([]byte, string) (*LifecycleResponse, error)
}

func (c *HTTPRegistryClient) adapter() registryWire {
	if c.api == RegistryAPIV2 {
		return registryV2{}
	}
	return registryV1{}
}

type registryV1 struct{}

func (registryV1) events() string                                                 { return "/tlog/events" }
func (registryV1) submissionError(err error, _ string) (*SubmissionResult, error) { return nil, err }

func (registryV1) creation(r *CreateAgentRequest, _ string) (any, error) { return r, nil }
func (registryV1) created(b []byte) (*CreateAgentResponse, error) {
	var r CreateAgentResponse
	err := json.Unmarshal(b, &r)
	return &r, err
}
func (registryV1) detail(b []byte) (*AgentDetail, error) {
	var r AgentDetail
	err := json.Unmarshal(b, &r)
	return &r, err
}
func (registryV1) preparation(kind string) string { return "/tlog/" + kind + "/prepare" }
func (registryV1) headers(key string) (map[string]string, error) {
	if err := validateRegistryIdempotencyKey(key); err != nil {
		return nil, err
	}
	return map[string]string{"Content-Type": "application/json", "Idempotency-Key": key}, nil
}
func (registryV1) submission(b []byte, _ int, hash string) (*SubmissionResult, error) {
	var r SubmissionResult
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, NewParseError("dnsid: parsing registry submission response", err)
	}
	switch r.State {
	case SubmissionStatePending, SubmissionStatePrepared, SubmissionStateSubmitting, SubmissionStateAccepted, SubmissionStateRejected, SubmissionStateIndeterminate:
	default:
		return nil, NewValidationError(fmt.Sprintf("dnsid: registry returned unknown submission state %q", r.State), nil)
	}
	if r.State == SubmissionStateAccepted && r.EntryHash != hash {
		return nil, NewValidationError(fmt.Sprintf("dnsid: registry accepted entry hash %q, want %q for exact submitted bytes", r.EntryHash, hash), nil)
	}
	return &r, nil
}
func (registryV1) lifecycle(action, id string, reason RegistryRevocationReason) (string, any, error) {
	switch action {
	case "revoke":
		if reason == RegistryRevocationReasonSuperseded {
			return "", nil, NewArgumentError("dnsid: v1 does not support the superseded revocation reason", nil)
		}
		return "", &RevokeAgentRequest{AgentID: id, Reason: reason}, nil
	case "retire":
		return "", &RetireAgentRequest{AgentID: id}, nil
	default:
		return "", nil, nil
	}
}
func (registryV1) lifecycleResult(b []byte, _ string) (*LifecycleResponse, error) {
	var result LifecycleResponse
	if len(b) > 0 {
		if err := json.Unmarshal(b, &result); err != nil {
			return nil, NewParseError("dnsid: parsing lifecycle response", err)
		}
	}
	return &result, nil
}

type registryV2 struct{}

func (registryV2) events() string { return "/events" }
func (registryV2) submissionError(err error, hash string) (*SubmissionResult, error) {
	r := &SubmissionResult{State: SubmissionStateIndeterminate, EntryHash: hash}
	var apiErr *RegistryAPIError
	if errors.As(err, &apiErr) {
		r.ErrorCode = apiErr.Code
	}
	return r, err
}

type v2Record struct {
	V  string `json:"v"`
	GI string `json:"gi"`
	KU string `json:"ku"`
	EK string `json:"ek"`
	LR string `json:"lr"`
	SU string `json:"su"`
	CU string `json:"cu"`
}
type v2Agent struct {
	FQDN       string                 `json:"fqdn"`
	Display    string                 `json:"fqdn_display"`
	Name       string                 `json:"display_name"`
	StreamID   string                 `json:"stream_id"`
	State      string                 `json:"state"`
	Transition time.Time              `json:"last_transition_at"`
	CreatedAt  time.Time              `json:"created_at"`
	Reason     string                 `json:"revocation_reason"`
	Record     v2Record               `json:"record"`
	DNS        string                 `json:"dns"`
	Head       *RegistryChainHead     `json:"chain_head"`
	Pending    []RegistryPendingEntry `json:"pending_entries"`
}

func (registryV2) creation(r *CreateAgentRequest, key string) (any, error) {
	if key != "" || r.GovernanceDomain != "" || r.RootDomain != "" || r.ZoneID != "" || r.Tier != "" || r.Environment != "" || r.Metadata != nil {
		return nil, &UnsupportedRegistry{API: RegistryAPIV2, Operation: "RegisterAgent", Detail: NewArgumentError("dnsid: v2 registration does not support selectors, metadata, or keyed creation replay", nil)}
	}
	if r.Domain == "" {
		return nil, NewArgumentError("dnsid: v2 registration requires a domain", nil)
	}
	if r.PublicKey == nil {
		return nil, NewArgumentError("dnsid: v2 registration requires an operational public key", nil)
	}
	if len(r.CapabilitiesURL) > 256 {
		return nil, NewArgumentError("dnsid: v2 capabilities_url exceeds 256 characters", nil)
	}
	return struct {
		FQDN string `json:"fqdn"`
		Name string `json:"display_name,omitempty"`
		Key  any    `json:"public_key"`
		CU   string `json:"capabilities_url,omitempty"`
	}{r.Domain, r.Name, r.PublicKey, r.CapabilitiesURL}, nil
}
func (a registryV2) created(b []byte) (*CreateAgentResponse, error) {
	d, err := a.detail(b)
	if d == nil {
		return nil, err
	}
	var prepared struct {
		IssuanceEntry []byte `json:"issuance_entry"`
	}
	if err == nil {
		err = json.Unmarshal(b, &prepared)
		if err == nil && len(prepared.IssuanceEntry) == 0 {
			err = NewValidationError("dnsid: v2 creation requires issuance_entry", nil)
		}
	}
	return &CreateAgentResponse{IssuanceEntry: prepared.IssuanceEntry, ID: d.ID, Domain: d.Domain, DomainDisplay: d.DomainDisplay, Name: d.Name, Status: d.Status, StatusURL: d.StatusURL, PublicationConfig: d.PublicationConfig}, err
}
func (registryV2) detail(b []byte) (*AgentDetail, error) {
	var a v2Agent
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	if a.StreamID == "" || a.FQDN == "" {
		return nil, NewValidationError("dnsid: v2 response has no fqdn or stream_id", nil)
	}
	if a.Head != nil {
		hash, err := hex.DecodeString(a.Head.EntryHash)
		if err != nil || len(hash) != 32 || a.Head.EntryHash != strings.ToLower(a.Head.EntryHash) {
			return nil, NewValidationError("dnsid: v2 chain_head requires a lowercase SHA-256 entry_hash", nil)
		}
	}
	p := a.Record
	d := &AgentDetail{ID: a.StreamID, Domain: a.FQDN, DomainDisplay: a.Display, Name: a.Name, Status: a.State, ServerStatus: a.State, Managed: "dnsid", DNSPublished: a.DNS == "published", StatusURL: p.SU, CreatedAt: a.CreatedAt, ChainHead: a.Head, PendingEntries: a.Pending, Raw: append(json.RawMessage(nil), b...), PublicationConfig: PublicationConfig{PublishProfile: p.V, GovernanceID: p.GI, KeyURL: p.KU, EntityKeyURL: p.EK, LogRef: p.LR, StatusURL: p.SU, CapabilitiesURL: p.CU}}
	status := &AgentStatus{State: AgentState(a.State), LastTransitionAt: a.Transition, RevocationReason: a.Reason}
	if err := status.Validate(); err != nil {
		return d, err
	}
	d.ProtocolStatus = status
	return d, nil
}
func (c *HTTPRegistryClient) listV2(ctx context.Context, path string) (*AgentListResponse, error) {
	wire, err := registryJSON[struct {
		Agents    []v2Agent `json:"agents"`
		NextToken string    `json:"next_token"`
	}](c, ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	result := &AgentListResponse{Agents: make([]AgentListItem, 0, len(wire.Agents)), NextCursor: wire.NextToken}
	for _, agent := range wire.Agents {
		result.Agents = append(result.Agents, AgentListItem{
			ID: agent.StreamID, Domain: agent.FQDN, DomainDisplay: agent.Display,
			Status: agent.State, CreatedAt: agent.CreatedAt,
		})
	}
	return result, nil
}

func (registryV2) preparation(kind string) string { return "/prepare/" + kind }
func (registryV2) headers(_ string) (map[string]string, error) {
	return map[string]string{"Content-Type": "application/json"}, nil
}
func (registryV2) submission(b []byte, status int, hash string) (*SubmissionResult, error) {
	var wire struct {
		State string  `json:"state"`
		Hash  string  `json:"entry_hash"`
		Index *uint64 `json:"index"`
		Ref   string  `json:"event_ref"`
		KeyID string  `json:"key_id"`
	}
	r := &SubmissionResult{State: SubmissionStateIndeterminate, EntryHash: hash}
	if json.Unmarshal(b, &wire) != nil || wire.Hash != hash {
		return r, nil
	}
	switch {
	case status == http.StatusOK && wire.State == "logged":
		if wire.Index != nil && wire.Ref != "" {
			r.State = SubmissionStateAccepted
			r.Index = wire.Index
			r.LogRef = wire.Ref
			r.KeyID = wire.KeyID
		}
	case status == http.StatusAccepted && wire.State == "queued":
		r.State = SubmissionStateSubmitting
	}
	return r, nil
}
func (registryV2) lifecycle(action, id string, reason RegistryRevocationReason) (string, any, error) {
	if id == "" {
		return "", nil, NewArgumentError("dnsid: saved stream ID is required", nil)
	}
	var body any
	if action == "revoke" {
		codes := map[RegistryRevocationReason]string{RegistryRevocationReasonOwnerRequest: "cessationOfOperation", RegistryRevocationReasonKeyCompromise: "keyCompromise", RegistryRevocationReasonPolicyViolation: "policyViolation", RegistryRevocationReasonSuperseded: "superseded"}
		body = struct {
			Reason string `json:"reason"`
		}{codes[reason]}
	}
	return "?" + url.Values{"stream_id": {id}}.Encode(), body, nil
}
func (a registryV2) lifecycleResult(b []byte, id string) (*LifecycleResponse, error) {
	d, err := a.detail(b)
	if err != nil {
		return nil, err
	}
	if d.ID != id {
		return nil, NewValidationError("dnsid: lifecycle response identifies another registration", nil)
	}
	return &LifecycleResponse{ID: d.ID, Status: d.ServerStatus}, nil
}

// observe applies the v2 status rules to saved bytes. Pending means the server
// has not taken them; indeterminate means a later entry or another registration
// has passed them, so only the saved stream's verified history can resolve them.
func (registryV2) observe(d *AgentDetail, savedRef, savedID string, seq uint64, hash string) *SubmissionResult {
	r := &SubmissionResult{State: SubmissionStateIndeterminate, EntryHash: hash}
	// The immutable stream is taken from the saved lr, never the current name's lr.
	if d == nil || d.ID != savedID || d.PublicationConfig.LogRef != savedRef {
		return r
	}
	for _, p := range d.PendingEntries {
		if p.EntryHash == hash {
			r.State = SubmissionStateSubmitting
			return r
		}
	}
	if h := d.ChainHead; h != nil && h.EntryHash == hash {
		r.State = SubmissionStateAccepted
		r.Index = &h.Index
		r.LogRef = h.LogRef
		return r
	}
	if h := d.ChainHead; h != nil && h.Sequence >= seq {
		return r
	}
	for _, p := range d.PendingEntries {
		if p.Sequence >= seq {
			return r
		}
	}
	r.State = SubmissionStatePending
	return r
}

// submitV2 reads the registration before sending, even the first time, since a
// crash can lose an applied answer. It sends only bytes the server has not taken.
func (c *HTTPRegistryClient) submitV2(ctx context.Context, fqdn string, entry []byte, hash string, search SubmissionSearch) (*SubmissionResult, error) {
	var saved struct {
		LR    string  `json:"lr"`
		Seq   *uint64 `json:"seq"`
		Type  string  `json:"type"`
		NewKU struct {
			Kid string `json:"kid"`
		} `json:"new_ku"`
	}
	if json.Unmarshal(entry, &saved) != nil || saved.LR == "" || saved.Seq == nil {
		return nil, NewArgumentError("dnsid: prepared event has no lr or seq", nil)
	}
	separator := strings.LastIndexByte(saved.LR, '#')
	if separator <= 0 || separator == len(saved.LR)-1 {
		return nil, NewArgumentError("dnsid: prepared event lr has no saved stream ID", nil)
	}
	savedID := saved.LR[separator+1:]
	accepted := func(result *SubmissionResult, fromStatus bool) *SubmissionResult {
		if result == nil || result.State != SubmissionStateAccepted || result.EntryHash != hash || result.Index == nil || result.LogRef != fmt.Sprintf("%s@%d", saved.LR, *result.Index) {
			return &SubmissionResult{State: SubmissionStateIndeterminate, EntryHash: hash, ErrorCode: "invalid_response"}
		}
		if saved.Type == "KEY_ROTATION" {
			if fromStatus {
				result.KeyID = saved.NewKU.Kid
			}
			if saved.NewKU.Kid == "" || result.KeyID != saved.NewKU.Kid {
				return &SubmissionResult{State: SubmissionStateIndeterminate, EntryHash: hash, ErrorCode: "invalid_response"}
			}
		}
		return result
	}
	a := registryV2{}
	d, err := c.GetAgentStatus(ctx, fqdn)
	var apiErr *RegistryAPIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && apiErr.Code == "not_found" {
		// Only a registration with nothing submitted is deleted, by a cancel.
		return &SubmissionResult{State: SubmissionStateRejected, EntryHash: hash, ErrorCode: "not_found"}, nil
	}
	if err != nil {
		return nil, err
	}
	r := a.observe(d, saved.LR, savedID, *saved.Seq, hash)
	if r.State == SubmissionStateAccepted {
		return accepted(r, true), nil
	}
	if r.State == SubmissionStatePending {
		headers, _ := a.headers("")
		response, _, status, err := c.doRequest(ctx, http.MethodPost, "/agent/"+url.PathEscape(fqdn)+a.events(), bytes.NewReader(entry), headers)
		if err == nil {
			result, err := a.submission(response, status, hash)
			if err == nil && result.State == SubmissionStateAccepted {
				result = accepted(result, false)
			}
			return result, err
		}
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnprocessableEntity || (apiErr.Code != "invalid_entry" && apiErr.Code != "preparation_mismatch" && apiErr.Code != "signature_invalid") {
			return a.submissionError(err, hash)
		}
		return &SubmissionResult{State: SubmissionStateRejected, EntryHash: hash, ErrorCode: apiErr.Code}, nil
	}
	if r.State != SubmissionStateIndeterminate || search == nil {
		return r, nil
	}
	found, err := search(ctx, bytes.Clone(entry))
	if err != nil {
		return r, &RegistryAPIError{API: c.api, Code: r.ErrorCode, Cause: err}
	}
	if found == nil {
		return r, nil
	}
	return accepted(found, true), nil
}
