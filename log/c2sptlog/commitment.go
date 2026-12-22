package c2sptlog

import (
	"context"
	"crypto/sha256"
	"encoding/base64"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// DeriveStreamID computes the proposed v1 stream commitment from a canonical
// ISSUANCE object. Only top-level sigs, stream_id and lr are excluded. This
// computes an identifier; it does not verify signatures or lifecycle fields.
func DeriveStreamID(issuance []byte) (string, error) {
	payload, err := payloadObjectFromEntry(issuance)
	if err != nil {
		return "", dnsid.NewParseError("dnsid: parsing c2sp-tlog issuance commitment", err)
	}
	return issuanceStreamID(payload)
}

// The caller owns payload and does not need its reference or signatures.
func issuanceStreamID(payload map[string]any) (string, error) {
	if payload["type"] != string(dnsidlog.LogEventIssuance) {
		return "", dnsid.NewValidationError("dnsid: stream commitment requires ISSUANCE", nil)
	}
	delete(payload, "sigs")
	delete(payload, "stream_id")
	delete(payload, "lr")
	canonical, err := canonicalJSON(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("dnsid-c2sp-stream-v1\x00"))
	_, _ = h.Write(canonical)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

// PrepareCommittedIssuance binds an unsigned ISSUANCE to its derived stream
// before either party signs. The returned client has no Source or Appender.
// Commitments are opt-in per operation: use ParseCommittedIssuance for
// countersigning, CheckCommittedAppend for admission and RebuildCommittedHistory
// for replay. Other Client methods retain their existing stream-ID rules.
func PrepareCommittedIssuance(scope, logPrefix string, event dnsidlog.LogEvent) (*Client, *PreparedEvent, error) {
	if event.Type != dnsidlog.LogEventIssuance || event.InitialEntitySignature != "" || event.InitialOperationalSignature != "" {
		return nil, nil, dnsid.NewArgumentError("dnsid: expected unsigned ISSUANCE", nil)
	}
	ref := Reference{Scope: scope, LogPrefix: logPrefix}
	payload, err := payloadFromEventWithChain(event, false, &ref, chainFieldsFromChain(event, Chain{}))
	if err != nil {
		return nil, nil, err
	}
	ref.StreamID, err = issuanceStreamID(payload)
	if err != nil {
		return nil, nil, err
	}
	if err := ref.Validate(); err != nil {
		return nil, nil, err
	}
	client, err := New(ref.String())
	if err != nil {
		return nil, nil, err
	}
	payload["stream_id"], payload["lr"] = ref.StreamID, ref.String()
	prepared, err := client.preparedFromEnvelope(payload)
	if err != nil {
		return nil, nil, err
	}
	return client, prepared, nil
}

func (c *Client) checkStreamCommitment(genesis []byte) error {
	id, err := DeriveStreamID(genesis)
	if err != nil {
		return err
	}
	if id != c.ref.StreamID {
		return dnsid.NewValidationError("dnsid: c2sp-tlog stream ID does not match ISSUANCE commitment", nil)
	}
	return nil
}

// ParseCommittedIssuance applies ParsePreparedIssuance and additionally checks
// the stream commitment before countersigning. The same trust checks apply.
func ParseCommittedIssuance(entry []byte) (*Client, *PreparedEvent, error) {
	client, prepared, err := ParsePreparedIssuance(entry)
	if err != nil {
		return nil, nil, err
	}
	if err := client.checkStreamCommitment(prepared.signedBytes); err != nil {
		return nil, nil, err
	}
	return client, prepared, nil
}

// CheckCommittedAppend applies CheckAppend and requires the stream's first
// entry to be an ISSUANCE whose commitment matches the client's stream ID.
func (c *Client) CheckCommittedAppend(ctx context.Context, history [][]byte, candidate []byte) (StreamHead, error) {
	head, err := c.CheckAppend(ctx, history, candidate)
	if err != nil {
		return StreamHead{}, err
	}
	genesis := candidate
	if len(history) != 0 {
		genesis = history[0]
	}
	if err := c.checkStreamCommitment(genesis); err != nil {
		return StreamHead{}, err
	}
	return head, nil
}

// RebuildCommittedHistory applies RebuildHistory and checks the first accepted
// event's original signed bytes, including extensions absent from LogEvent.
// Empty histories stay empty. Migration genesis is not supported.
func (c *Client) RebuildCommittedHistory(ctx context.Context, domain string) ([]dnsidlog.LogEvent, error) {
	accepted, events, err := c.rebuildVerifiedHistory(ctx, domain)
	if err != nil {
		return nil, err
	}
	if len(accepted) != 0 {
		if err := c.checkStreamCommitment(accepted[0].signed); err != nil {
			return nil, dnsid.NewVerificationError(dnsid.VerificationCodeInvalidEvidence, false, "dnsid: invalid c2sp-tlog stream commitment", err)
		}
	}
	return events, nil
}
