package c2sptlog

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	formatlog "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"
)

type confirmationStatus struct{ detail *dnsid.AgentDetail }

func (s confirmationStatus) GetAgentStatus(context.Context, string) (*dnsid.AgentDetail, error) {
	return s.detail, nil
}

func confirmationFixture(t *testing.T) (*ManagedSubmissionConfirmation, []byte, map[string][]byte) {
	t.Helper()
	const domain = "agent.example.com"
	const lr = "c2sp-tlog:testnet:https://dnsid-ledger:8080/log#instance_AAAAAAAAAAAAAAAAAAAAAA"
	ctx := context.Background()
	writer, err := New(lr)
	if err != nil {
		t.Fatal(err)
	}
	entity, operational := dnsid.GenerateEd25519KeyProvider(), dnsid.GenerateES256KeyProvider()
	prepared, err := writer.PrepareEvent(dnsidlog.LogEvent{Type: dnsidlog.LogEventIssuance, Domain: domain, GovernanceID: "example.com", Timestamp: time.Now().UTC().Add(-time.Minute).Truncate(time.Second), InitialEntityPublicKey: entity.JWK(), InitialOperationalPublicKey: operational.JWK()})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err = writer.SignPreparedEvent(ctx, prepared, SignerEntity, entity)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err = writer.SignPreparedEvent(ctx, prepared, SignerOperationalCountersignature, operational)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := writer.PreparedEntryBytes(ctx, prepared)
	if err != nil {
		t.Fatal(err)
	}
	head, err := writer.CheckAppend(ctx, nil, entry)
	if err != nil {
		t.Fatal(err)
	}
	writer.source = rotationSource{memorySource{complete: true, entries: []ProvenEntry{{Index: 0, Entry: entry}}}}
	writer.policy.skipProofVerify = true // Only the fixture writer; confirmation verifies real proofs below.
	retirement, err := writer.PrepareEventWithChain(dnsidlog.LogEvent{Type: dnsidlog.LogEventRetirement, Domain: domain, Timestamp: time.Now().UTC().Add(-time.Second).Truncate(time.Second)}, Chain{Sequence: 1, PreviousEventID: head.EventID, PreviousStateHash: head.State.Hash()})
	if err != nil {
		t.Fatal(err)
	}
	retirement, err = writer.SignPreparedEvent(ctx, retirement, SignerEntity, entity)
	if err != nil {
		t.Fatal(err)
	}
	later, err := writer.PreparedEntryBytes(ctx, retirement)
	if err != nil {
		t.Fatal(err)
	}
	policy, resources := scanFixture(t, [][]byte{entry, later})
	policy.CheckpointTime = func(*formatlog.Checkpoint, *note.Note) (time.Time, error) { return time.Now(), nil }
	source, err := NewScanSource(policy, ScanSourceConfig{Transport: scanHTTPClient(resources).Transport})
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(lr, WithPolicy(policy), WithSource(source), WithTrustedCheckpointStore(NewMemoryTrustedC2spCheckpointStore()))
	if err != nil {
		t.Fatal(err)
	}
	return &ManagedSubmissionConfirmation{Client: client, Registry: confirmationStatus{&dnsid.AgentDetail{Domain: domain, PublicationConfig: dnsid.PublicationConfig{LogRef: lr}, ChainHead: &dnsid.RegistryChainHead{Type: "RETIREMENT", EventID: EventID(retirement.SignedBytes()), Index: 1, LogRef: string(writer.ref.FinalEventRef(1))}}}, PollInterval: time.Millisecond, Timeout: time.Second}, entry, resources
}

func TestManagedSubmissionConfirmation_ProvesExactBytesAfterHeadAdvancement(t *testing.T) {
	confirmation, entry, _ := confirmationFixture(t)
	result, err := confirmation.WaitForPreparedEvent(context.Background(), "agent.example.com", entry)
	if err != nil || result == nil || result.State != dnsid.SubmissionStateAccepted || result.Index == nil || *result.Index != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	// The name can now identify another instance; confirmation stays on the old stream.
	confirmation.Registry = confirmationStatus{&dnsid.AgentDetail{Domain: "agent.example.com", PublicationConfig: dnsid.PublicationConfig{LogRef: "replacement"}}}
	if _, err := confirmation.WaitForPreparedEvent(context.Background(), "agent.example.com", entry); err != nil {
		t.Fatal(err)
	}
}

func TestManagedSubmissionConfirmation_RejectsInvalidProof(t *testing.T) {
	confirmation, entry, resources := confirmationFixture(t)
	resources["/log/checkpoint"][0] ^= 1
	if _, err := confirmation.WaitForPreparedEvent(context.Background(), "agent.example.com", entry); err == nil {
		t.Fatal("accepted an invalid checkpoint")
	}
}

func TestManagedSubmissionConfirmation_RequiresExactBytesAndDeadline(t *testing.T) {
	confirmation, entry, resources := confirmationFixture(t)
	entriesFetched, checkpointsFetched := 0, 0
	transport := scanHTTPClient(resources).Transport
	confirmation.Client.source.(*ScanSource).fetcher = &httpBoundedResourceFetcher{client: &http.Client{Transport: scanRoundTripper(func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/tile/entries/") {
			entriesFetched++
		}
		if strings.HasSuffix(req.URL.Path, "/checkpoint") {
			checkpointsFetched++
		}
		return transport.RoundTrip(req)
	})}}
	prepared, err := confirmation.Client.ParsePreparedEvent(entry)
	if err != nil {
		t.Fatal(err)
	}
	op := prepared.envelope["sigs"].(map[string]any)["op"].(map[string]any)
	signature, err := base64.RawURLEncoding.DecodeString(op["sig"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// ECDSA (r, n-s) is another valid signature of the identical payload.
	s := new(big.Int).SetBytes(signature[32:])
	s.Sub(elliptic.P256().Params().N, s).FillBytes(signature[32:])
	op["sig"] = base64.RawURLEncoding.EncodeToString(signature)
	different, err := confirmation.Client.PreparedEntryBytes(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	original, err := confirmation.Client.ParsePreparedEvent(entry)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(entry, different) || EventID(original.SignedBytes()) != EventID(prepared.SignedBytes()) {
		t.Fatal("fixture did not preserve logical identity with different bytes")
	}
	confirmation.Timeout = 100 * time.Millisecond
	if _, err := confirmation.WaitForPreparedEvent(context.Background(), "agent.example.com", different); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("accepted different valid signatures or failed before polling: %v", err)
	}
	if entriesFetched != 1 || checkpointsFetched < 2 {
		t.Fatalf("entry bundles=%d checkpoints=%d", entriesFetched, checkpointsFetched)
	}
	confirmation.Timeout = 0
	if err := validateManagedConfirmation(context.Background(), nil, confirmation, true); err == nil {
		t.Fatal("accepted unbounded polling")
	}
	confirmation.Client.policy.skipProofVerify = true
	if err := validateManagedConfirmation(context.Background(), nil, confirmation, true); err == nil {
		t.Fatal("accepted disabled proof verification")
	}
}

func TestManagedSubmissionConfirmation_PendingTimeoutKeepsPollingState(t *testing.T) {
	confirmation, entry, _ := confirmationFixture(t)
	confirmation.Registry = confirmationStatus{&dnsid.AgentDetail{Domain: "agent.example.com", PublicationConfig: dnsid.PublicationConfig{LogRef: confirmation.Client.ref.String()}}}
	confirmation.Client.source = rotationSource{memorySource{}}
	confirmation.Timeout = 5 * time.Millisecond
	_, err := submitOrConfirmManagedEvent(context.Background(), nil, confirmation, "agent.example.com", entry, "key", &dnsid.SubmissionResult{State: dnsid.SubmissionStateSubmitting}, func(*dnsid.SubmissionResult) error { return nil })
	state, transient, retry := managedSubmissionFailure(err)
	if !errors.Is(err, context.DeadlineExceeded) || state != dnsid.SubmissionStateSubmitting || !transient || retry {
		t.Fatalf("state=%s transient=%v retry=%v err=%v", state, transient, retry, err)
	}
}
