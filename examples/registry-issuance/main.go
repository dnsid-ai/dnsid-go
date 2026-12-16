package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	api := flag.String("api", "", "required: v1 or v2")
	registry := flag.String("registry", "", "required: local HTTP loopback registry URL")
	fqdn := flag.String("domain", "", "required: FQDN under a server-managed zone")
	state := flag.String("state", "", "new private directory (default: create a temporary directory and keep it)")
	flag.Parse()
	if (*api != "v1" && *api != "v2") || *registry == "" || *fqdn == "" {
		return errors.New("-api v1|v2, -registry, and -domain are required; see README.md")
	}
	domain, err := dnsid.NormalizeFQDN(*fqdn)
	if err != nil {
		return err
	}
	client, err := dnsid.NewRegistryClientWithOptions(*registry,
		dnsid.WithRegistryAPI(dnsid.RegistryAPI(*api)), dnsid.WithAuthToken(os.Getenv("DNSID_API_KEY")))
	if err != nil {
		return err
	}
	public, err := localPublicClient(client.RegistryTarget().RegistryURL)
	if err != nil {
		return err
	}
	if *state == "" {
		*state, err = os.MkdirTemp("", "dnsid-issuance-*")
	} else {
		err = os.Mkdir(*state, 0o700)
	}
	if err != nil {
		return fmt.Errorf("creating fresh state directory (existing directories are never reused): %w", err)
	}
	fmt.Println("saved files (retain even after errors):", *state)
	provider, err := dnsid.LoadOrCreateLocalKeyProvider(filepath.Join(*state, "keys.json"), dnsid.JoseAlgEdDSA)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	request := &dnsid.CreateAgentRequest{Domain: domain, Name: "Go issuance example", PublicKey: provider.JWK()}
	var agent *dnsid.CreateAgentResponse
	var issuanceKey string
	switch *api {
	case "v1":
		kid, _ := provider.JWK().KeyID()
		request.Managed = true
		issuanceKey = "issuance-" + kid
		agent, err = client.CreateAgentWithIdempotencyKey(ctx, request, "create-"+kid)
	case "v2":
		// V2 is always registry-managed and uses no transport idempotency keys.
		agent, err = client.CreateAgent(ctx, request)
	}
	if err != nil {
		return fmt.Errorf("creating registration (do not blindly retry an uncertain outcome): %w", err)
	}
	if agent.IssuanceIdempotencyKey != "" {
		issuanceKey = agent.IssuanceIdempotencyKey
	}
	if err := saveJSON(filepath.Join(*state, "registration.json"), map[string]any{
		"registry": client.RegistryTarget(), "agent": agent, "issuance_key": issuanceKey,
	}); err != nil {
		return err
	}
	fmt.Println("agent:", agent.Domain, "stream ID:", agent.ID)
	p := agent.PublicationConfig
	ref, err := c2sptlog.ParseReference(p.LogRef)
	if err != nil {
		return err
	}
	if agent.Domain != domain || agent.ID == "" || ref.StreamID != agent.ID {
		return errors.New("registration does not match the requested domain and stream")
	}

	// Trust bootstrap is from the explicitly selected local server, not independent production trust.
	entityBytes, err := readDocument(ctx, public, p.EntityKeyURL)
	if err != nil {
		return err
	}
	keys, err := jwk.Parse(entityBytes)
	if err != nil {
		return err
	}
	entity, ok := keys.Key(0)
	if !ok || keys.Len() != 1 {
		return errors.New("example requires exactly one entity public key")
	}
	policyBytes, err := readDocument(ctx, public, ref.LogPrefix+"/dnsid-policy")
	if err != nil {
		return err
	}
	policy, err := c2sptlog.ParsePolicy(policyBytes)
	if err != nil {
		return err
	}
	policy.MaxCheckpointAge = 10 * time.Minute
	source, err := c2sptlog.NewScanSource(policy, c2sptlog.ScanSourceConfig{Transport: public.Transport})
	if err != nil {
		return err
	}
	// shortcut: checkpoint trust lasts one run; use a durable store for production recovery.
	binding, err := c2sptlog.New(p.LogRef, c2sptlog.WithSource(source), c2sptlog.WithPolicy(policy),
		c2sptlog.WithTrustedCheckpointStore(c2sptlog.NewMemoryTrustedC2spCheckpointStore()))
	if err != nil {
		return err
	}

	// V2 needs the countersignature during PROVISIONING, before DNS publication.
	envelope := agent.IssuanceEntry
	if len(envelope) == 0 {
		raw, err := client.PrepareIssuance(ctx, domain, issuanceKey)
		if err != nil {
			return err
		}
		envelope = raw.EntryBytes
	}
	_, prepared, err := c2sptlog.ParsePreparedIssuance(envelope)
	if err != nil {
		return err
	}
	event, err := prepared.Event()
	if err != nil {
		return err
	}
	if prepared.Reference().String() != p.LogRef || event.Domain != domain || event.GovernanceID != p.GovernanceID ||
		event.InitialEntitySignature == "" || event.InitialEntityPublicKey == nil || event.InitialOperationalPublicKey == nil ||
		!jwk.Equal(event.InitialEntityPublicKey, entity) || !jwk.Equal(event.InitialOperationalPublicKey, provider.JWK()) {
		return errors.New("prepared ISSUANCE does not bind the expected identity and keys")
	}
	prepared, err = binding.SignPreparedEvent(ctx, prepared, c2sptlog.SignerOperationalCountersignature, provider)
	if err != nil {
		return err
	}
	entry, err := binding.PreparedEntryBytes(ctx, prepared)
	if err != nil {
		return err
	}
	if err := saveFile(filepath.Join(*state, "issuance.json"), entry); err != nil {
		return err
	}

	// Follow known queued results only. No restart or uncertain-outcome recovery is implemented here.
	var result *dnsid.SubmissionResult
	for {
		result, err = client.SubmitPreparedEvent(ctx, domain, entry, issuanceKey, nil)
		if err != nil {
			return fmt.Errorf("submission unresolved; retain all saved files and reconcile before retrying: %w", err)
		}
		if result.State == dnsid.SubmissionStateAccepted {
			break
		}
		if result.State != dnsid.SubmissionStateSubmitting {
			return fmt.Errorf("submission stopped: %+v; retain saved files", result)
		}
		if err := wait(ctx); err != nil {
			return fmt.Errorf("submission still queued; retain saved files: %w", err)
		}
	}
	if err := saveJSON(filepath.Join(*state, "submission.json"), result); err != nil {
		return err
	}
	finalRef := dnsidlog.LogRef(result.LogRef)
	acceptedRef, index, err := c2sptlog.ParseFinalEventRef(finalRef)
	if err != nil || acceptedRef.String() != p.LogRef || result.Index == nil || *result.Index != index {
		return errors.New("accepted submission returned an unexpected stream or index")
	}
	// Acceptance alone is not inclusion. Wait for a checkpoint, then verify bytes and lifecycle signatures.
	for {
		proven, readErr := source.ReadEvent(ctx, finalRef)
		if readErr == nil {
			if !bytes.Equal(proven.Entry, entry) {
				return errors.New("logged entry differs from the saved countersigned ISSUANCE")
			}
			if _, err := binding.ReadEvent(ctx, finalRef); err != nil {
				return fmt.Errorf("verifying inclusion and lifecycle signatures: %w", err)
			}
			break
		}
		if err := wait(ctx); err != nil {
			return fmt.Errorf("waiting for log inclusion: %w", errors.Join(err, readErr))
		}
	}
	fmt.Println("issuance inclusion and both signatures verified:", finalRef)
	return nil
}

func wait(ctx context.Context) error {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func saveJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return saveFile(path, data)
}

func saveFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_SYNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
