// Package registrydemo contains the shared issuance flow for the local v1/v2 examples.
package registrydemo

import (
	"bytes"
	"context"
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

type Options struct {
	RegistryURL string
	Domain      string
	StateDir    string
}

func ParseFlags(registryURL, domain string) Options {
	var opts Options
	flag.StringVar(&opts.RegistryURL, "registry", registryURL, "local server base URL, without an API prefix")
	flag.StringVar(&opts.Domain, "domain", domain, "agent name under a zone the server manages")
	flag.StringVar(&opts.StateDir, "state", "", "private recovery directory (required; reuse to resume)")
	flag.Parse()
	return opts
}

type registrationState struct {
	Target dnsid.RegistryConfig
	Domain string
	Agent  *dnsid.CreateAgentResponse
}

// Run registers, countersigns ISSUANCE, submits it, and verifies its log inclusion.
// It does not enable application signing or claim that public DNS is verified.
func Run(ctx context.Context, client *dnsid.HTTPRegistryClient, opts Options) error {
	public, err := localPublicClient(client.RegistryTarget().RegistryURL)
	if err != nil {
		return err
	}
	if opts.StateDir == "" {
		return errors.New("-state is required; keep this directory to resume issuance")
	}
	if err := os.MkdirAll(opts.StateDir, 0o700); err != nil {
		return err
	}
	info, err := os.Stat(opts.StateDir)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("state directory must be private (chmod 700)")
	}
	domain, err := dnsid.NormalizeFQDN(opts.Domain)
	if err != nil {
		return err
	}
	provider, err := dnsid.LoadOrCreateLocalKeyProvider(filepath.Join(opts.StateDir, "keys.json"), dnsid.JoseAlgEdDSA)
	if err != nil {
		return err
	}
	saved := registrationState{Target: client.RegistryTarget(), Domain: domain}
	registrationPath := filepath.Join(opts.StateDir, "registration.json")
	if err := loadJSON(registrationPath, &saved); errors.Is(err, os.ErrNotExist) {
		if err := saveJSON(registrationPath, &saved); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if saved.Target != client.RegistryTarget() || saved.Domain != domain {
		return errors.New("saved registration belongs to a different API, URL, or domain; use its original command")
	}
	if saved.Agent == nil {
		kid, _ := provider.JWK().KeyID()
		creationKey := ""
		if client.API() == dnsid.RegistryAPIV1 {
			creationKey = "create-" + kid
		}
		saved.Agent, err = client.CreateAgentWithIdempotencyKey(ctx, &dnsid.CreateAgentRequest{
			Domain: domain, Name: "Go issuance example", PublicKey: provider.JWK(), Managed: true,
		}, creationKey)
		if err != nil {
			return fmt.Errorf("creating agent: %w", err)
		}
		if err := saveJSON(registrationPath, &saved); err != nil {
			return err
		}
	}
	agent := saved.Agent
	current, err := client.GetAgentStatus(ctx, agent.Domain)
	if err != nil {
		return err
	}
	if current.ID != agent.ID || current.PublicationConfig.LogRef != agent.PublicationConfig.LogRef {
		return errors.New("saved registration is no longer current; refusing to issue for a replacement")
	}
	fmt.Println("agent:", agent.Domain)
	fmt.Println("stream ID:", agent.ID)

	// Bootstrap trust from the explicitly selected local server, then retain it.
	p := agent.PublicationConfig
	entityBytes, err := cachedDocument(ctx, public, filepath.Join(opts.StateDir, "entity-jwks.json"), p.EntityKeyURL)
	if err != nil {
		return err
	}
	keys, err := jwk.Parse(entityBytes)
	if err != nil {
		return err
	}
	entity, ok := keys.Key(0)
	if !ok || keys.Len() != 1 {
		return errors.New("example requires one entity public key")
	}
	ref, err := c2sptlog.ParseReference(p.LogRef)
	if err != nil {
		return err
	}
	if ref.StreamID != agent.ID {
		return errors.New("registration's log reference names a different stream")
	}
	policyBytes, err := cachedDocument(ctx, public, filepath.Join(opts.StateDir, "dnsid-policy"), ref.LogPrefix+"/dnsid-policy")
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
	// shortcut: checkpoint trust lasts one process; use a durable store for protection across restarts.
	binding, err := c2sptlog.New(p.LogRef, c2sptlog.WithSource(source), c2sptlog.WithPolicy(policy),
		c2sptlog.WithTrustedCheckpointStore(c2sptlog.NewMemoryTrustedC2spCheckpointStore()))
	if err != nil {
		return err
	}

	store := issuanceStore{path: filepath.Join(opts.StateDir, "issuance.json")}
	state, err := store.LoadManagedIssuance(ctx, agent.Domain)
	if err != nil {
		return err
	}
	// There is no application signer in this example to activate.
	activation := c2sptlog.ManagedIssuanceActivationControllerFunc(func(context.Context, bool) error { return nil })
	if state == nil {
		kid, _ := provider.JWK().KeyID()
		state, err = c2sptlog.BeginManagedIssuance(ctx, c2sptlog.ManagedIssuanceOptions{
			Domain: agent.Domain, GovernanceID: p.GovernanceID, Client: binding,
			EntityPublicKey: entity, KeyProvider: provider, RegistryClient: client,
			IdempotencyKey: "issuance-" + kid, Store: store, ActivationControl: activation,
		})
	} else {
		state, err = c2sptlog.ResumeManagedIssuance(ctx, c2sptlog.ResumeManagedIssuanceOptions{
			Domain: agent.Domain, Client: binding, EntityPublicKey: entity, KeyProvider: provider,
			RegistryClient: client, Store: store, ActivationControl: activation,
		})
	}
	if err != nil {
		return fmt.Errorf("issuance (keep state and rerun to reconcile): %w", err)
	}
	for state.Submission == nil || state.Submission.State != dnsid.SubmissionStateAccepted {
		if err := wait(ctx); err != nil {
			return err
		}
		state, err = c2sptlog.ResumeManagedIssuance(ctx, c2sptlog.ResumeManagedIssuanceOptions{
			Domain: agent.Domain, Client: binding, EntityPublicKey: entity, KeyProvider: provider,
			RegistryClient: client, Store: store, ActivationControl: activation,
		})
		if err != nil {
			return err
		}
	}
	fmt.Println("issuance accepted:", state.Submission.LogRef)

	// A management acknowledgement is not an inclusion proof. Wait for a checkpoint.
	for {
		proven, readErr := source.ReadEvent(ctx, dnsidlog.LogRef(state.Submission.LogRef))
		if readErr == nil {
			if !bytes.Equal(proven.Entry, state.EntryBytes) {
				return errors.New("log entry differs from the saved countersigned ISSUANCE")
			}
			event, err := binding.ReadEvent(ctx, dnsidlog.LogRef(state.Submission.LogRef))
			if err != nil {
				return fmt.Errorf("verifying log inclusion and lifecycle signatures: %w", err)
			}
			if event.Type != dnsidlog.LogEventIssuance || event.Domain != agent.Domain {
				return errors.New("log returned a different issuance")
			}
			break
		}
		if err := wait(ctx); err != nil {
			return fmt.Errorf("waiting for log inclusion: %w", errors.Join(err, readErr))
		}
	}
	fmt.Println("issuance inclusion and both signatures verified")
	status, err := client.GetAgentStatus(ctx, agent.Domain)
	if err != nil {
		return err
	}
	if status.ID != agent.ID {
		return errors.New("registration changed while verifying issuance")
	}
	fmt.Println("registry state:", status.Status)
	fmt.Println("DNS published (registry report):", status.DNSPublished)
	fmt.Println("saved state:", opts.StateDir)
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
