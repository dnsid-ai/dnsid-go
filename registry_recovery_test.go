package dnsid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRegistryAPIV2_UnresolvedResponses(t *testing.T) {
	entry := []byte(`{"lr":"c2sp-tlog:testnet:https://log.example#saved","seq":0,"type":"ISSUANCE"}`)
	sum := sha256.Sum256(entry)
	hash := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		name      string
		preflight bool
		status    int
		body      string
		want      SubmissionState
		wantError bool
	}{
		{"confirmed cancellation", true, 404, `{"error":"not_found"}`, SubmissionStateRejected, false},
		{"proxy 404", true, 404, `<html>not found</html>`, SubmissionStateIndeterminate, true},
		{"unrelated 404", true, 404, `{"error":"route_not_found"}`, SubmissionStateIndeterminate, true},
		{"busy status", true, 503, `{"error":"busy"}`, SubmissionStateIndeterminate, true},
		{"malformed status", true, 200, `{`, SubmissionStateIndeterminate, true},
		{"missing status bindings", true, 200, `{}`, SubmissionStateIndeterminate, true},
		{"busy submission", false, 503, `{"error":"busy"}`, SubmissionStateIndeterminate, true},
		{"server failure", false, 500, `{"error":"internal"}`, SubmissionStateIndeterminate, true},
		{"proxy submission", false, 404, `<html>not found</html>`, SubmissionStateIndeterminate, true},
		{"invalid bytes", false, 422, `{"error":"invalid_entry"}`, SubmissionStateRejected, false},
		{"unrelated 422", false, 422, `{"error":"other"}`, SubmissionStateIndeterminate, true},
		{"invalid acknowledgment", false, 202, `{`, SubmissionStateIndeterminate, false},
		{"wrong hash", false, 202, `{"state":"queued","entry_hash":"wrong"}`, SubmissionStateIndeterminate, false},
		{"unknown state", false, 202, `{"state":"unknown","entry_hash":"` + hash + `"}`, SubmissionStateIndeterminate, false},
		{"missing final index", false, 200, `{"state":"logged","entry_hash":"` + hash + `","event_ref":"c2sp-tlog:testnet:https://log.example#saved@0"}`, SubmissionStateIndeterminate, false},
		{"wrong final stream", false, 200, `{"state":"logged","entry_hash":"` + hash + `","index":0,"event_ref":"c2sp-tlog:testnet:https://log.example#other@0"}`, SubmissionStateIndeterminate, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gets, posts, searches := 0, 0, 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Idempotency-Key") != "" {
					t.Error("v2 sent idempotency key")
				}
				if r.Method == http.MethodGet {
					gets++
					if !tc.preflight {
						a := registryV2TestAgent()
						a.StreamID = "saved"
						a.Record.LR = "c2sp-tlog:testnet:https://log.example#saved"
						json.NewEncoder(w).Encode(a)
						return
					}
				} else {
					posts++
					data, _ := io.ReadAll(r.Body)
					if !bytes.Equal(data, entry) {
						t.Error("submission bytes changed")
					}
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			api, err := NewRegistryClientWithOptions(srv.URL, WithRegistryAPI(RegistryAPIV2))
			if err != nil {
				t.Fatal(err)
			}
			result, err := api.SubmitPreparedEvent(context.Background(), "agent.example.test", entry, "saved-key", func(context.Context, []byte) (*SubmissionResult, error) { searches++; return nil, nil })
			if (err != nil) != tc.wantError {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if result != nil && result.State != tc.want {
				t.Fatalf("result=%+v want=%s", result, tc.want)
			}
			if result == nil && err == nil {
				t.Fatal("no result or error")
			}
			if err != nil {
				var apiErr *RegistryAPIError
				if errors.As(err, &apiErr) && apiErr.SubmissionState() == SubmissionStateRejected {
					t.Fatalf("unresolved error became rejection: %v", err)
				}
			}
			wantPosts := 1
			if tc.preflight {
				wantPosts = 0
			}
			if posts != wantPosts || gets != 1 || searches != 0 {
				t.Fatalf("gets=%d posts=%d searches=%d", gets, posts, searches)
			}
		})
	}
}

func TestRegistryAPIV2_ReconcilesSavedStreamBeforeSending(t *testing.T) {
	const ref = "c2sp-tlog:testnet:https://log.example#saved"
	entry := []byte(`{"lr":"` + ref + `","seq":0,"type":"ISSUANCE"}`)
	sum := sha256.Sum256(entry)
	hash := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		name        string
		head        *RegistryChainHead
		pending     []RegistryPendingEntry
		replacement bool
		search      bool
		want        SubmissionState
	}{
		{name: "queued", pending: []RegistryPendingEntry{{EntryHash: hash, Sequence: 0}}, want: SubmissionStateSubmitting},
		{name: "accepted head", head: &RegistryChainHead{EntryHash: hash, LogRef: ref + "@0", Index: 0}, want: SubmissionStateAccepted},
		{name: "invalid head reference", head: &RegistryChainHead{EntryHash: hash, LogRef: ref + "@1", Index: 0}, want: SubmissionStateIndeterminate},
		{name: "later head", head: &RegistryChainHead{EntryHash: strings.Repeat("a", 64), Sequence: 1}, search: true, want: SubmissionStateAccepted},
		{name: "competing queued entry", pending: []RegistryPendingEntry{{EntryHash: "other", Sequence: 0}}, search: true, want: SubmissionStateAccepted},
		{name: "replacement", replacement: true, search: true, want: SubmissionStateAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, searches := 0, 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != http.MethodGet {
					t.Error("resent bytes already taken or passed")
				}
				a := registryV2TestAgent()
				a.StreamID = "saved"
				a.Record.LR = ref
				a.Head = tc.head
				a.Pending = tc.pending
				if tc.replacement {
					a.StreamID = "replacement"
					a.Record.LR = ref + "-replacement"
				}
				json.NewEncoder(w).Encode(a)
			}))
			defer srv.Close()
			api, err := NewRegistryClientWithOptions(srv.URL, WithRegistryAPI(RegistryAPIV2))
			if err != nil {
				t.Fatal(err)
			}
			result, err := api.SubmitPreparedEvent(context.Background(), "agent.example.test", entry, "saved-key", func(_ context.Context, saved []byte) (*SubmissionResult, error) {
				searches++
				if !bytes.Equal(saved, entry) {
					t.Error("searched different bytes")
				}
				index := uint64(0)
				return &SubmissionResult{State: SubmissionStateAccepted, EntryHash: hash, Index: &index, LogRef: ref + "@0"}, nil
			})
			wantSearches := 0
			if tc.search {
				wantSearches = 1
			}
			if err != nil || result == nil || result.State != tc.want || calls != 1 || searches != wantSearches {
				t.Fatalf("result=%+v calls=%d searches=%d err=%v", result, calls, searches, err)
			}
		})
	}
}
