package dnsid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

func TestVerifyKeySignature(t *testing.T) {
	payload := []byte("payload")
	ed := GenerateEd25519KeyProvider()
	es := GenerateES256KeyProvider()
	sign := func(p KeyProvider) *KeySignature {
		t.Helper()
		result, err := p.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	with := func(field string, value any) jwk.Key {
		t.Helper()
		key := ed.JWK()
		var err error
		if value == nil {
			err = key.Remove(field)
		} else {
			err = key.Set(field, value)
		}
		if err != nil {
			t.Fatal(err)
		}
		return key
	}

	key, result := ed.JWK(), sign(ed)
	emptyKid, unsupported := *result, *result
	emptyKid.Kid = ""
	unsupported.Alg = "HS256"
	noAlg := with(jwk.AlgorithmKey, nil)
	for _, tc := range []struct {
		name   string
		key    jwk.Key
		result *KeySignature
		want   bool
	}{
		{"EdDSA", key, result, true},
		{"ES256", es.JWK(), sign(es), true},
		{"no alg", noAlg, result, true},
		{"nil key", nil, result, false},
		{"nil result", key, nil, false},
		{"empty kid", with(jwk.KeyIDKey, ""), &emptyKid, false},
		{"missing kid", with(jwk.KeyIDKey, nil), result, false},
		{"wrong kid", with(jwk.KeyIDKey, "other"), result, false},
		{"wrong alg", with(jwk.AlgorithmKey, "ES256"), result, false},
		{"wrong use", with(jwk.KeyUsageKey, "enc"), result, false},
		{"wrong key_ops", with(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpEncrypt}), result, false},
		{"unsupported alg", noAlg, &unsupported, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := VerifyKeySignature(tc.key, payload, tc.result); got != tc.want {
				t.Fatalf("VerifyKeySignature = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLoadOrCreateLocalKeyProviderWritesStoreAndPersistsRotation(t *testing.T) {
	path := t.TempDir() + "/key.json"

	kp, err := LoadOrCreateLocalKeyProvider(path, JoseAlgES256)
	if err != nil {
		t.Fatalf("LoadOrCreateLocalKeyProvider create: %v", err)
	}
	initialKid := kp.ListKeyIds()[0]
	assertKeyStoreFile(t, path, initialKid, 0, 0)

	pending, err := kp.GenerateKey(JoseAlgEdDSA)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	assertKeyStoreFile(t, path, initialKid, 0, 1)

	if err := kp.Activate(pending); err != nil {
		t.Fatalf("Activate: %v", err)
	}
	assertKeyStoreFile(t, path, pending, 1, 0)

	loaded, err := LoadOrCreateLocalKeyProvider(path, JoseAlgES256)
	if err != nil {
		t.Fatalf("LoadOrCreateLocalKeyProvider load: %v", err)
	}
	if got := loaded.ListKeyIds(); len(got) != 2 || got[0] != pending || got[1] != initialKid {
		t.Fatalf("loaded key ids = %v", got)
	}
}

// Mode: real local processes sharing only a disposable directory.
func TestLoadOrCreateLocalKeyProvider_ConcurrentFirstUse(t *testing.T) {
	const childDir = "DNSID_TEST_FIRST_USE_DIR"
	if dir := os.Getenv(childDir); dir != "" {
		winner, err := LoadOrCreateLocalKeyProvider(filepath.Join(dir, "keys", "key.json"), JoseAlgES256)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "winner.kid"), []byte(winner.activeKid), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "keys", "key.json")
	// Pause the first creator before publication. The second process must
	// also see an absent store and finish publishing before the first resumes.
	other, err := loadOrCreateLocalKeyProvider(path, JoseAlgEdDSA, func(f *os.File) error {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("store visible before file sync: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLoadOrCreateLocalKeyProvider_ConcurrentFirstUse$")
		cmd.Env = append(os.Environ(), childDir+"="+dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("second initializer: %v\n%s", err, output)
		}
		return f.Sync()
	})
	if err != nil {
		t.Fatal(err)
	}
	winner, err := os.ReadFile(filepath.Join(dir, "winner.kid"))
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := NewLocalKeyProvider(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(winner) == 0 || other.activeKid != string(winner) || reopened.activeKid != string(winner) {
		t.Fatal("initializers and fresh reopen did not agree on the winning key")
	}
	assertKeyStoreFile(t, path, string(winner), 0, 0)
	assertNoKeyStoreTemps(t, path)
}

func TestLoadOrCreateLocalKeyProvider_PreservesInvalidStore(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		duringSync bool
	}{
		{"empty", "", false},
		{"malformed", `{"active":`, false},
		{"appears during creation", `{"active":`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.json")
			writeInvalid := func() error { return os.WriteFile(path, []byte(tc.data), 0o600) }
			if !tc.duringSync {
				if err := writeInvalid(); err != nil {
					t.Fatal(err)
				}
			}
			kp, err := loadOrCreateLocalKeyProvider(path, JoseAlgEdDSA, func(f *os.File) error {
				if !tc.duringSync {
					t.Fatal("attempted creation over an invalid store")
				}
				if err := writeInvalid(); err != nil {
					return err
				}
				return f.Sync()
			})
			var parseErr *ParseError
			if kp != nil || !errors.As(err, &parseErr) {
				t.Fatalf("expected a parse error and no provider, got %v", err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != tc.data {
				t.Fatalf("invalid store changed: %v", err)
			}
			assertNoKeyStoreTemps(t, path)
		})
	}
}

func TestLocalKeyProviderNamedSigningAndSupersede(t *testing.T) {
	kp := GenerateEd25519KeyProvider()
	active := kp.ListKeyIds()[0]
	pending, err := kp.GenerateKey(JoseAlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	if sig, err := kp.SignKey(pending, []byte("rotation proof")); err != nil || sig.Kid != pending {
		t.Fatalf("SignKey pending = (%v, %v)", sig, err)
	}
	if err := kp.Activate(pending); err != nil {
		t.Fatal(err)
	}
	if _, err := kp.SignKey(active, []byte("too late")); err == nil {
		t.Fatal("superseded key remained available for signing")
	}
	if err := kp.Supersede(active); err != nil {
		t.Fatal(err)
	}
	if kp.JWK(active) != nil {
		t.Fatal("superseded key remained in provider")
	}
}

func TestLocalKeyProviderRollsBackOnPersistFailure(t *testing.T) {
	path := t.TempDir() + "/key.json"
	kp, err := LoadOrCreateLocalKeyProvider(path, JoseAlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	initial := kp.ListKeyIds()[0]
	pending, err := kp.GenerateKey(JoseAlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}

	kp.path = t.TempDir()
	if err := kp.Activate(pending); err == nil {
		t.Fatal("Activate succeeded with unwritable key store path")
	}
	if got := kp.ListKeyIds(); len(got) != 1 || got[0] != initial {
		t.Fatalf("key ids after failed activate = %v", got)
	}
}

func TestNewLocalKeyProviderAcceptsFlatJWK(t *testing.T) {
	path := t.TempDir() + "/key.json"
	kp := GenerateEd25519KeyProvider()
	kp.mu.RLock()
	key, err := privateJWKForEntry(kp.activeEntryLocked())
	kp.mu.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := NewLocalKeyProvider(path)
	if err != nil {
		t.Fatalf("NewLocalKeyProvider flat JWK: %v", err)
	}
	if got, want := loaded.ListKeyIds()[0], kp.ListKeyIds()[0]; got != want {
		t.Fatalf("loaded kid = %q, want %q", got, want)
	}
}

func TestNewLocalKeyProviderMalformedFileIsParseError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.jwk")
	if err := os.WriteFile(path, []byte(`{"kty":`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := NewLocalKeyProvider(path)
	var parseErr *ParseError
	if !errors.As(err, &parseErr) {
		t.Fatalf("NewLocalKeyProvider error = %T %v, want *ParseError", err, err)
	}
}

func TestLocalKeyProvider_SyncFailures(t *testing.T) {
	for _, operation := range []string{"generate", "activate", "purge"} {
		for _, failAt := range []string{"file", "directory", "none"} {
			t.Run(operation+"/"+failAt, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "key.json")
				kp, err := LoadOrCreateLocalKeyProvider(path, JoseAlgEdDSA)
				if err != nil {
					t.Fatal(err)
				}
				pending, err := kp.GenerateKey(JoseAlgES256)
				if err != nil {
					t.Fatal(err)
				}
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				injected := errors.New("sync failed")
				var calls []string
				kp.syncFile = func(f *os.File) error {
					info, err := f.Stat()
					if err != nil {
						t.Fatal(err)
					}
					stage := "file"
					if info.IsDir() {
						stage = "directory"
					}
					calls = append(calls, stage)
					visible, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					if bytes.Equal(visible, before) != (stage == "file") {
						t.Fatalf("wrong publication ordering at %s sync", stage)
					}
					if stage == failAt {
						return injected
					}
					return f.Sync()
				}
				var generated string
				switch operation {
				case "generate":
					generated, err = kp.GenerateKey(JoseAlgEdDSA)
				case "activate":
					err = kp.Activate(pending)
				case "purge":
					err = kp.Purge(pending)
				}
				if (err == nil) != (failAt == "none") || errors.Is(err, injected) != (failAt != "none") {
					t.Fatalf("error = %v", err)
				}
				if errors.Is(err, ErrKeyStoreDurability) != (failAt == "directory") {
					t.Fatalf("durability classification = %v", err)
				}
				wantCalls := []string{"file", "directory"}
				if failAt == "file" {
					wantCalls = wantCalls[:1]
				}
				if !reflect.DeepEqual(calls, wantCalls) {
					t.Fatalf("sync calls = %v, want %v", calls, wantCalls)
				}
				loaded, err := NewLocalKeyProvider(path)
				if err != nil {
					t.Fatal(err)
				}
				if loaded.activeKid != kp.activeKid || len(loaded.keys) != len(kp.keys) {
					t.Fatal("memory and disk diverged")
				}
				for kid, entry := range kp.keys {
					if loaded.keys[kid] == nil || loaded.keys[kid].state != entry.state {
						t.Fatalf("memory and disk differ for %s", kid)
					}
				}
				if operation == "generate" && (generated != "") != (failAt != "file") {
					t.Fatalf("generated kid = %q", generated)
				}
				files, err := os.ReadDir(filepath.Dir(path))
				if err != nil || len(files) != 1 || files[0].Name() != "key.json" {
					t.Fatalf("temporary file leaked: %v, %v", files, err)
				}
				// Re-persist the current state without generating or activating a new key.
				calls = nil
				kp.syncFile = func(f *os.File) error {
					calls = append(calls, f.Name())
					return f.Sync()
				}
				if err := kp.Activate(kp.activeKid); err != nil || len(calls) != 2 {
					t.Fatalf("durability retry: %v, calls %v", err, calls)
				}
			})
		}
	}
}

func TestLoadOrCreateLocalKeyProvider_SyncFailures(t *testing.T) {
	for _, failAt := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.json")
			injected := errors.New("sync failed")
			calls := 0
			_, err := loadOrCreateLocalKeyProvider(path, JoseAlgEdDSA, func(f *os.File) error {
				calls++
				info, err := f.Stat()
				if err != nil {
					t.Fatal(err)
				}
				if info.IsDir() != (calls == 2) {
					t.Fatal("must sync file before directory")
				}
				if calls == failAt {
					return injected
				}
				return f.Sync()
			})
			if (err == nil) != (failAt == 0) || errors.Is(err, injected) != (failAt != 0) {
				t.Fatalf("error = %v", err)
			}
			if errors.Is(err, ErrKeyStoreDurability) != (failAt == 2) {
				t.Fatalf("durability classification = %v", err)
			}
			assertNoKeyStoreTemps(t, path)
			if failAt == 1 {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("failed creation left file: %v", err)
				}
				return
			}
			if calls != 2 {
				t.Fatalf("sync calls = %d", calls)
			}
			loaded, err := NewLocalKeyProvider(path)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("permissions: %v, %v", info, err)
			}
			// An existing key must never be overwritten or replaced by a new key.
			again, err := LoadOrCreateLocalKeyProvider(path, JoseAlgES256)
			if err != nil || again.activeKid != loaded.activeKid {
				t.Fatalf("existing key was replaced: %v", err)
			}
		})
	}
}

func assertNoKeyStoreTemps(t *testing.T, path string) {
	t.Helper()
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.Name() != filepath.Base(path) {
			t.Fatalf("temporary file leaked: %s", file.Name())
		}
	}
}

func assertKeyStoreFile(t *testing.T, path, activeKid string, retained, pending int) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var store struct {
		Active struct {
			Kid string `json:"kid"`
		} `json:"active"`
		Retained []json.RawMessage `json:"retained"`
		Pending  []json.RawMessage `json:"pending"`
	}
	if err := json.Unmarshal(data, &store); err != nil {
		t.Fatal(err)
	}
	if store.Active.Kid != activeKid || len(store.Retained) != retained || len(store.Pending) != pending {
		t.Fatalf("store = active %q retained %d pending %d", store.Active.Kid, len(store.Retained), len(store.Pending))
	}
}
