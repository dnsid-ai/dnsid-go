package registrydemo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// shortcut: one process per state directory; use a locking store for concurrent callers.
type issuanceStore struct{ path string }

func (s issuanceStore) CreateManagedIssuance(ctx context.Context, state *c2sptlog.ManagedIssuanceState) (*c2sptlog.ManagedIssuanceState, error) {
	existing, err := s.LoadManagedIssuance(ctx, state.Domain)
	if err != nil || existing != nil {
		return existing, err
	}
	return nil, s.PersistManagedIssuance(ctx, state)
}

func (s issuanceStore) LoadManagedIssuance(_ context.Context, domain string) (*c2sptlog.ManagedIssuanceState, error) {
	var state c2sptlog.ManagedIssuanceState
	if err := loadJSON(s.path, &state); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if state.Domain != domain {
		return nil, fmt.Errorf("saved issuance belongs to %s, not %s", state.Domain, domain)
	}
	return &state, nil
}

func (s issuanceStore) PersistManagedIssuance(_ context.Context, state *c2sptlog.ManagedIssuanceState) error {
	return saveJSON(s.path, state)
}

func loadJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func saveJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return saveFile(path, append(data, '\n'))
}

func saveFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".issuance-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
