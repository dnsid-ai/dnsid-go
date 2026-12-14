// Package logadmission coordinates invocation-local discovery admission.
package logadmission

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// Registry marks registries whose identity acquisitions cannot share provisional evidence.
type Registry struct{ isolated atomic.Bool }

func (r *Registry) admissionRegistry() *Registry { return r }

type registry interface{ admissionRegistry() *Registry }

func RequireIsolation(r registry) { r.admissionRegistry().isolated.Store(true) }
func Isolated(r registry) bool    { return r.admissionRegistry().isolated.Load() }

// ErrIsolation requests private acquisition before any discovery evidence is read.
var ErrIsolation = errors.New("dnsid: discovery verification requires invocation-local acquisition")

type contextKey struct{}

// Operation holds one discovery registry's provisional state.
type Operation interface {
	Pending() bool
	Check(context.Context) error
	Commit(context.Context) error
	Discard()
}

// Scope owns all discovery operations in one verification invocation.
type Scope struct {
	mu         sync.Mutex
	operations map[any]Operation
	cancel     context.CancelFunc
	closed     bool
}

func Begin(ctx context.Context) (context.Context, *Scope) {
	ctx, cancel := context.WithCancel(ctx)
	s := &Scope{operations: make(map[any]Operation), cancel: cancel}
	return context.WithValue(ctx, contextKey{}, s), s
}

func FromContext(ctx context.Context) *Scope {
	s, _ := ctx.Value(contextKey{}).(*Scope)
	return s
}

type sharedKey struct{}

// WithSharedAcquisition prevents discovery from sharing provisional evidence.
func WithSharedAcquisition(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, contextKey{}, (*Scope)(nil))
	return context.WithValue(ctx, sharedKey{}, true)
}

func IsShared(ctx context.Context) bool {
	shared, _ := ctx.Value(sharedKey{}).(bool)
	return shared && FromContext(ctx) == nil
}

func (s *Scope) Operation(key any, create func() Operation) (Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, context.Canceled
	}
	if op := s.operations[key]; op != nil {
		return op, nil
	}
	op := create()
	s.operations[key] = op
	return op, nil
}

func (s *Scope) Pending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, op := range s.operations {
		if op.Pending() {
			return true
		}
	}
	return false
}

func (s *Scope) Commit(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return context.Canceled
	}
	for _, op := range s.operations {
		if err := op.Check(ctx); err != nil {
			return err
		}
	}
	for _, op := range s.operations {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := op.Commit(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (s *Scope) Cancel() { s.cancel() }

func (s *Scope) Close() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, op := range s.operations {
		op.Discard()
	}
	s.operations = nil
}
