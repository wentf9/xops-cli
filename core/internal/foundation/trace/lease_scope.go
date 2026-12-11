package trace

import (
	"context"
	"fmt"
)

type leaseScopeCtxKey struct{}

//xops:opaque
//xops:failclosed
type LeaseScope struct {
	domain  string
	leaseID string
}

func NewLeaseScope(domain string, leaseID string) (LeaseScope, error) {
	if !isValidToken(domain) || !isValidToken(leaseID) {
		return LeaseScope{}, ErrInvalidLeaseScope
	}
	return LeaseScope{
		domain:  domain,
		leaseID: leaseID,
	}, nil
}

func (s LeaseScope) IsValid() bool {
	return s.domain != "" && s.leaseID != ""
}

func (s LeaseScope) IsZero() bool {
	return !s.IsValid()
}

func (s LeaseScope) Domain() string {
	return s.domain
}

func (s LeaseScope) LeaseID() string {
	return s.leaseID
}

func (s LeaseScope) Equal(other LeaseScope) bool {
	return s.IsValid() && other.IsValid() && s.domain == other.domain && s.leaseID == other.leaseID
}

func WithLeaseScope(ctx context.Context, scope LeaseScope) (context.Context, error) {
	if ctx == nil {
		return nil, ErrNilContext
	}
	if !scope.IsValid() {
		return nil, ErrInvalidLeaseScope
	}
	if err := CheckNonReentrant(ctx); err != nil {
		return nil, err
	}
	return context.WithValue(ctx, leaseScopeCtxKey{}, scope), nil
}

func LeaseScopeFromContext(ctx context.Context) (LeaseScope, bool) {
	if ctx == nil {
		return LeaseScope{}, false
	}
	scope, ok := ctx.Value(leaseScopeCtxKey{}).(LeaseScope)
	if !ok || !scope.IsValid() {
		return LeaseScope{}, false
	}
	return scope, true
}

func InLeaseScope(ctx context.Context) bool {
	_, ok := LeaseScopeFromContext(ctx)
	return ok
}

func CheckNonReentrant(ctx context.Context) error {
	if ctx == nil {
		return ErrNilContext
	}
	if scope, ok := LeaseScopeFromContext(ctx); ok {
		return fmt.Errorf("%w: active lease scope already held (domain=%s, lease=%s)", ErrReentrantLease, scope.domain, scope.leaseID)
	}
	return nil
}
