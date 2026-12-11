package vault

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type vaultLocker interface {
	Lock(ctx context.Context) error
}

type RouterStoreEntry struct {
	Vault    ports.SecretVault
	ReadOnly bool
}

type DefaultStoreSpec interface {
	sealedDefaultStoreSpec()
}

type DefaultStoreByName struct {
	Name string
}

func (*DefaultStoreByName) sealedDefaultStoreSpec() {}

type DefaultStoreDirect struct {
	Vault ports.SecretVault
}

func (*DefaultStoreDirect) sealedDefaultStoreSpec() {}

type RouterSpec struct {
	Stores          map[string]RouterStoreEntry
	Default         DefaultStoreSpec
	ReadOnlyDefault bool
	ReadOnly        bool
}

//xops:opaque
//xops:failclosed
type RouterVault struct {
	stores       map[string]ports.SecretVault
	defaultStore ports.SecretVault
	closed       atomic.Bool
	closeOnce    sync.Once
	closeErr     error
	valid        bool
}

func NewRouterVault(spec RouterSpec) (*RouterVault, error) {
	if len(spec.Stores) == 0 && !hasDirectDefaultVault(spec.Default) {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterEmpty)
	}
	copied, err := buildRouterStores(spec)
	if err != nil {
		return nil, err
	}
	defStore, err := resolveDefaultStore(spec, copied)
	if err != nil {
		return nil, err
	}
	return &RouterVault{
		stores:       copied,
		defaultStore: defStore,
		valid:        true,
	}, nil
}

func hasDirectDefaultVault(def DefaultStoreSpec) bool {
	switch d := def.(type) {
	case *DefaultStoreDirect:
		return d != nil && d.Vault != nil
	case *DefaultStoreByName:
		return false
	default:
		return false
	}
}

func resolveDefaultStore(spec RouterSpec, copied map[string]ports.SecretVault) (ports.SecretVault, error) {
	switch d := spec.Default.(type) {
	case nil:
		return nil, nil
	case *DefaultStoreByName:
		if d == nil || d.Name == "" {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterInvalidStore, i18n.BoundStr("name", ""))
		}
		def, ok := copied[d.Name]
		if !ok {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterInvalidStore, i18n.BoundStr("name", d.Name))
		}
		return maybeWrapReadOnly(def, spec.ReadOnlyDefault)
	case *DefaultStoreDirect:
		if d == nil || d.Vault == nil {
			return nil, nil
		}
		readOnly := spec.ReadOnly || spec.ReadOnlyDefault || isDefaultMarkedReadOnly(spec, d.Vault)
		return maybeWrapReadOnly(d.Vault, readOnly)
	default:
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "Default"))
	}
}

func isDefaultMarkedReadOnly(spec RouterSpec, defVault ports.SecretVault) bool {
	target := unwrapVaultBackend(defVault)
	if target == nil {
		return false
	}
	for _, ent := range spec.Stores {
		if !ent.ReadOnly {
			continue
		}
		if ent.Vault != nil && unwrapVaultBackend(ent.Vault) == target {
			return true
		}
	}
	return false
}

func buildRouterStores(spec RouterSpec) (map[string]ports.SecretVault, error) {
	copied := make(map[string]ports.SecretVault, len(spec.Stores))
	for k, ent := range spec.Stores {
		if k == "" || ent.Vault == nil {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterInvalidStore, i18n.BoundStr("name", k))
		}
		wrapped, err := maybeWrapReadOnly(ent.Vault, spec.ReadOnly || ent.ReadOnly)
		if err != nil {
			return nil, err
		}
		copied[k] = wrapped
	}
	return copied, nil
}

func maybeWrapReadOnly(v ports.SecretVault, readOnly bool) (ports.SecretVault, error) {
	if v == nil || !readOnly {
		return v, nil
	}
	return NewReadOnlyVault(v)
}

func (r *RouterVault) KnownStores() []string {
	if r == nil || !r.valid || len(r.stores) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(r.stores))
}

//xops:syncclosure
//xops:borrowed
func (r *RouterVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if fn == nil {
		if ctx == nil {
			return ports.ErrNilContext
		}
		return ports.ErrNilCallback
	}
	backend, err := r.resolve(ctx, ref)
	if err != nil {
		return err
	}
	return backend.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
}

func (r *RouterVault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	backend, err := r.resolve(ctx, ref)
	if err != nil {
		return err
	}
	return backend.PutAndVerify(ctx, ref, box)
}

func (r *RouterVault) Delete(ctx context.Context, ref secret.Ref) error {
	backend, err := r.resolve(ctx, ref)
	if err != nil {
		return err
	}
	return backend.Delete(ctx, ref)
}

func (r *RouterVault) Close() error {
	if r == nil || !r.valid {
		return nil
	}
	r.closeOnce.Do(func() {
		r.closed.Store(true)
		seen := make(map[ports.SecretVault]struct{}, len(r.stores)+1)
		var errs []error
		for _, name := range slices.Sorted(maps.Keys(r.stores)) {
			errs = appendCloseBackend(errs, seen, r.stores[name])
		}
		if r.defaultStore != nil {
			errs = appendCloseBackend(errs, seen, r.defaultStore)
		}
		r.closeErr = errors.Join(errs...)
	})
	return r.closeErr
}

func appendCloseBackend(errs []error, seen map[ports.SecretVault]struct{}, b ports.SecretVault) []error {
	b = unwrapVaultBackend(b)
	if b == nil {
		return errs
	}
	if _, dup := seen[b]; dup {
		return errs
	}
	seen[b] = struct{}{}
	if c, ok := b.(io.Closer); ok {
		if err := c.Close(); err != nil {
			errs = append(errs, err)
		}
		return errs
	}
	if l, ok := b.(vaultLocker); ok {
		if err := l.Lock(context.Background()); err != nil && !errors.Is(err, ports.ErrNotFound) && !errors.Is(err, ports.ErrVaultLocked) {
			errs = append(errs, err)
		}
	}
	return errs
}

func unwrapVaultBackend(b ports.SecretVault) ports.SecretVault {
	for u, ok := b.(vaultUnwrapper); ok; u, ok = b.(vaultUnwrapper) {
		next := u.unwrapVault()
		if next == nil || next == b {
			break
		}
		b = next
	}
	return b
}

func (r *RouterVault) resolve(ctx context.Context, ref secret.Ref) (ports.SecretVault, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil || !r.valid {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "RouterVault"))
	}
	if r.closed.Load() {
		return nil, ports.ErrClosed
	}
	if !ref.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	if b, ok := r.stores[ref.Store()]; ok {
		return b, nil
	}
	if r.defaultStore != nil {
		return r.defaultStore, nil
	}
	return nil, i18n.EF(ports.ErrSecretNotFound, i18n.KeyHostVaultStoreNotRegistered, i18n.BoundStr("name", ref.Store()))
}
