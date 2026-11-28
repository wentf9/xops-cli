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

// RouterSpec 是构造多后端按 Store 名称路由的 RouterVault 的显式入参规格。
type RouterSpec struct {
	// Stores 按 secret.Ref.Store() 名称映射对应的 SecretVault 后端。
	Stores map[string]ports.SecretVault
	// DefaultStoreName 可选按名称指定的默认存储（与 DefaultStore 互斥）：
	// 必须存在于 Stores 中，直接复用已完成 ReadOnly/ReadOnlyStores 包装的实例；未知名称严格失败关闭。
	DefaultStoreName string
	// DefaultStore 可选直接指定的默认后端（与 DefaultStoreName 互斥）：
	// 当 ref.Store() 未显式登记于 Stores 时回退使用；为空则严格失败关闭。
	DefaultStore ports.SecretVault
	// ReadOnlyDefault 为 true 时强制以 ReadOnlyVault 包装默认回退后端（无论通过 DefaultStore 还是 DefaultStoreName 指定）。
	ReadOnlyDefault bool
	// ReadOnlyStores 可选按存储名标记只读的集合；命中时自动以 ReadOnlyVault 包装（未知存储名失败关闭）。
	ReadOnlyStores map[string]bool
	// ReadOnly 为 true 时将路由器内全部后端（含默认回退后端）统一以 ReadOnlyVault 包装为只读。
	ReadOnly bool
}

// RouterVault 实现 ports.SecretVault，按 ref.Store() 将凭据请求确定性路由至对应后端；零值恒无效并失败关闭。
//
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

// NewRouterVault 校验注册表并构造不可变 RouterVault（深拷贝注册表防止外部并发篡改，并按策略包装只读装饰器）。
// 默认回退后端若经 DefaultStoreName 指定则直接继承对应存储的只读包装；
// 若经历史字段 DefaultStore 直接传入，除 ReadOnly/ReadOnlyDefault 外还会校验其是否与任一 ReadOnlyStores 同实例并自动补包，
// 彻底阻断默认回退路径绕过单库 read_only 约束。
func NewRouterVault(spec RouterSpec) (*RouterVault, error) {
	if spec.DefaultStoreName != "" && spec.DefaultStore != nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "DefaultStoreName/DefaultStore"))
	}
	if len(spec.Stores) == 0 && spec.DefaultStore == nil {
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

func resolveDefaultStore(spec RouterSpec, copied map[string]ports.SecretVault) (ports.SecretVault, error) {
	if spec.DefaultStoreName != "" {
		def, ok := copied[spec.DefaultStoreName]
		if !ok {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterInvalidStore, i18n.BoundStr("name", spec.DefaultStoreName))
		}
		return maybeWrapReadOnly(def, spec.ReadOnlyDefault)
	}
	if spec.DefaultStore == nil {
		return nil, nil
	}
	readOnly := spec.ReadOnly || spec.ReadOnlyDefault || isDefaultMarkedReadOnly(spec)
	return maybeWrapReadOnly(spec.DefaultStore, readOnly)
}

func isDefaultMarkedReadOnly(spec RouterSpec) bool {
	target := unwrapVaultBackend(spec.DefaultStore)
	if target == nil {
		return false
	}
	for k, ro := range spec.ReadOnlyStores {
		if !ro {
			continue
		}
		if v, ok := spec.Stores[k]; ok && unwrapVaultBackend(v) == target {
			return true
		}
	}
	return false
}

func buildRouterStores(spec RouterSpec) (map[string]ports.SecretVault, error) {
	for k := range spec.ReadOnlyStores {
		if _, exists := spec.Stores[k]; !exists {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterInvalidStore, i18n.BoundStr("name", k))
		}
	}
	copied := make(map[string]ports.SecretVault, len(spec.Stores))
	for k, v := range spec.Stores {
		if k == "" || v == nil {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterInvalidStore, i18n.BoundStr("name", k))
		}
		wrapped, err := maybeWrapReadOnly(v, spec.ReadOnly || spec.ReadOnlyStores[k])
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

// KnownStores 返回当前路由器显式登记的全部存储名称（按字典序排序）。
func (r *RouterVault) KnownStores() []string {
	if r == nil || !r.valid || len(r.stores) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(r.stores))
}

// WithSecret 按 ref.Store() 路由至目标后端并在同步闭包内借出 *secret.SecretBox。
//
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

// PutAndVerify 按 ref.Store() 路由至目标后端写入并执行常量时间回读校验。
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

// Delete 按 ref.Store() 路由至目标后端删除指定凭据条目。
func (r *RouterVault) Delete(ctx context.Context, ref secret.Ref) error {
	backend, err := r.resolve(ctx, ref)
	if err != nil {
		return err
	}
	return backend.Delete(ctx, ref)
}

// Close 幂等关闭路由器并按确定性顺序对去重后的全部底层后端执行 Lock（清零主密钥）与 Close 释放；
// 关闭后路由器拒绝一切新凭据请求（返回 ports.ErrClosed），供 cmd/xops 逆序停机使用。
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
	if l, ok := b.(vaultLocker); ok {
		if err := l.Lock(context.Background()); err != nil && !errors.Is(err, ports.ErrNotFound) && !errors.Is(err, ports.ErrVaultLocked) {
			errs = append(errs, err)
		}
	}
	if c, ok := b.(io.Closer); ok {
		if err := c.Close(); err != nil {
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
