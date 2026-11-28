package vault

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ControlRouterSpec 是构造多离线凭据库控制面路由器 ControlRouter 的显式入参规格（ADR-018）。
type ControlRouterSpec struct {
	// Controls 按存储名映射对应的 VaultControlPort 控制器（至少包含 1 项；键须合法，值不可为 nil）。
	Controls map[string]ports.VaultControlPort
}

// ControlRouter 实现 ports.VaultControlRouter，按存储名确定性路由至对应离线凭据库控制器；
// 零值恒无效并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type ControlRouter struct {
	controls map[string]ports.VaultControlPort
	stores   []string
	valid    bool
}

// NewControlRouter 校验多库控制面注册表并构造不可变 ControlRouter（深拷贝并预排序受控存储名）。
func NewControlRouter(spec ControlRouterSpec) (*ControlRouter, error) {
	if len(spec.Controls) == 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterEmpty)
	}
	copied := make(map[string]ports.VaultControlPort, len(spec.Controls))
	for name, ctrl := range spec.Controls {
		if !isValidStoreName(name) || ctrl == nil {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterInvalidStore, i18n.BoundStr("name", name))
		}
		copied[name] = ctrl
	}
	return &ControlRouter{
		controls: copied,
		stores:   slices.Sorted(maps.Keys(copied)),
		valid:    true,
	}, nil
}

// ControlledStores 返回已登记的受控存储名列表（按字典序排序去重的防御性副本）。
func (r *ControlRouter) ControlledStores() []string {
	if r == nil || !r.valid || len(r.stores) == 0 {
		return nil
	}
	return slices.Clone(r.stores)
}

// ControlFor 按存储名精确路由返回对应的 ports.VaultControlPort；
// 零值实例或非法存储名返回 ports.ErrInvalidArgument，未注册存储名返回 ports.ErrNotFound。
func (r *ControlRouter) ControlFor(store string) (ports.VaultControlPort, error) {
	if r == nil || !r.valid {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "ControlRouter"))
	}
	if !isValidStoreName(store) {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "store"))
	}
	ctrl, ok := r.controls[store]
	if !ok || ctrl == nil {
		return nil, i18n.EF(ports.ErrNotFound, i18n.KeyHostVaultStoreNotRegistered, i18n.BoundStr("name", store))
	}
	return ctrl, nil
}

func isValidStoreName(name string) bool {
	return len(name) > 0 && len(name) <= 128 &&
		!strings.ContainsFunc(name, func(r rune) bool { return r < 0x21 || r > 0x7E })
}
