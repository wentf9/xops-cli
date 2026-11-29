package simports

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/ports"
)

// VaultControlRouter 实现 ports.VaultControlRouter，按存储名路由至多个独立 VaultControlPort 仿真控制器（ADR-018）。
//
//xops:opaque
//xops:failclosed
type VaultControlRouter struct {
	simBase
	controls map[string]ports.VaultControlPort
}

// NewVaultControlRouter 构造按存储名路由的多库控制面仿真器；可选预注册 stores 映射。
func NewVaultControlRouter(stores map[string]ports.VaultControlPort) (*VaultControlRouter, error) {
	r := &VaultControlRouter{
		simBase:  newSimBase(),
		controls: make(map[string]ports.VaultControlPort, len(stores)),
	}
	for _, name := range slices.Sorted(maps.Keys(stores)) {
		if err := r.Register(name, stores[name]); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Register 登记或替换指定存储名对应的 VaultControlPort 控制器（拒绝非法存储名或 nil 控制器）。
func (r *VaultControlRouter) Register(store string, ctrl ports.VaultControlPort) error {
	if !r.ok() {
		return ErrSimNotInitialized
	}
	if !isValidSimStoreName(store) || ctrl == nil {
		return ports.ErrInvalidArgument
	}
	r.withLock(func() { r.controls[store] = ctrl })
	return nil
}

// ControlFor 按存储名路由并返回对应的 VaultControlPort（实现 ports.VaultControlRouter）。
func (r *VaultControlRouter) ControlFor(store string) (ports.VaultControlPort, error) {
	if !r.ok() {
		return nil, ErrSimNotInitialized
	}
	if !isValidSimStoreName(store) {
		return nil, ports.ErrInvalidArgument
	}
	if err := r.faults.Check("vault.control_for"); err != nil {
		return nil, err
	}
	ctrl := withLockRet(&r.simBase, ports.VaultControlPort(nil), func() ports.VaultControlPort {
		return r.controls[store]
	})
	if ctrl == nil {
		return nil, ports.ErrNotFound
	}
	return ctrl, nil
}

// ControlledStores 返回按字典序升序排列的已注册存储名防御性副本（实现 ports.VaultControlRouter）。
func (r *VaultControlRouter) ControlledStores() []string {
	if !r.ok() {
		return nil
	}
	return withLockRet(&r.simBase, nil, func() []string {
		if len(r.controls) == 0 {
			return nil
		}
		return slices.Sorted(maps.Keys(r.controls))
	})
}

func isValidSimStoreName(name string) bool {
	return len(name) > 0 && len(name) <= 128 && !strings.ContainsFunc(name, func(r rune) bool { return r < 0x21 || r > 0x7E })
}
