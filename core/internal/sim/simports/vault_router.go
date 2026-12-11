package simports

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type VaultControlRouter struct {
	simBase
	controls map[string]ports.VaultControlPort
}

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
