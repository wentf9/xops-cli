package vault

import (
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ControlRouterSpec struct {
	Controls map[string]ports.VaultControlPort
}

//xops:opaque
//xops:failclosed
type ControlRouter struct {
	controls map[string]ports.VaultControlPort
	stores   []string
	valid    bool
}

func NewControlRouter(spec ControlRouterSpec) (*ControlRouter, error) {
	if len(spec.Controls) == 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultRouterEmpty)
	}
	copied := make(map[string]ports.VaultControlPort, len(spec.Controls))
	for name, ctrl := range spec.Controls {
		if secret.ValidateStoreName(name) != nil || ctrl == nil {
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

func (r *ControlRouter) ControlledStores() []string {
	if r == nil || !r.valid || len(r.stores) == 0 {
		return nil
	}
	return slices.Clone(r.stores)
}

func (r *ControlRouter) ControlFor(store string) (ports.VaultControlPort, error) {
	if r == nil || !r.valid {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "ControlRouter"))
	}
	if secret.ValidateStoreName(store) != nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "store"))
	}
	ctrl, ok := r.controls[store]
	if !ok || ctrl == nil {
		return nil, i18n.EF(ports.ErrNotFound, i18n.KeyHostVaultStoreNotRegistered, i18n.BoundStr("name", store))
	}
	return ctrl, nil
}
