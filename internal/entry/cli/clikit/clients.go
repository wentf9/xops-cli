package clikit

import "github.com/wentf9/xops-cli/internal/i18n"

type EngineClients struct {
	Session    any
	Inventory  any
	Vault      any
	Transfer   any
	Automation any
	Streams    OperationStreamClient
	Reconciler any
}

func BindClients(dst *EngineClients, src any) {
	if dst == nil || src == nil {
		return
	}
	dst.Session, dst.Inventory, dst.Vault, dst.Transfer = src, src, src, src
	dst.Automation, dst.Reconciler = src, src
	if s, ok := src.(OperationStreamClient); ok {
		dst.Streams = s
	}
}

func (c EngineClients) HasAny() bool {
	return c.Session != nil || c.Inventory != nil || c.Vault != nil ||
		c.Transfer != nil || c.Automation != nil || c.Streams != nil || c.Reconciler != nil
}

func (c EngineClients) SSHLaunchTarget() any {
	return c.Session
}

func RequireCap[T any](slot any, capability string) (T, error) {
	if c, ok := OptionalCap[T](slot); ok {
		return c, nil
	}
	var zero T
	return zero, missingCapabilityErr(capability)
}

func OptionalCap[T any](slot any) (T, bool) {
	if slot != nil {
		if c, ok := slot.(T); ok {
			return c, true
		}
	}
	var zero T
	return zero, false
}

func missingCapabilityErr(capability string) error {
	return i18n.EF(ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", capability))
}
