package inventory

import (
	"maps"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

type EnrollImportConfig struct {
	StrictAgentOrMCP  bool
	Importers         map[string]ports.FormatImporter
	MaxJumpDepth      int
	GlobalProxy       option.ProxyRoute
	AdHocRules        inventory.AdHocRuleSet
	ActiveEnrollNodes func() map[inventory.NodeID]bool
}

func (s *Service) EnrollImportConfig() EnrollImportConfig {
	if s == nil || !s.valid {
		return EnrollImportConfig{StrictAgentOrMCP: true}
	}
	return EnrollImportConfig{
		StrictAgentOrMCP:  s.isStrictAgentOrMCP(),
		Importers:         maps.Clone(s.importers),
		MaxJumpDepth:      s.maxJumpDepth,
		GlobalProxy:       s.globalOptions.Proxy(),
		AdHocRules:        s.guardAdHocRules,
		ActiveEnrollNodes: s.snapshotActiveEnrollNodes,
	}
}
