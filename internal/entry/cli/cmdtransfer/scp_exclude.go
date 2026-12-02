package cmdtransfer

import (
	"context"
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// checkSingleSCPUploadExclusions 在单机 SCP 上传携带 --exclude-nodes / --exclude-tags 时
// fail-closed 求值目标排除规则，杜绝静默忽略排除参数。
func checkSingleSCPUploadExclusions(
	ctx context.Context,
	runner clikit.SessionRunner,
	parsed scpArgs,
	targetHost string,
) (int, error) {
	if urc, ok := runner.(clikit.UnifiedResolverClient); ok {
		selRes, err := urc.ResolveSelection(ctx, engine.SelectionRequest{
			Targets:             []string{targetHost},
			ExcludeNodes:        parsed.excludeNodes,
			ExcludeTags:         parsed.excludeTags,
			CLIOptions:          parsed.cliOpts,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		})
		if err != nil {
			if errors.Is(err, engine.ErrInvalidRequest) {
				return clikit.ExitUsage, err
			}
			return clikit.ExitSSHError, err
		}
		if len(selRes.Items()) == 0 {
			return clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
		}
		return clikit.ExitOK, nil
	}
	resolver, ok := runner.(clikit.BatchTargetResolver)
	if !ok {
		return clikit.ExitGeneral, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "UnifiedResolverClient"))
	}
	return checkSingleSCPUploadFallback(ctx, resolver, parsed, targetHost)
}

func checkSingleSCPUploadFallback(
	ctx context.Context,
	resolver clikit.BatchTargetResolver,
	parsed scpArgs,
	targetHost string,
) (int, error) {
	nodes, _, err := resolver.ListNodes(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		return clikit.ExitSSHError, err
	}
	if isFallbackSpecExcluded(targetHost, nodes, parsed.excludeNodes, parsed.excludeTags) {
		return clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	resolved, err := resolver.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:              targetHost,
		CLIOptions:          parsed.cliOpts,
		AllowDNSResolve:     true,
		AllowFullAdHocTier4: true,
	})
	if err != nil {
		return clikit.ExitSSHError, err
	}
	if resolved.IsValid() && isFallbackSpecExcluded(resolved.NodeID(), nodes, parsed.excludeNodes, parsed.excludeTags) {
		return clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	return clikit.ExitOK, nil
}

// filterFallbackTargets 在最小测试桩回退路径上对 parsed.targets 应用 --exclude-nodes / --exclude-tags 过滤。
func filterFallbackTargets(targets []string, nodes []inventory.Node, parsed scpArgs) []string {
	if len(targets) == 0 || !parsed.hasExclusions() {
		return targets
	}
	out := make([]string, 0, len(targets))
	for _, spec := range targets {
		if !isFallbackSpecExcluded(spec, nodes, parsed.excludeNodes, parsed.excludeTags) {
			out = append(out, spec)
		}
	}
	return out
}

func isFallbackSpecExcluded(spec string, nodes []inventory.Node, excludeNodes []string, excludeTags []inventory.Tag) bool {
	if slices.Contains(excludeNodes, spec) {
		return true
	}
	for _, n := range nodes {
		if !matchesNodeSpec(n, spec) {
			continue
		}
		if slices.Contains(excludeNodes, n.ID().String()) || nodeAliasesIntersect(n, excludeNodes) || nodeTagsIntersect(n, excludeTags) {
			return true
		}
	}
	return false
}

func matchesNodeSpec(n inventory.Node, spec string) bool {
	if n.ID().String() == spec {
		return true
	}
	return slices.ContainsFunc(n.Aliases(), func(a inventory.Alias) bool { return a.String() == spec })
}

func nodeAliasesIntersect(n inventory.Node, excludeNodes []string) bool {
	return slices.ContainsFunc(n.Aliases(), func(a inventory.Alias) bool {
		return slices.Contains(excludeNodes, a.String())
	})
}

func nodeTagsIntersect(n inventory.Node, excludeTags []inventory.Tag) bool {
	return slices.ContainsFunc(n.Tags(), func(t inventory.Tag) bool {
		return slices.ContainsFunc(excludeTags, t.Equal)
	})
}
