package transform

import (
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/optxform"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

// transformSSHOptions 将旧版 52 项支持选项编码至 OptionLayerDTO、5 项 canonicalize_* 降级告警，
// 同时对 proxy_jump 内的跳板主机名联动执行全图重映射并将发现写入迁移报告。
func transformSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	_ ConfigTransformOptions,
	lookup xformutil.ProxyJumpLookup,
	rep *reportBuilder,
) (*yamlcodec.OptionLayerDTO, []xformutil.ProxyJumpRewriteIssue, error) {
	dto, issues, findings, err := optxform.TransformSSHOptions(scope, legacyOpts, lookup, ErrTransformFailed)
	recordOptTransformFindings(findings, rep)
	return dto, issues, err
}

// transformNodeSSHOptions 解析节点级旧 ssh_options，提升代理路由并记录/剥离托管节点严禁设置的目标主字段。
func transformNodeSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	_ ConfigTransformOptions,
	lookup xformutil.ProxyJumpLookup,
	rep *reportBuilder,
) (*yamlcodec.OptionLayerDTO, option.ProxyRoute, []xformutil.ProxyJumpRewriteIssue, error) {
	dto, promotedProxy, issues, findings, err := optxform.TransformNodeSSHOptions(scope, legacyOpts, lookup, ErrTransformFailed)
	recordOptTransformFindings(findings, rep)
	return dto, promotedProxy, issues, err
}

// composeNodeProxyDTO 按 RFC §3.6 代理复合代数将节点主 proxy_jump 与 ssh_options 提升出的代理路由归并编码至 NodeDTO.Proxy。
func composeNodeProxyDTO(primaryDTO *yamlcodec.ProxyRouteDTO, optRoute option.ProxyRoute) (*yamlcodec.ProxyRouteDTO, bool, error) {
	return optxform.ComposeNodeProxyDTO(primaryDTO, optRoute, ErrTransformFailed)
}

func recordOptTransformFindings(findings []optxform.Finding, rep *reportBuilder) {
	for _, f := range findings {
		if f.IgnoredField {
			rep.add(SeverityWarning, IncompatIgnoredField, f.Path, f.Message)
			continue
		}
		rep.add(SeverityBlocking, IncompatInvalidReference, f.Path, f.Message)
	}
}
