// Package nodeops 为 core/internal/mcpruntime/tools 提供 MCP nodes 工具的独立查询、
// Profile/默认身份变更、诊断校验与沙箱化流式导入/同步子操作实现（ADR-021 Phase 2）。
//
// 本包归属 LayerCoreMCPRuntime 内部叶包，恪守与父包 tools 一致的安全与架构不变量：
//   - 物理禁止引用 ports.OperatorReadFS、core/osfs、core/internal/sshnet/** 与 core/internal/pool；
//   - 所有导出动作分派入口均实施显式动作枚举与 fail-closed default 拒载及对称 inv/g 非空守卫；
//   - 所有只读单节点查询与目标解析均经单次离线预查并收口至 gate.WithAuthorized[CapInspect]，
//     消除 TOCTOU 与存在性预言机并确保 guardrail.node_overrides 一致生效；
//   - 导入与同步路径严格物理拒载 file_path、follow_includes=true 与 sync_mode=prune；
//   - 全包 0 init()、0 可变包级 var、0 裸 go、0 nolint 豁免。
package nodeops

import (
	"context"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

// ResolveTargetFunc 表示由父包 tools.Registry 注入的 MCP 沙箱化目标解析入口
// （强制 AllowDNSResolve=false、AllowAdHocRules=false、裁剪继承 ForwardAgent 并复用注册表诊断汇点）。
type ResolveTargetFunc func(ctx context.Context, target string, cliOpts option.OptionLayer) (ucinv.ResolvedTarget, error)

func requireInvGate(inv *ucinv.Service, g gate.Authorizer) error {
	if inv == nil {
		return domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil, domi18n.Str("field", "inventory"))
	}
	if g == nil {
		return domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil, domi18n.Str("field", "gate"))
	}
	return nil
}

func unknownNodesAction(action string) (protocol.CallToolResult, error) {
	return protocol.CallToolResult{}, domi18n.EF(
		protocol.ErrInvalidParams,
		domi18n.KeyMCPUnknownToolAction,
		domi18n.Str("tool", protocol.ToolNameNodes),
		domi18n.BoundStr("action", action),
	)
}
