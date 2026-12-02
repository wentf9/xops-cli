// Package nodeops 为 core/internal/mcpruntime/tools 提供 MCP nodes 工具的独立查询、诊断与导入子操作实现。
//
// 本包归属 LayerCoreMCPRuntime 内部叶包，恪守与父包 tools 一致的安全与架构不变量：
//   - 物理禁止引用 ports.OperatorReadFS、core/osfs、core/internal/sshnet/** 与 core/internal/pool；
//   - 所有只读单节点查询与目标解析均经单次离线预查并收口至 gate.WithAuthorized[CapInspect]，
//     消除 TOCTOU 与存在性预言机并确保 guardrail.node_overrides 一致生效；
//   - 全包 0 init()、0 可变包级 var、0 裸 go、0 nolint 豁免。
package nodeops

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/option"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

// ResolveTargetFunc 表示由父包 tools.Registry 注入的 MCP 沙箱化目标解析入口
// （强制 AllowDNSResolve=false、裁剪继承 ForwardAgent 并复用注册表诊断汇点）。
type ResolveTargetFunc func(ctx context.Context, target string, cliOpts option.OptionLayer) (ucinv.ResolvedTarget, error)
