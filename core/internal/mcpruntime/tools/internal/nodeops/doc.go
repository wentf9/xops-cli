// Package nodeops 提供 MCP nodes 工具的查询、变更与标签操作辅助。
package nodeops

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

type ResolveTargetFunc func(ctx context.Context, target string, cliOpts option.OptionLayer) (ucinv.ResolvedTarget, error)

func gateHaltedOrClientCancelErr(ctx context.Context) error {
	return session.GateHaltedOrClientCancelErr(ctx)
}

func requireInvGate(inv *ucinv.Service, g gate.Authorizer) error {
	if inv == nil {
		return fmt.Errorf("%w: inventory must not be nil", protocol.ErrInvalidParams)
	}
	if g == nil {
		return fmt.Errorf("%w: gate must not be nil", protocol.ErrInvalidParams)
	}
	return nil
}

func unknownNodesAction(action string) (protocol.CallToolResult, error) {
	return protocol.CallToolResult{}, fmt.Errorf("%w: unknown action %s for MCP tool %s", protocol.ErrInvalidParams, action, protocol.ToolNameNodes)
}
