package sessplan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// ValidateForwardSpecAndBindOpts 校验隧道转发规格、可选绑定选项与 ForwarderPort 可用性（ADR-019 A1）：
// 100% 隧道（含 L3 TUN）经 ForwarderPort 路由，L2 TUNModeEthernet 提前失败关闭返回 ports.ErrUnsupported。
func ValidateForwardSpecAndBindOpts(
	spec ports.ForwardSpec,
	bindOpt algebraic.Option[ports.ForwardBindOptions],
	hasForwarder bool,
) (ports.ForwardBindOptions, error) {
	var zero ports.ForwardBindOptions
	if !spec.IsValid() {
		return zero, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardSpec"))
	}
	if err := RejectUnsupportedTUNSpec(spec); err != nil {
		return zero, err
	}
	bindOpts := ports.DefaultForwardBindOptions()
	if opt, hasOpt := bindOpt.Get(); hasOpt {
		if !opt.IsValid() {
			return zero, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "BindOptions"))
		}
		bindOpts = opt
	}
	if !hasForwarder {
		return zero, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ForwarderPort"))
	}
	return bindOpts, nil
}

// RejectUnsupportedTUNSpec 提前失败关闭拒绝 L2 TUNModeEthernet（ADR-019 A1）。
func RejectUnsupportedTUNSpec(spec ports.ForwardSpec) error {
	if ts, hasTUN := spec.TUN().Get(); hasTUN && ts.Mode() == ports.TUNModeEthernet {
		return domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "tun_ethernet"))
	}
	return nil
}

// NormalizeMuxForwards 归一化 -O forward/cancel 的单条或批量转发规格切片，拒绝互斥冲突、空集、非法项与 L2 TUN。
func NormalizeMuxForwards(action ports.MuxControlAction, single algebraic.Option[ports.ForwardSpec], batch []ports.ForwardSpec) ([]ports.ForwardSpec, error) {
	if action != ports.MuxActionForward && action != ports.MuxActionCancel {
		if single.IsSome() || len(batch) > 0 {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forwards"))
		}
		return nil, nil
	}
	out, err := collectMuxForwards(single, batch)
	if err != nil {
		return nil, err
	}
	if err := validateMuxForwardList(action, out); err != nil {
		return nil, err
	}
	return out, nil
}

func collectMuxForwards(single algebraic.Option[ports.ForwardSpec], batch []ports.ForwardSpec) ([]ports.ForwardSpec, error) {
	if single.IsSome() && len(batch) > 0 {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Forward"), domi18n.Str("second", "Forwards"))
	}
	if fwd, ok := single.Get(); ok {
		return []ports.ForwardSpec{fwd}, nil
	}
	if len(batch) == 0 {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "forwards"))
	}
	return slices.Clone(batch), nil
}

func validateMuxForwardList(action ports.MuxControlAction, specs []ports.ForwardSpec) error {
	for i, sp := range specs {
		if !sp.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "forwards"), domi18n.Int("index", i))
		}
		if action == ports.MuxActionForward {
			if err := RejectUnsupportedTUNSpec(sp); err != nil {
				return err
			}
		}
	}
	return nil
}

// BuildBatchMuxForwardGateParams 为单条或批量 -O forward/cancel 构造确定性门控绑定参数并折叠最高风险等级。
func BuildBatchMuxForwardGateParams(action ports.MuxControlAction, specs []ports.ForwardSpec, exitOnFailure bool) (map[string]string, security.RiskLevel) {
	extra := map[string]string{"action": action.String()}
	risk := security.RiskModerate
	if len(specs) == 1 {
		AppendForwardSpecBindingParams(extra, specs[0], "forward_direction", "tun_local", "tun_remote")
		if action == ports.MuxActionForward {
			risk = DefaultForwardRisk(specs[0], ports.DefaultForwardBindOptions())
		}
		return extra, risk
	}
	extra["batch_count"] = strconv.Itoa(len(specs))
	extra["exit_on_forward_failure"] = strconv.FormatBool(exitOnFailure)
	h := sha256.New()
	for i, sp := range specs {
		prefix := "forward_" + strconv.Itoa(i) + "_"
		AppendPrefixedForwardSpecParams(extra, prefix, sp, "direction", "tun_local", "tun_remote")
		if action == ports.MuxActionForward {
			risk = risk.Join(DefaultForwardRisk(sp, ports.DefaultForwardBindOptions()))
		}
		_, _ = fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s\n", i, sp.Direction(), sp.BindKind(), sp.BindAddr(), sp.TargetKind(), sp.TargetAddr())
	}
	extra["batch_digest"] = hex.EncodeToString(h.Sum(nil))
	return extra, risk
}

// BuildBatchMuxItemBinding 为批量 -O forward/cancel 中的单条提交或 LIFO 回滚经 plan.BindPlanTarget 构造逐条 OperationBinding。
func BuildBatchMuxItemBinding(
	connPlan plan.SealedConnectionPlan,
	_ plan.HopSpec,
	nodeID string,
	sockPath pathalg.LocalSourcePath,
	wireAction ports.MuxControlAction,
	auditAction string,
	idx int,
	spec ports.ForwardSpec,
) (security.OperationBinding, error) {
	params := map[string]string{
		"socket_path": sockPath.String(),
		"batch_index": strconv.Itoa(idx),
		"action":      wireAction.String(),
	}
	AppendForwardSpecBindingParams(params, spec, "forward_direction", "tun_local", "tun_remote")
	boundSpec, err := plan.BindPlanTarget(connPlan, nodeID, security.OperationBindingSpec{
		Capability: security.CapabilityTunnel,
		Tool:       "ssh",
		Action:     auditAction,
		Parameters: params,
	})
	if err != nil {
		return ZeroVal[security.OperationBinding](), err
	}
	return security.NewOperationBinding(boundSpec)
}

// FormatMuxConnInfoDetail 将只读 MuxConnInfo 快照格式化为紧凑规范英文摘要，供 ControlMux(-O conninfo) 填充响应明细。
func FormatMuxConnInfoDetail(info ports.MuxConnInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "pid=%d endpoint=%s hops=%d uptime=%s idle=%s persist=%s",
		info.MasterPID(), info.Endpoint().String(), info.HopCount(), info.Uptime().String(), info.Idle().String(), info.Persist().String())
	if u, ok := info.User().Get(); ok && u.IsValid() {
		fmt.Fprintf(&b, " user=%s", u.String())
	}
	return b.String()
}

// FormatMuxChannelsDetail 将只读 ActiveChannelSnapshot 快照格式化为紧凑规范英文摘要，供 ControlMux(-O channels) 填充响应明细。
func FormatMuxChannelsDetail(snap ports.ActiveChannelSnapshot) string {
	return fmt.Sprintf("sessions=%d forwards=%d forward_conns=%d", snap.ActiveSessions(), len(snap.Forwards()), snap.ActiveForwardConns())
}

// PrepareMuxOpTarget 解析多路复用控制操作对应的目标跳板、节点标识、有效套接字路径与生效主控模式。
func PrepareMuxOpTarget(
	connPlan plan.SealedConnectionPlan,
	explicitNodeID string,
	sockOpt algebraic.Option[pathalg.LocalSourcePath],
	env ports.EnvPort,
) (zh plan.HopSpec, nodeID string, zp pathalg.LocalSourcePath, eff option.ControlMasterMode, err error) {
	targetHop, nodeID, err := ResolvePlanTargetAndNode(connPlan, explicitNodeID)
	if err != nil {
		return zh, "", zp, option.ControlMasterNo, err
	}
	cp := targetHop.Transport().ControlPolicy()
	if cp.IsDisabled() {
		return zh, "", zp, option.ControlMasterNo, domi18n.EF(ErrControlMasterDisabled, domi18n.KeyUCSessMuxDisabledInfo, domi18n.Str("mode", "none"))
	}
	eff = cp.EffectiveMaster()
	if p, ok := sockOpt.Get(); ok {
		if !cp.Path().IsEnabled() {
			eff = cp.Master()
		}
		if !p.IsValid() {
			return zh, "", zp, option.ControlMasterNo, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SocketPath"))
		}
		return targetHop, nodeID, p, eff, nil
	}
	sockPath, err := ExpandControlPath(targetHop, cp.Path(), env)
	return targetHop, nodeID, sockPath, eff, err
}
