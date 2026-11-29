package toolutil

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

// MCPForwardPolicyResult 封装经 MCP 隧道物理隔离策略收敛后的转发规格、内核沙箱根与根内相对目标路径（ADR-019 v2.2 S3-Q4b）。
type MCPForwardPolicyResult struct {
	Spec            ports.ForwardSpec
	ConfineUnixRoot algebraic.Option[pathalg.LocalDir]
	RelDest         algebraic.Option[pathalg.LocalRootedDest]
}

// EnforceMCPForwardPolicy 强制执行 ADR-019 v2.2 A3/S3-Q4b 的 MCP 隧道物理隔离边界（零 OS/osfs 直接调用）：
//   - 物理拒绝 -R 反向动态 SOCKS5（ForwardRemote 且无固定目标），阻断客户端侧 SSRF 扩大面；
//   - 对 -L 与 -D 本地 Unix 套接字绑定：在 control_mux（mux_action="forward"）下物理拒绝（代理侧统一走 start_forward），
//     在 start_forward / cancel 下严格收敛于已配置的受控沙箱目录（TransferRoot / ArtifactRoot）内并返还 ConfineUnixRoot 与 RelDest；
//   - 对 -L 与 -D 本地 TCP 绑定：仅允许回环地址（127.0.0.0/8、::1、localhost），拒绝 "" / "*" / 0.0.0.0 / :: 及任何非回环主机。
func EnforceMCPForwardPolicy(
	spec ports.ForwardSpec,
	isControlMuxForward bool,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) (MCPForwardPolicyResult, error) {
	if !spec.IsValid() {
		return MCPForwardPolicyResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_spec"))
	}
	if spec.IsReverseDynamic() {
		return MCPForwardPolicyResult{}, domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPTunnelRevDynamicForbid)
	}
	if spec.Direction() != ports.ForwardLocal && spec.Direction() != ports.ForwardDynamic {
		return MCPForwardPolicyResult{Spec: spec}, nil
	}
	switch spec.BindKind() {
	case ports.ForwardEndpointUnix:
		if isControlMuxForward {
			return MCPForwardPolicyResult{}, domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPFeatureForbidden, domi18n.Str("feature", "control_mux_local_unix"))
		}
		return confineMCPLocalUnixSpec(spec, transferRoot, artifactRoot)
	case ports.ForwardEndpointTCP:
		if err := validateLoopbackMCPBindAddr(spec.BindAddr()); err != nil {
			return MCPForwardPolicyResult{}, err
		}
		return MCPForwardPolicyResult{Spec: spec}, nil
	default:
		return MCPForwardPolicyResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "bind_kind"))
	}
}

// MCPForwardBindOptions 返回 MCP 边界强制锁定的不可变转发绑定策略：
// 始终禁用非回环 GatewayPorts、显式强制 StreamLocalBindUnlink=false，并透传可选 ConfineUnixRoot 纳入两步审批与 osfs 内核沙箱绑定。
func MCPForwardBindOptions(confineUnixRoot algebraic.Option[pathalg.LocalDir]) (ports.ForwardBindOptions, error) {
	return ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
		ConfineUnixRoot:       confineUnixRoot,
	})
}

// VerifyMCPUnixPathNoSymlink 在触发两步审批挑战前经 ports.ScopedRootFS（0 OperatorReadFS）逐段 Lstat 预检
// 沙箱内已有祖先目录与叶节点，阻断任何符号链接或非目录祖先逃逸（ADR-019 v2.2 S3-Q4b）。
func VerifyMCPUnixPathNoSymlink(scopedFS ports.ScopedRootFS, root pathalg.LocalDir, rel pathalg.LocalRootedDest) error {
	if scopedFS == nil || !root.IsValid() || !rel.IsValid() {
		return domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPTunnelUnixRootMissing)
	}
	segs := strings.Split(rel.String(), "/")
	err := scopedFS.WithRoot(root, func(rh ports.RootHandle) error {
		return walkNoSymlinkPrefixes(rh, segs)
	})
	if err == nil || errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if errors.Is(err, gate.ErrAuthorizationDenied) {
		return err
	}
	return domi18n.WrapS(gate.ErrAuthorizationDenied, err, domi18n.KeyMCPTunnelUnixOutsideRoot)
}

func walkNoSymlinkPrefixes(rh ports.RootHandle, segs []string) error {
	for i := range segs {
		prefixDest, err := pathalg.ParseLocalRootedDest(strings.Join(segs[:i+1], "/"))
		if err != nil {
			return domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrSymlinkRejected, domi18n.KeyMCPTunnelUnixOutsideRoot)
		}
		info, err := rh.Lstat(prefixDest)
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		if err != nil {
			return domi18n.WrapS(gate.ErrAuthorizationDenied, err, domi18n.KeyMCPTunnelUnixOutsideRoot)
		}
		if info.IsSymlink() || (i < len(segs)-1 && !info.IsDir()) {
			return domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrSymlinkRejected, domi18n.KeyMCPTunnelUnixOutsideRoot)
		}
	}
	return nil
}

// ValidateMCPCLIOptions 在 MCP 目标解析入口物理拦截显式 ForwardAgent、ForkAfterAuthentication 与 LocalCommand 选项。
func ValidateMCPCLIOptions(cliOpts option.OptionLayer) error {
	if fa, ok := cliOpts.ForwardAgentSpec().Get(); ok && fa.IsEnabled() {
		return domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyUCSessForwardAgentDisallowed)
	}
	if cliOpts.ForkAfterAuthentication().OrElse(false) {
		return domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPFeatureForbidden, domi18n.Str("feature", "fork_after_authentication"))
	}
	if cliOpts.PermitLocalCommand().OrElse(false) || cliOpts.LocalCommand().IsSome() {
		return domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPFeatureForbidden, domi18n.Str("feature", "local_command"))
	}
	return nil
}

// PlanOrPolicyHasForwardAgent 报告生效策略或已编译多跳连接计划中任意一跳是否继承启用了 ForwardAgent。
func PlanOrPolicyHasForwardAgent(connPlan plan.SealedConnectionPlan, pol option.EffectivePolicy) bool {
	if pol.IsValid() && pol.ForwardAgent() {
		return true
	}
	if !connPlan.IsValid() {
		return false
	}
	for _, hop := range connPlan.Hops().Slice() {
		if hop.Transport().ForwardAgent() {
			return true
		}
	}
	return false
}

// EmitMCPForwardAgentClippedDiag 在不持锁边界向可选 DiagnosticSink 发出 MCP 裁剪配置继承 ForwardAgent 的脱敏警告。
func EmitMCPForwardAgentClippedDiag(ctx context.Context, sink ports.DiagnosticSink, hostLabel string) {
	if sink == nil || ctx == nil {
		return
	}
	var tidOpt algebraic.Option[security.TraceID]
	if tid, ok := trace.TraceIDFromContext(ctx); ok && tid.IsValid() {
		tidOpt = algebraic.Some(tid)
	}
	rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     ports.DiagnosticLevelMin,
		Scope:     "mcp",
		TraceID:   tidOpt,
		HostLabel: hostLabel,
		Message:   "inherited ForwardAgent clipped to disabled by MCP isolation policy",
	})
	if err == nil {
		sink.Emit(ctx, rec)
	}
}

func validateLoopbackMCPBindAddr(raw string) error {
	host, _, err := net.SplitHostPort(raw)
	if err != nil || host == "" || host == "*" {
		return domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPFeatureForbidden, domi18n.Str("feature", "non_loopback_bind"))
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" || !addr.IsLoopback() {
		return domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPFeatureForbidden, domi18n.Str("feature", "non_loopback_bind"))
	}
	return nil
}

func confineMCPLocalUnixSpec(
	spec ports.ForwardSpec,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) (MCPForwardPolicyResult, error) {
	roots := collectMCPSandboxRoots(transferRoot, artifactRoot)
	if len(roots) == 0 {
		return MCPForwardPolicyResult{}, domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPTunnelUnixRootMissing)
	}
	bindPath, err := pathalg.ParseLocalSourcePath(spec.BindAddr())
	if err != nil {
		return MCPForwardPolicyResult{}, domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPTunnelUnixOutsideRoot)
	}
	confined, matchedRoot, relDest, err := resolveConfinedMCPUnixPath(bindPath, roots)
	if err != nil {
		return MCPForwardPolicyResult{}, err
	}
	rebuilt, err := ports.NewTypedForwardSpec(spec.Direction(), ports.ForwardEndpointUnix, confined, spec.TargetKind(), spec.TargetAddr())
	if err != nil {
		return MCPForwardPolicyResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	return MCPForwardPolicyResult{
		Spec:            rebuilt,
		ConfineUnixRoot: algebraic.Some(matchedRoot),
		RelDest:         algebraic.Some(relDest),
	}, nil
}

func resolveConfinedMCPUnixPath(
	bindPath pathalg.LocalSourcePath,
	roots []pathalg.LocalDir,
) (string, pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	var zeroDir pathalg.LocalDir
	var zeroRel pathalg.LocalRootedDest
	if !bindPath.IsAbs() {
		relDest, err := pathalg.ParseLocalRootedDest(bindPath.String())
		if err != nil {
			return "", zeroDir, zeroRel, domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPTunnelUnixOutsideRoot)
		}
		joined, err := roots[0].JoinDest(relDest)
		if err != nil {
			return "", zeroDir, zeroRel, domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPTunnelUnixOutsideRoot)
		}
		return joined.String(), roots[0], relDest, nil
	}
	matchedRoot, relDest, err := matchMCPUnixSandboxRoot(bindPath, roots)
	if err != nil {
		return "", zeroDir, zeroRel, err
	}
	return bindPath.String(), matchedRoot, relDest, nil
}

func collectMCPSandboxRoots(transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir]) []pathalg.LocalDir {
	var out []pathalg.LocalDir
	for _, opt := range []algebraic.Option[pathalg.LocalDir]{transferRoot, artifactRoot} {
		if dir, ok := opt.Get(); ok && isUsableMCPSandboxRoot(dir) {
			out = append(out, dir)
		}
	}
	return out
}

func isUsableMCPSandboxRoot(dir pathalg.LocalDir) bool {
	if !dir.IsValid() || !dir.IsAbs() {
		return false
	}
	raw := dir.String()
	// 禁止将整个 POSIX "/"、当前目录 "." 或 Windows 裸盘符根目录 "C:/" 作为 MCP 套接字沙箱根。
	if raw == "/" || raw == "." || (dir.Kind() == pathalg.LocalPathWindowsDrive && len(raw) <= 3) {
		return false
	}
	return true
}

func matchMCPUnixSandboxRoot(candidate pathalg.LocalSourcePath, roots []pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	var zeroDir pathalg.LocalDir
	var zeroRel pathalg.LocalRootedDest
	cand := candidate.String()
	candDrive, _ := candidate.Drive()
	for _, root := range roots {
		if !root.IsAbs() || root.Kind() != candidate.Kind() {
			continue
		}
		if root.Kind() == pathalg.LocalPathWindowsDrive {
			if rDrive, _ := root.Drive(); rDrive != candDrive {
				continue
			}
		}
		prefix := root.String() + "/"
		if strings.HasPrefix(cand, prefix) && len(cand) > len(prefix) {
			rel, err := pathalg.ParseLocalRootedDest(cand[len(prefix):])
			if err == nil {
				return root, rel, nil
			}
		}
	}
	return zeroDir, zeroRel, domi18n.WrapS(gate.ErrAuthorizationDenied, ports.ErrUnsupported, domi18n.KeyMCPTunnelUnixOutsideRoot)
}
