package toolutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

type MCPForwardPolicyResult struct {
	Spec            ports.ForwardSpec
	ConfineUnixRoot algebraic.Option[pathalg.LocalDir]
	RelDest         algebraic.Option[pathalg.LocalRootedDest]
}

func EnforceMCPForwardPolicy(
	spec ports.ForwardSpec,
	isControlMuxForward bool,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) (MCPForwardPolicyResult, error) {
	if !spec.IsValid() {
		return MCPForwardPolicyResult{}, fmt.Errorf("%w: forward_spec is invalid", protocol.ErrInvalidParams)
	}
	if spec.IsReverseDynamic() {
		return MCPForwardPolicyResult{}, fmt.Errorf("%w: reverse dynamic SOCKS5 forwarding is forbidden in MCP runtime: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
	}
	if spec.Direction() != ports.ForwardLocal && spec.Direction() != ports.ForwardDynamic {
		return MCPForwardPolicyResult{Spec: spec}, nil
	}
	switch spec.BindKind() {
	case ports.ForwardEndpointUnix:
		if isControlMuxForward {
			return MCPForwardPolicyResult{}, fmt.Errorf("%w: feature control_mux_local_unix is forbidden in MCP runtime: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
		}
		return confineMCPLocalUnixSpec(spec, transferRoot, artifactRoot)
	case ports.ForwardEndpointTCP:
		if err := validateLoopbackMCPBindAddr(spec.BindAddr()); err != nil {
			return MCPForwardPolicyResult{}, err
		}
		return MCPForwardPolicyResult{Spec: spec}, nil
	default:
		return MCPForwardPolicyResult{}, fmt.Errorf("%w: bind_kind is invalid", protocol.ErrInvalidParams)
	}
}

func MCPForwardBindOptions(confineUnixRoot algebraic.Option[pathalg.LocalDir]) (ports.ForwardBindOptions, error) {
	return ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
		ConfineUnixRoot:       confineUnixRoot,
	})
}

func VerifyMCPUnixPathNoSymlink(scopedFS ports.ScopedRootFS, root pathalg.LocalDir, rel pathalg.LocalRootedDest) error {
	if scopedFS == nil || !root.IsValid() || !rel.IsValid() {
		return fmt.Errorf("%w: local Unix socket forwarding in MCP requires a configured sandbox root directory: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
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
	return fmt.Errorf("%w: local Unix socket bind path must stay within the configured MCP sandbox directory: %w", gate.ErrAuthorizationDenied, err)
}

func walkNoSymlinkPrefixes(rh ports.RootHandle, segs []string) error {
	for i := range segs {
		prefixDest, err := pathalg.ParseLocalRootedDest(strings.Join(segs[:i+1], "/"))
		if err != nil {
			return fmt.Errorf("%w: local Unix socket bind path must stay within the configured MCP sandbox directory: %w", gate.ErrAuthorizationDenied, ports.ErrSymlinkRejected)
		}
		info, err := rh.Lstat(prefixDest)
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: local Unix socket bind path must stay within the configured MCP sandbox directory: %w", gate.ErrAuthorizationDenied, err)
		}
		if info.IsSymlink() || (i < len(segs)-1 && !info.IsDir()) {
			return fmt.Errorf("%w: local Unix socket bind path must stay within the configured MCP sandbox directory: %w", gate.ErrAuthorizationDenied, ports.ErrSymlinkRejected)
		}
	}
	return nil
}

func ValidateMCPCLIOptions(cliOpts option.OptionLayer) error {
	if fa, ok := cliOpts.ForwardAgentSpec().Get(); ok && fa.IsEnabled() {
		return fmt.Errorf("%w: agent forwarding is disallowed by policy: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
	}
	if cliOpts.ForwardX11().OrElse(false) {
		return fmt.Errorf("%w: X11 forwarding is disallowed by policy: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
	}
	if cliOpts.ForkAfterAuthentication().OrElse(false) {
		return fmt.Errorf("%w: feature fork_after_authentication is forbidden in MCP runtime: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
	}
	if cliOpts.PermitLocalCommand().OrElse(false) || cliOpts.LocalCommand().IsSome() {
		return fmt.Errorf("%w: feature local_command is forbidden in MCP runtime: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
	}
	return nil
}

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

func EmitMCPForwardAgentClippedDiag(ctx context.Context, sink ports.DiagnosticSink, hostLabel string) {
	if sink == nil || ctx == nil {
		return
	}
	var tidOpt algebraic.Option[security.TraceID]
	if tid, ok := trace.TraceIDFromContext(ctx); ok && tid.IsValid() {
		tidOpt = algebraic.Some(tid)
	}
	ports.EmitDiagnostic(ctx, sink, ports.DiagnosticLevelMin, "mcp", tidOpt, hostLabel,
		"inherited ForwardAgent clipped to disabled by MCP isolation policy")
}

func PlanOrPolicyHasForwardX11(connPlan plan.SealedConnectionPlan, pol option.EffectivePolicy) bool {
	if pol.IsValid() && pol.ForwardX11() {
		return true
	}
	if !connPlan.IsValid() {
		return false
	}
	for _, hop := range connPlan.Hops().Slice() {
		if hop.Transport().ForwardX11() || hop.Transport().ForwardX11Trusted() {
			return true
		}
	}
	return false
}

func EmitMCPForwardX11ClippedDiag(ctx context.Context, sink ports.DiagnosticSink, hostLabel string) {
	if sink == nil || ctx == nil {
		return
	}
	var tidOpt algebraic.Option[security.TraceID]
	if tid, ok := trace.TraceIDFromContext(ctx); ok && tid.IsValid() {
		tidOpt = algebraic.Some(tid)
	}
	ports.EmitDiagnostic(ctx, sink, ports.DiagnosticLevelMin, "mcp", tidOpt, hostLabel,
		"inherited ForwardX11 clipped to disabled by MCP isolation policy")
}

func validateLoopbackMCPBindAddr(raw string) error {
	host, _, err := net.SplitHostPort(raw)
	if err != nil || !netaddr.IsLoopbackBindHost(host) {
		return fmt.Errorf("%w: feature non_loopback_bind is forbidden in MCP runtime: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
	}
	return nil
}

func confineMCPLocalUnixSpec(
	spec ports.ForwardSpec,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) (MCPForwardPolicyResult, error) {
	roots := collectMCPSandboxRoots(transferRoot, artifactRoot)
	if len(roots) == 0 {
		return MCPForwardPolicyResult{}, fmt.Errorf("%w: local Unix socket forwarding in MCP requires a configured sandbox root directory: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
	}
	bindPath, err := pathalg.ParseLocalSourcePath(spec.BindAddr())
	if err != nil {
		return MCPForwardPolicyResult{}, fmt.Errorf("%w: local Unix socket bind path must stay within the configured MCP sandbox directory: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
	}
	confined, matchedRoot, relDest, err := resolveConfinedMCPUnixPath(bindPath, roots)
	if err != nil {
		return MCPForwardPolicyResult{}, err
	}
	rebuilt, err := ports.NewTypedForwardSpec(spec.Direction(), ports.ForwardEndpointUnix, confined, spec.TargetKind(), spec.TargetAddr())
	if err != nil {
		return MCPForwardPolicyResult{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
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
			return "", zeroDir, zeroRel, fmt.Errorf("%w: local Unix socket bind path must stay within the configured MCP sandbox directory: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
		}
		joined, err := roots[0].JoinDest(relDest)
		if err != nil {
			return "", zeroDir, zeroRel, fmt.Errorf("%w: local Unix socket bind path must stay within the configured MCP sandbox directory: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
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
	return zeroDir, zeroRel, fmt.Errorf("%w: local Unix socket bind path must stay within the configured MCP sandbox directory: %w", gate.ErrAuthorizationDenied, ports.ErrUnsupported)
}
