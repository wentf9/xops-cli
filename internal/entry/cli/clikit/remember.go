package clikit

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RememberFlags 保存显式 CLI `ssh/scp/sftp --remember [--alias <name>]` 的参数解析与校验结果（ADR-020）。
type RememberFlags struct {
	Enabled  bool
	AliasRaw string
	NodeID   algebraic.Option[inventory.NodeID]
}

// ParseRememberLongFlag 解析 `--remember` 与 `--alias <name>` 长选项；未命中时返回 handled=false。
func ParseRememberLongFlag(cur *FlagCursor, name, inlineVal string, hasEq bool, dst *RememberFlags) (bool, error) {
	switch name {
	case "remember":
		v, err := ParseOptionalBool(name, inlineVal, hasEq)
		dst.Enabled = v
		return true, err
	case "alias":
		val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return true, err
		}
		dst.AliasRaw = strings.TrimSpace(val)
		return true, nil
	default:
		return false, nil
	}
}

// FinalizeRememberFlags 校验 `--remember` 与 `--alias` 组合合法性并解析强类型 NodeID。
func FinalizeRememberFlags(in RememberFlags) (RememberFlags, error) {
	if !in.Enabled {
		if in.AliasRaw != "" {
			return RememberFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIRememberAliasRequiresFlag)
		}
		return in, nil
	}
	if in.AliasRaw != "" {
		id, err := inventory.ParseNodeID(in.AliasRaw)
		if err != nil {
			return RememberFlags{}, i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--alias"), i18n.BoundStr("value", in.AliasRaw))
		}
		in.NodeID = algebraic.Some(id)
	}
	return in, nil
}

// RememberConnectedTarget 在显式 CLI ssh/scp/sftp 真实建连与认证成功后，调用 Engine.RememberTarget
// 将已验证主机密钥信任的 AdHoc / OpenSSHVirtual 目标建档为受管节点（零明文密码、拒覆写同名节点）。
func RememberConnectedTarget(
	ctx context.Context,
	rt *Runtime,
	runner SessionRunner,
	targetSpec string,
	cliOpts option.OptionLayer,
	flags RememberFlags,
	jsonOut bool,
) (engine.RememberTargetResult, error) {
	var zero engine.RememberTargetResult
	if !flags.Enabled {
		return zero, nil
	}
	client, ok := runner.(RememberTargetClient)
	if !ok {
		return zero, i18n.EF(ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "RememberTargetClient"))
	}
	resolved, err := client.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:              targetSpec,
		CLIOptions:          cliOpts,
		AllowDNSResolve:     true,
		AllowFullAdHocTier4: true,
	})
	if err != nil {
		return zero, err
	}
	req, err := buildRememberTargetReq(resolved, targetSpec, cliOpts, flags)
	if err != nil {
		return zero, err
	}
	res, err := client.RememberTarget(ctx, req)
	if err != nil {
		return zero, err
	}
	if !jsonOut && rt != nil {
		loc := rt.Loc()
		rt.WriteErr(loc.T(
			i18n.KeyCLIRememberSaved,
			i18n.BoundStr("node", res.Node().ID().String()),
			i18n.BoundStr("host", res.Host().ID().String()),
			i18n.BoundStr("identity", res.Identity().ID().String()),
			i18n.BoundStr("rev", res.Mutation().Revision().String()),
		))
	}
	return res, nil
}

func buildRememberTargetReq(
	resolved engine.ResolvedTarget,
	targetSpec string,
	cliOpts option.OptionLayer,
	flags RememberFlags,
) (engine.RememberTargetRequest, error) {
	if !resolved.IsValid() {
		return engine.RememberTargetRequest{}, domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "resolved_target"))
	}
	hop, ok := resolved.Plan().Target()
	if !ok {
		return engine.RememberTargetRequest{}, domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "target_hop"))
	}
	nodeID, err := resolveRememberNodeID(flags, resolved.NodeID(), targetSpec, hop.Endpoint().Host().String())
	if err != nil {
		return engine.RememberTargetRequest{}, err
	}
	auth := filterSafeRememberAuth(hop.Auth())
	if auth == nil {
		auth = hop.Auth()
	}
	return engine.RememberTargetRequest{
		ExplicitCLI:     true,
		HostKeyVerified: resolved.Policy().StrictHostKeyChecking() != option.StrictHostKeyCheckingNo,
		Origin:          resolved.Origin(),
		NodeID:          nodeID,
		Endpoint:        hop.Endpoint(),
		User:            hop.Username(),
		Auth:            auth,
		Options:         cliOpts,
	}, nil
}

// filterSafeRememberAuth 从目标解析生成的认证链中过滤掉非 BatchMode 默认附加的惰性密码/键盘交互认证，
// 仅保留受信任的密钥/Agent 方法；若原链不含任何安全密钥方法则返回 nil（交由核心 fail-closed 拒载）。
func filterSafeRememberAuth(auth inventory.AuthMethod) inventory.AuthMethod {
	var safe []inventory.AuthMethod
	if !collectSafeRememberAuthMethods(auth, &safe) || len(safe) == 0 {
		return nil
	}
	if len(safe) == 1 {
		return safe[0]
	}
	comp, err := inventory.NewAuthComposite(algebraic.NewNonEmpty(safe[0], safe[1:]...))
	if err != nil {
		return safe[0]
	}
	return comp
}

func collectSafeRememberAuthMethods(auth inventory.AuthMethod, dst *[]inventory.AuthMethod) bool {
	switch m := auth.(type) {
	case *inventory.AuthAgent:
		appendIfValidRememberAuth(m, m != nil && m.IsValid(), dst)
		return true
	case *inventory.AuthPrivateKey:
		appendIfValidRememberAuth(m, m != nil && m.IsValid(), dst)
		return true
	case *inventory.AuthComposite:
		return collectCompositeRememberAuth(m, dst)
	case *inventory.AuthPassword, *inventory.AuthKeyboardInteractive:
		return true
	default:
		return false
	}
}

func appendIfValidRememberAuth(m inventory.AuthMethod, ok bool, dst *[]inventory.AuthMethod) {
	if ok {
		*dst = append(*dst, m)
	}
}

func collectCompositeRememberAuth(m *inventory.AuthComposite, dst *[]inventory.AuthMethod) bool {
	if m == nil || !m.IsValid() {
		return false
	}
	for _, sub := range m.Methods() {
		if !collectSafeRememberAuthMethods(sub, dst) {
			return false
		}
	}
	return true
}

func resolveRememberNodeID(flags RememberFlags, resolvedID, targetSpec, hostStr string) (out inventory.NodeID, err error) {
	if id, ok := flags.NodeID.Get(); ok {
		return id, nil
	}
	candidates := []string{
		strings.TrimSpace(resolvedID),
		stripTargetUserPort(targetSpec),
		strings.TrimSpace(hostStr),
	}
	for _, raw := range candidates {
		if sanitized := sanitizeNodeIDCandidate(raw); sanitized != "" {
			if id, pErr := inventory.ParseNodeID(sanitized); pErr == nil {
				return id, nil
			}
		}
	}
	return out, i18n.EF(ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--alias"), i18n.BoundStr("value", targetSpec))
}

func stripTargetUserPort(raw string) string {
	s := strings.TrimSpace(raw)
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end > 1 {
			return s[1:end]
		}
	}
	if colon := strings.LastIndexByte(s, ':'); colon > 0 && !strings.Contains(s[:colon], ":") {
		return s[:colon]
	}
	return s
}

func sanitizeNodeIDCandidate(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-.")
}
