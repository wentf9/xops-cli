package clikit

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RememberFlags 保存显式 CLI `ssh/scp/sftp --remember [--alias <name>]` 的参数解析与校验结果（ADR-020）。
type RememberFlags struct {
	Enabled  bool
	AliasSet bool
	AliasRaw string
	NodeID   algebraic.Option[inventory.NodeID]
}

// ApplyRememberOccurrence 按单个 cliflag.Occurrence 单趟回放 `--remember` 与 `--alias` 标志。
func ApplyRememberOccurrence(occ cliflag.Occurrence, dst *RememberFlags) bool {
	if dst == nil {
		return false
	}
	switch occ.ID {
	case "remember":
		dst.Enabled = occ.BoolVal
		return true
	case "alias":
		dst.AliasSet = true
		dst.AliasRaw = strings.TrimSpace(occ.Value)
		return true
	default:
		return false
	}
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
		dst.AliasSet = true
		dst.AliasRaw = strings.TrimSpace(val)
		return true, nil
	default:
		return false, nil
	}
}

// FinalizeRememberFlags 校验 `--remember` 与 `--alias` 组合合法性并解析强类型 NodeID。
func FinalizeRememberFlags(in RememberFlags) (RememberFlags, error) {
	if !in.Enabled {
		if in.AliasSet || in.AliasRaw != "" {
			return RememberFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIRememberAliasRequiresFlag)
		}
		return in, nil
	}
	if in.AliasSet || in.AliasRaw != "" {
		id, err := inventory.ParseNodeID(in.AliasRaw)
		if err != nil {
			return RememberFlags{}, i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--alias"), i18n.BoundStr("value", in.AliasRaw))
		}
		in.NodeID = algebraic.Some(id)
	}
	return in, nil
}

// RememberConnectedTarget 在显式 CLI ssh/scp/sftp 真实建连与认证成功后，调用 Engine.RememberTarget
// 将已验证主机密钥信任的 AdHoc 目标建档为受管节点（零明文密码、拒覆写同名节点；按 ADR-021 R-M5 / R-B10 单次确定性提交：
// 仅当 MatchedAdHocProfileProvidesIdentity 为 true 时省略 User/Auth 继承模板身份，否则显式绑定实际连通用户与安全认证）。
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
		Target:          targetSpec,
		CLIOptions:      cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		return zero, err
	}
	res, err := executeRememberTarget(ctx, client, resolved, cliOpts, flags)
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

type rememberResolvedParts struct {
	origin                         inventory.NodeOrigin
	endpoint                       netaddr.Endpoint
	user                           option.Username
	auth                           inventory.AuthMethod
	hostKeyVerified                bool
	proxy                          option.ProxyRoute
	matchedProfile                 algebraic.Option[inventory.ProfileID]
	matchedProfileProvidesIdentity bool
}

func extractRememberParts(resolved engine.ResolvedTarget, cliOpts option.OptionLayer) (rememberResolvedParts, error) {
	if !resolved.IsValid() {
		return rememberResolvedParts{}, domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "resolved_target"))
	}
	hop, ok := resolved.Plan().Target()
	if !ok {
		return rememberResolvedParts{}, domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "target_hop"))
	}
	matchedProf := resolved.MatchedAdHocProfile()
	proxy, err := rememberProxyForTarget(resolved, cliOpts, matchedProf.IsSome())
	if err != nil {
		return rememberResolvedParts{}, err
	}
	return rememberResolvedParts{
		origin:                         resolved.Origin(),
		endpoint:                       hop.Endpoint(),
		user:                           hop.Username(),
		auth:                           hop.Auth(),
		hostKeyVerified:                resolved.Policy().StrictHostKeyChecking() != option.StrictHostKeyCheckingNo,
		proxy:                          proxy,
		matchedProfile:                 matchedProf,
		matchedProfileProvidesIdentity: resolved.MatchedAdHocProfileProvidesIdentity(),
	}, nil
}

func executeRememberTarget(
	ctx context.Context,
	client RememberTargetClient,
	resolved engine.ResolvedTarget,
	cliOpts option.OptionLayer,
	flags RememberFlags,
) (res engine.RememberTargetResult, err error) {
	parts, err := extractRememberParts(resolved, cliOpts)
	if err != nil {
		return res, err
	}
	return submitRememberParts(ctx, client, parts, cliOpts, flags)
}

func submitRememberParts(
	ctx context.Context,
	client RememberTargetClient,
	parts rememberResolvedParts,
	cliOpts option.OptionLayer,
	flags RememberFlags,
) (engine.RememberTargetResult, error) {
	return client.RememberTarget(ctx, buildRememberReqFromParts(parts, cliOpts, flags))
}

// buildRememberReqFromParts 按 ADR-021 R-B10（S1–S6 全矩阵）单次确定性构造 RememberTargetRequest：
// 仅当命中的 AdHocRule 模板实际提供了本次连接身份（matchedProfileProvidesIdentity == true）时省略 User/Auth；
// 其余场景（无模板、模板无 IdentityRef、INV-E2 剥离或 CLI 认证覆写）均显式携带实际连通的 User 与安全 Auth，零试错重试。
func buildRememberReqFromParts(
	parts rememberResolvedParts,
	cliOpts option.OptionLayer,
	flags RememberFlags,
) engine.RememberTargetRequest {
	req := engine.RememberTargetRequest{
		ExplicitCLI:     true,
		HostKeyVerified: parts.hostKeyVerified,
		Origin:          parts.origin,
		NodeID:          flags.NodeID,
		Endpoint:        parts.endpoint,
		Proxy:           parts.proxy,
		Options:         cliOpts.WithoutEntityTargetAndProxyFields(),
	}
	if matchedProf, hasProf := parts.matchedProfile.Get(); hasProf {
		req.Profiles = []inventory.ProfileID{matchedProf}
		if parts.matchedProfileProvidesIdentity {
			return req
		}
	}
	auth := filterSafeRememberAuth(parts.auth)
	if auth == nil {
		auth = parts.auth
	}
	req.User = parts.user
	req.Auth = auth
	return req
}

func rememberProxyForTarget(resolved engine.ResolvedTarget, cliOpts option.OptionLayer, hasMatchedProfile bool) (option.ProxyRoute, error) {
	if hasMatchedProfile {
		cliProxy := cliOpts.Proxy()
		if cliProxy == nil || option.EqualProxyRoute(cliProxy, option.NewProxyUnset()) {
			return nil, nil
		}
	}
	return canonicalizeRememberProxy(resolved)
}

// canonicalizeRememberProxy 保留 resolved.Policy().Proxy()，
// 并按 resolved.Plan().Hops() 尾段与 ProxyJumpChain 的 1:1 位置对齐关系将已命中托管节点的跳板
// （含同 IP 多端口/多用户、Host ID/别名与大写 FQDN）精确改写为规范符号 NodeID，确保入库通过 ValidateProxyDAG。
func canonicalizeRememberProxy(resolved engine.ResolvedTarget) (option.ProxyRoute, error) {
	proxy := resolved.Policy().Proxy()
	jc, ok := proxy.(*option.ProxyJumpChain)
	if !ok || !jc.IsValid() {
		return proxy, nil
	}
	planHops := resolved.Plan().Hops().Slice()
	jcHops := jc.Hops().Slice()
	if len(planHops) <= len(jcHops) {
		return proxy, nil
	}
	// expandUpstreamJumps 将 jcHops 展开至 planHops 末跳之前的最后 len(jcHops) 个上游槽位，按索引 1:1 对齐。
	aligned := planHops[len(planHops)-1-len(jcHops) : len(planHops)-1]
	pos := 0
	rewritten, _, err := option.RewriteProxyJumpHops(jc, func(host string) (string, bool) {
		if pos >= len(aligned) {
			return "", false
		}
		ph := aligned[pos]
		pos++
		return canonicalizeAlignedJumpHop(ph, host)
	})
	return rewritten, err
}

func canonicalizeAlignedJumpHop(ph plan.HopSpec, rawHost string) (string, bool) {
	label := ph.NodeID()
	if label == "" || label == rawHost || inventory.IsBareIPLiteral(label) {
		return "", false
	}
	if !ph.Origin().IsPersistedInventory() {
		return "", false
	}
	return label, true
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
