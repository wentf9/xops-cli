package invmutate

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

// DoctorRawFinding 承载纯检查子模块产出的结构化诊断条目（Severity: 1=Info, 2=Warn, 3=Error）。
type DoctorRawFinding struct {
	Severity uint8
	Code     string
	Subject  string
	Msg      domi18n.Message
	Cause    error
}

const (
	DoctorSevInfo  uint8 = 1
	DoctorSevWarn  uint8 = 2
	DoctorSevError uint8 = 3

	// maxWildcardOpenSSHJumpExpansions 仅限制 BFS 新展开的通配符/Match OpenSSH 跳板数量（与字面量虚拟主机基数无关）。
	maxWildcardOpenSSHJumpExpansions = 256
)

// CollectExpandedOpenSSHJumpNodes 收集全部字面量 OpenSSH 虚拟主机，并对托管节点、字面量虚拟主机与全局 options.proxy
// 中引用到的通配符/Match OpenSSH 跳板执行有界 BFS ResolveTier4Match 展开；
// 读写与导入路径统一经此单一真源校验，遇到上下文取消、OpenSSH 源错误或通配展开超限时均显式失败关闭（零静默截断）。
func CollectExpandedOpenSSHJumpNodes(
	ctx context.Context,
	src ports.OpenSSHConfigSource,
	globalProxy option.ProxyRoute,
	nodeSets ...[]inventory.Node,
) ([]inventory.OpenSSHJumpNode, error) {
	if src == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vhs, err := src.ListVirtualHosts(ctx)
	if err != nil {
		return nil, err
	}
	return ExpandOpenSSHJumpNodesFromVirtualHosts(ctx, src, vhs, globalProxy, nodeSets...)
}

// ExpandOpenSSHJumpNodesFromVirtualHosts 复用已读取的虚拟主机切片执行通配符 OpenSSH 跳板 BFS 展开（供 Doctor 避免重复调用 ListVirtualHosts）。
func ExpandOpenSSHJumpNodesFromVirtualHosts(
	ctx context.Context,
	src ports.OpenSSHConfigSource,
	vhs []ports.OpenSSHVirtualHost,
	globalProxy option.ProxyRoute,
	nodeSets ...[]inventory.Node,
) ([]inventory.OpenSSHJumpNode, error) {
	if src == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base, err := invresolve.VirtualHostsToJumpNodes(vhs)
	if err != nil {
		return nil, err
	}
	return expandWildcardOpenSSHJumps(ctx, src, base, globalProxy, nodeSets...)
}

func expandWildcardOpenSSHJumps(
	ctx context.Context,
	src ports.OpenSSHConfigSource,
	base []inventory.OpenSSHJumpNode,
	globalProxy option.ProxyRoute,
	nodeSets ...[]inventory.Node,
) ([]inventory.OpenSSHJumpNode, error) {
	matcher, ok := src.(ports.MatchingOpenSSHConfigSource)
	if !ok {
		return base, nil
	}
	known := collectKnownJumpSymbols(base, nodeSets...)
	queued := make(map[string]bool)
	queue := seedUnknownJumpHopQueue(base, globalProxy, known, queued, nodeSets...)
	out := slices.Clone(base)
	expanded := 0
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hopName := queue[0]
		queue = queue[1:]
		jn, nextHops, rErr := resolveOneWildcardOpenSSHJump(ctx, matcher, hopName, known)
		if rErr != nil {
			return nil, rErr
		}
		if !jn.IsValid() {
			continue
		}
		expanded++
		if expanded > maxWildcardOpenSSHJumpExpansions {
			return nil, domi18n.WrapS(
				ports.ErrLimitExceeded, invresolve.ErrProxyJumpDepthExceeded,
				domi18n.KeyUCInvPlanHopsLimit,
				domi18n.Int("count", expanded),
				domi18n.Int("limit", maxWildcardOpenSSHJumpExpansions),
			)
		}
		out = append(out, jn)
		queue = appendUniqueUnknownHops(queue, nextHops, known, queued)
	}
	return out, nil
}

func collectKnownJumpSymbols(base []inventory.OpenSSHJumpNode, nodeSets ...[]inventory.Node) map[string]bool {
	known := make(map[string]bool, len(base)+16)
	for _, nodes := range nodeSets {
		for _, n := range nodes {
			known[n.ID().String()] = true
			for _, a := range n.Aliases() {
				known[a.String()] = true
			}
		}
	}
	for _, j := range base {
		known[j.Alias()] = true
	}
	return known
}

func seedUnknownJumpHopQueue(
	base []inventory.OpenSSHJumpNode,
	globalProxy option.ProxyRoute,
	known, queued map[string]bool,
	nodeSets ...[]inventory.Node,
) []string {
	var queue []string
	for _, nodes := range nodeSets {
		for _, n := range nodes {
			queue = appendUniqueUnknownHops(queue, invresolve.ProxyJumpHopHosts(n.Proxy()), known, queued)
		}
	}
	for _, j := range base {
		queue = appendUniqueUnknownHops(queue, invresolve.ProxyJumpHopHosts(j.Proxy()), known, queued)
	}
	queue = appendUniqueUnknownHops(queue, invresolve.ProxyJumpHopHosts(globalProxy), known, queued)
	return queue
}

func appendUniqueUnknownHops(queue, hops []string, known, queued map[string]bool) []string {
	for _, hop := range hops {
		if hop == "" || known[hop] || queued[hop] {
			continue
		}
		queued[hop] = true
		queue = append(queue, hop)
	}
	return queue
}

func resolveOneWildcardOpenSSHJump(
	ctx context.Context,
	matcher ports.MatchingOpenSSHConfigSource,
	hopName string,
	known map[string]bool,
) (jn inventory.OpenSSHJumpNode, nextHops []string, err error) {
	if known[hopName] {
		return jn, nil, nil
	}
	known[hopName] = true
	orig, err := option.ParseOriginalHost(hopName)
	if err != nil {
		// 非 OpenSSH 主机语法（如纯数字托管别名）不参与通配符 OpenSSH 匹配。
		return jn, nil, nil
	}
	res, err := matcher.ResolveTier4Match(ctx, orig, algebraic.None[netaddr.Endpoint](), ports.Tier4ResolveOptions{})
	if err != nil {
		return jn, nil, err
	}
	if !res.MatchedExplicitHost() {
		return jn, nil, nil
	}
	node, err := inventory.NewOpenSSHJumpNode(hopName, res.Layer().Proxy())
	if err != nil {
		return jn, nil, err
	}
	for _, nextHop := range invresolve.ProxyJumpHopHosts(res.Layer().Proxy()) {
		if !known[nextHop] {
			nextHops = append(nextHops, nextHop)
		}
	}
	return node, nextHops, nil
}

// InspectGraphPrivateKeysAndUnused 核验资产图全部身份私钥可用性/指纹一致性（当 checkKeys=true）及闲置 Host/Identity 资产。
func InspectGraphPrivateKeysAndUnused(
	ctx context.Context,
	g inventory.Graph,
	checkKeys bool,
	keySigner ports.KeySignerPort,
) []DoctorRawFinding {
	var out []DoctorRawFinding
	if checkKeys {
		out = append(out, inspectGraphPrivateKeys(ctx, g, keySigner)...)
	}
	for _, h := range g.Hosts() {
		if len(g.FindHostReferences(h.ID())) == 0 {
			out = append(out, DoctorRawFinding{Severity: DoctorSevInfo, Code: "unused_host", Subject: h.ID().String(), Msg: domi18n.NewMessage(domi18n.KeyUCDoctorUnusedHost)})
		}
	}
	for _, id := range g.Identities() {
		if len(g.FindIdentityReferences(id.ID())) == 0 {
			out = append(out, DoctorRawFinding{Severity: DoctorSevInfo, Code: "unused_identity", Subject: id.ID().String(), Msg: domi18n.NewMessage(domi18n.KeyUCDoctorUnusedIdentity)})
		}
	}
	return out
}

func inspectGraphPrivateKeys(ctx context.Context, g inventory.Graph, keySigner ports.KeySignerPort) []DoctorRawFinding {
	if keySigner == nil {
		return []DoctorRawFinding{{Severity: DoctorSevWarn, Code: "key_signer_unavailable", Msg: domi18n.NewMessage(domi18n.KeyUCDoctorKeySignerUnavail)}}
	}
	var out []DoctorRawFinding
	for _, id := range g.Identities() {
		if err := inspectAuthPrivateKeys(ctx, id.ID().String(), id.Auth(), keySigner, &out); err != nil {
			out = append(out, DoctorRawFinding{Severity: DoctorSevError, Code: "unknown_auth_method", Subject: id.ID().String(), Msg: domi18n.NewMessage(domi18n.KeyUCDoctorUnknownAuthMethod), Cause: err})
		}
	}
	return out
}

func inspectAuthPrivateKeys(ctx context.Context, ownerID string, auth inventory.AuthMethod, keySigner ports.KeySignerPort, out *[]DoctorRawFinding) error {
	switch v := auth.(type) {
	case *inventory.AuthPrivateKey:
		checkPrivateKeySet(ctx, ownerID, v, keySigner, out)
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if err := inspectAuthPrivateKeys(ctx, ownerID, sub, keySigner, out); err != nil {
				return err
			}
		}
	case *inventory.AuthPassword, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
	default:
		return inventory.ErrInvalidAuthMethod
	}
	return nil
}

func checkPrivateKeySet(ctx context.Context, ownerID string, pk *inventory.AuthPrivateKey, keySigner ports.KeySignerPort, out *[]DoctorRawFinding) {
	pb, hasPB := pk.Passphrase().Get()
	passOpt := invresolve.PickIf(hasPB, algebraic.Some(pb.PassphraseRef()), algebraic.None[secret.Ref]())
	matched, inspected := !hasPB, false
	for _, kp := range pk.KeyPaths().Slice() {
		if fp, err := keySigner.InspectPrivateKeyFingerprint(ctx, kp, passOpt); err != nil {
			*out = append(*out, DoctorRawFinding{
				Severity: DoctorSevError, Code: "private_key_inspect_failed", Subject: ownerID,
				Msg: domi18n.NewMessage(domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", kp.String())), Cause: err,
			})
		} else {
			inspected, matched = true, matched || (hasPB && fp.Equal(pb.KeyFingerprint()))
		}
	}
	if hasPB && inspected && !matched {
		*out = append(*out, DoctorRawFinding{
			Severity: DoctorSevError, Code: "private_key_fingerprint_mismatch", Subject: ownerID,
			Msg: domi18n.NewMessage(domi18n.KeyUCDoctorPrivKeyFPMismatch),
		})
	}
}
