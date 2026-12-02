package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const openSSHFormatName = "openssh"

// OpenSSHImporter 实现 ports.FormatImporter，复用 internal/host/openssh 同源纯内存流解析器
// （单一 t4 自上而下 ApplyParsedOption 折叠），将 OpenSSH ssh_config(5) 转换为 inventory.ImportBundle：
//   - 100% 零磁盘环境访问（Include 指令不触碰本地文件，而是产出结构化 ImportWarning）；
//   - 产出 OriginOpenSSHDerived 节点，完整保留代理路由与 OpenSSH OptionLayer 策略；
//   - 100% 零 v1 代码、零 nolint 抑制指令。
//
//xops:opaque
//xops:failclosed
type OpenSSHImporter struct {
	maxImportBytes int64
	localIdentity  algebraic.Option[ports.LocalIdentityInfo]
	defaultUser    algebraic.Option[option.Username]
	valid          bool
}

// NewOpenSSHImporter 校验读取字节上限、可选 LocalIdentity 与默认用户名后构造 OpenSSHImporter。
func NewOpenSSHImporter(spec OpenSSHImporterSpec) (*OpenSSHImporter, error) {
	maxBytes, err := normalizeBoundedLimit(spec.MaxImportBytes, defaultMaxImportBytes, maxAllowedImportBytes, "MaxImportBytes")
	if err != nil {
		return nil, err
	}
	if id, ok := spec.LocalIdentity.Get(); ok && !id.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "LocalIdentity"))
	}
	if u, ok := spec.DefaultUser.Get(); ok && !u.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "DefaultUser"))
	}
	return &OpenSSHImporter{
		maxImportBytes: maxBytes,
		localIdentity:  spec.LocalIdentity,
		defaultUser:    spec.DefaultUser,
		valid:          true,
	}, nil
}

// Format 返回规范小写格式标识 "openssh"。
func (i *OpenSSHImporter) Format() string { return openSSHFormatName }

// Import 解析单份 OpenSSH 配置流并构造格式无关 inventory.ImportBundle。
func (i *OpenSSHImporter) Import(ctx context.Context, sourceName string, r io.Reader) (inventory.ImportBundle, error) {
	if err := checkCtxReady(ctx, i != nil && i.valid, "OpenSSHImporter"); err != nil {
		return zeroVal[inventory.ImportBundle](), err
	}
	if r == nil {
		return zeroVal[inventory.ImportBundle](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "r"))
	}
	raw, err := readBoundedStream(r, i.maxImportBytes)
	if err != nil {
		return zeroVal[inventory.ImportBundle](), err
	}
	srcName := strings.TrimSpace(sourceName)
	if srcName == "" {
		srcName = "ssh_config"
	}
	parsed, err := openssh.ParseConfigStream(srcName, raw, i.localIdentity)
	if err != nil {
		return zeroVal[inventory.ImportBundle](), domi18n.WrapSentinel(ports.ErrCorruptData, err)
	}
	return i.convertParsedStream(srcName, parsed)
}

type stagedOpenSSHNode struct {
	nid  inventory.NodeID
	vh   ports.OpenSSHVirtualHost
	ep   netaddr.Endpoint
	user option.Username
	auth inventory.AuthMethod
}

func (i *OpenSSHImporter) convertParsedStream(srcName string, parsed openssh.ParsedStreamResult) (inventory.ImportBundle, error) {
	spec := inventory.ImportBundleSpec{SourceFormat: openSSHFormatName}
	for _, d := range parsed.Diagnostics {
		if msg, ok := d.Localized.Get(); ok && msg.IsValid() {
			appendLocalizedImportWarning(&spec, d.Code, d.Subject, msg)
			continue
		}
		appendImportWarning(&spec, d.Code, d.Subject, d.Message)
	}
	// 两遍导入：先预占全部合法非 IP 别名避免后置字面主机（如 Host ssh-<8hex>）与重映射冲突；
	// Pass 1 校验端点/用户/认证全通过后方记录裸 IP 重映射表（同时索引规范化 IPv6 形态），防止跳过主机污染 ProxyJump；
	// Pass 2 将同文件内指向裸 IP 别名的 ProxyJump 级联改写为新 NodeID，并剥离 node.options 冗余主字段。
	usedIDs := preallocateLiteralOpenSSHIDs(parsed.Hosts)
	remappedIP := make(map[string]string)
	staged := make([]stagedOpenSSHNode, 0, len(parsed.Hosts))
	for _, vh := range parsed.Hosts {
		item, ok, err := i.stageVirtualHost(&spec, vh, usedIDs, remappedIP)
		if err != nil {
			return zeroVal[inventory.ImportBundle](), err
		}
		if ok {
			staged = append(staged, item)
		}
	}
	for _, item := range staged {
		if err := appendDerivedOpenSSHEntities(&spec, srcName, item, remappedIP); err != nil {
			return zeroVal[inventory.ImportBundle](), err
		}
	}
	if len(spec.Nodes) == 0 {
		return zeroVal[inventory.ImportBundle](), i18n.EF(ports.ErrCorruptData, i18n.KeyHostStoreOpenSSHNoNodes)
	}
	return inventory.NewImportBundle(spec)
}

func preallocateLiteralOpenSSHIDs(hosts []ports.OpenSSHVirtualHost) map[string]bool {
	used := make(map[string]bool, len(hosts))
	for _, vh := range hosts {
		if nid, err := inventory.ParseNodeID(vh.Alias()); err == nil {
			used[nid.String()] = true
		}
	}
	return used
}

func (i *OpenSSHImporter) stageVirtualHost(
	spec *inventory.ImportBundleSpec,
	vh ports.OpenSSHVirtualHost,
	usedIDs map[string]bool,
	remappedIP map[string]string,
) (stagedOpenSSHNode, bool, error) {
	alias := vh.Alias()
	literalNID, isLiteral := inventory.ParseNodeID(alias)
	if isLiteral != nil && !inventory.IsBareIPLiteral(alias) {
		appendLocalizedImportWarning(spec, "alias_skipped", alias, i18n.NewMessage(i18n.KeyHostStoreImportWarnAlias))
		return stagedOpenSSHNode{}, false, nil
	}
	ep, hasEP := vh.Endpoint().Get()
	if !hasEP || !ep.IsValid() {
		appendLocalizedImportWarning(spec, "host_unresolved", alias, i18n.NewMessage(i18n.KeyHostStoreImportWarnHost))
		return stagedOpenSSHNode{}, false, nil
	}
	user, uErr := i.resolveImportUser(vh)
	if uErr != nil {
		appendLocalizedImportWarning(spec, "user_missing", alias, i18n.NewMessage(i18n.KeyHostStoreImportWarnUser))
		return stagedOpenSSHNode{}, false, nil
	}
	auth, err := buildOpenSSHImportAuth(spec, alias, vh.Layer())
	if err != nil {
		return stagedOpenSSHNode{}, false, err
	}
	nid := literalNID
	if isLiteral != nil {
		remapped, ok := allocateRemappedIPOpenSSHNodeID(spec, alias, usedIDs, remappedIP).Get()
		if !ok {
			return stagedOpenSSHNode{}, false, nil
		}
		nid = remapped
	}
	return stagedOpenSSHNode{nid: nid, vh: vh, ep: ep, user: user, auth: auth}, true, nil
}

func allocateRemappedIPOpenSSHNodeID(
	spec *inventory.ImportBundleSpec,
	alias string,
	usedIDs map[string]bool,
	remappedIP map[string]string,
) algebraic.Option[inventory.NodeID] {
	sum := sha256.Sum256([]byte(alias))
	base := "ssh-" + hex.EncodeToString(sum[:4])
	cand := base
	for seq := 2; usedIDs[cand]; seq++ {
		cand = base + "-" + strconv.Itoa(seq)
	}
	nid, err := inventory.ParseNodeID(cand)
	if err != nil {
		appendLocalizedImportWarning(spec, "alias_skipped", alias, i18n.NewMessage(i18n.KeyHostStoreImportWarnAlias))
		return algebraic.None[inventory.NodeID]()
	}
	usedIDs[cand] = true
	remappedIP[alias] = cand
	if ch, cErr := netaddr.ParseCanonicalHost(alias); cErr == nil && ch.IsIP() {
		canon := ch.String()
		if _, exists := remappedIP[canon]; !exists {
			remappedIP[canon] = cand
		}
	}
	appendLocalizedImportWarning(spec, "ip_alias_remapped", alias, i18n.NewMessage(
		i18n.KeyHostStoreImportWarnIPAliasRemap,
		i18n.BoundStr("alias", alias),
		i18n.BoundStr("node", cand),
	))
	return algebraic.Some(nid)
}

func (i *OpenSSHImporter) resolveImportUser(vh ports.OpenSSHVirtualHost) (option.Username, error) {
	if u, ok := vh.User().Get(); ok && u.IsValid() {
		return u, nil
	}
	if u, ok := i.defaultUser.Get(); ok && u.IsValid() {
		return u, nil
	}
	if id, ok := i.localIdentity.Get(); ok {
		return option.ParseUsername(id.LocalUser())
	}
	return zeroVal[option.Username](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "user"))
}

func buildOpenSSHImportAuth(spec *inventory.ImportBundleSpec, alias string, layer option.OptionLayer) (inventory.AuthMethod, error) {
	keys := collectLiteralSpecs(spec, alias, layer.IdentityFiles(), inventory.ParseKeyPathSpec, "template_key_skipped", "IdentityFile")
	certs := collectLiteralSpecs(spec, alias, layer.CertificateFiles(), inventory.ParseCertPathSpec, "template_cert_skipped", "CertificateFile")
	if len(keys) == 0 {
		if len(certs) > 0 {
			appendLocalizedImportWarning(spec, "cert_without_key_skipped", alias, i18n.NewMessage(i18n.KeyHostStoreImportWarnCertNoKey))
		}
		if prefersInteractivePasswordAuth(layer) {
			return inventory.NewAuthPasswordPrompt(), nil
		}
		return inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	}
	neKeys, err := algebraic.NonEmptyFromSlice(keys)
	if err != nil {
		return nil, err
	}
	return inventory.NewAuthPrivateKey(neKeys, algebraic.None[inventory.KeyPassphraseBinding](), certs)
}

// prefersInteractivePasswordAuth 在无字面量私钥且 OpenSSH 配置显式禁用公钥或 Agent 且未禁用口令认证时，
// 生成无持久化凭据引用的交互式 AuthPassword（AuthPassword.PasswordRef() 为 None），避免退化为不可用的 AuthAgent。
func prefersInteractivePasswordAuth(layer option.OptionLayer) bool {
	if !layer.PasswordAuthentication().OrElse(true) {
		return false
	}
	if pk, hasPK := layer.PubkeyAuthentication().Get(); hasPK && !pk {
		return true
	}
	if ag, hasAG := layer.IdentityAgent().Get(); hasAG && ag.IsDisabled() {
		return true
	}
	return false
}

func collectLiteralSpecs[T any](
	spec *inventory.ImportBundleSpec, alias string, pl option.PathList,
	parseFn func(string) (T, error), warnCode, directive string,
) []T {
	if !pl.IsSet() {
		return nil
	}
	var out []T
	for _, raw := range pl.RawItems() {
		v, err := parseFn(raw)
		if err != nil {
			msg := i18n.NewMessage(
				i18n.KeyHostStoreImportWarnDirective,
				i18n.BoundStr("directive", directive),
				i18n.BoundStr("value", raw),
			)
			appendLocalizedImportWarning(spec, warnCode, alias, msg)
			continue
		}
		out = append(out, v)
	}
	return out
}

func appendDerivedOpenSSHEntities(
	spec *inventory.ImportBundleSpec, srcName string, item stagedOpenSSHNode, remappedIP map[string]string,
) error {
	h, id, err := buildImportedHostIdentity(item.nid, item.ep, item.user, item.auth)
	if err != nil {
		return err
	}
	origin, err := inventory.NewOriginOpenSSHDerived(item.vh.Alias(), srcName)
	if err != nil {
		return err
	}
	proxy := item.vh.Proxy()
	if len(remappedIP) > 0 {
		proxy, _, err = option.RewriteProxyJumpHops(proxy, func(host string) (string, bool) {
			mapped, ok := remappedIP[host]
			return mapped, ok
		})
		if err != nil {
			return err
		}
	}
	n, err := inventory.NewNode(inventory.NodeSpec{
		ID: item.nid, HostRef: h.ID(), IdentityRef: id.ID(), Proxy: proxy,
		Options: item.vh.Layer().WithoutEntityTargetAndProxyFields(), Origin: origin,
	})
	if err != nil {
		return err
	}
	spec.Hosts = append(spec.Hosts, h)
	spec.Identities = append(spec.Identities, id)
	spec.Nodes = append(spec.Nodes, n)
	return nil
}

func appendImportWarning(spec *inventory.ImportBundleSpec, code, subject, msg string) {
	if w, err := inventory.NewImportWarning(code, subject, msg); err == nil {
		spec.Warnings = append(spec.Warnings, w)
	}
}

func appendLocalizedImportWarning(spec *inventory.ImportBundleSpec, code, subject string, msg domi18n.Message) {
	if w, err := inventory.NewLocalizedImportWarning(code, subject, msg); err == nil {
		spec.Warnings = append(spec.Warnings, w)
	}
}
