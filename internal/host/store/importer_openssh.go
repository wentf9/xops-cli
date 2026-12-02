package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const openSSHFormatName = "openssh"

// OpenSSHImporter 实现 ports.FileFormatImporter（Import + ImportFile），复用 internal/host/openssh
// 纯离线只读内核将 OpenSSH ssh_config(5) 转换为格式无关 inventory.ImportBundle（ADR-021 §5.5 / R-B8）：
//   - 流式 Import 100% 零磁盘访问，sourceName 非空时附带 SyncSource，为空时保持 SyncSource=None 适配无作用域 AddOnly；
//   - 离线文件 ImportFile 仅在显式注入 ReadFS 时启用（支持 FollowIncludes 跨文件诊断聚合与根作用域 SourceKey）；
//     未注入 ReadFS（如 MCP 沙箱）严格失败关闭返回包装 ports.ErrUnsupported 的错误；
//   - 全部节点产出 OriginManaged（零 OriginOpenSSHDerived），为裸 IP 重映射 ssh-<8hex> 与普通主机保持确定性 ExternalID；
//   - 空源（0 可导入节点）恒失败关闭，严禁静默产出空包导致同步清空资产。
//
//xops:opaque
//xops:failclosed
type OpenSSHImporter struct {
	maxImportBytes   int64
	fileMaxBytes     int64
	maxTotalBytes    int64
	maxIncludeDepth  int
	maxIncludedFiles int
	localIdentity    algebraic.Option[ports.LocalIdentityInfo]
	defaultUser      algebraic.Option[option.Username]
	readFS           ports.OperatorReadFS
	scopedFS         ports.ScopedRootFS
	homeDir          string
	includeBaseDir   algebraic.Option[pathalg.LocalDir]
	symlinkPolicy    pathalg.SymlinkPolicy
	valid            bool
}

// NewOpenSSHImporter 校验字节/递归上限、可选 LocalIdentity/DefaultUser/IncludeBaseDir 与软链策略后构造 OpenSSHImporter。
func NewOpenSSHImporter(spec OpenSSHImporterSpec) (*OpenSSHImporter, error) {
	maxBytes, err := normalizeBoundedLimit(spec.MaxImportBytes, defaultMaxImportBytes, maxAllowedImportBytes, "MaxImportBytes")
	if err != nil {
		return nil, err
	}
	if err := validateOpenSSHFileSpecOptions(spec); err != nil {
		return nil, err
	}
	return &OpenSSHImporter{
		maxImportBytes:   maxBytes,
		fileMaxBytes:     spec.MaxImportBytes,
		maxTotalBytes:    spec.MaxTotalBytes,
		maxIncludeDepth:  spec.MaxIncludeDepth,
		maxIncludedFiles: spec.MaxIncludedFiles,
		localIdentity:    spec.LocalIdentity,
		defaultUser:      spec.DefaultUser,
		readFS:           spec.ReadFS,
		scopedFS:         spec.ScopedFS,
		homeDir:          strings.TrimSpace(spec.HomeDir),
		includeBaseDir:   spec.IncludeBaseDir,
		symlinkPolicy:    spec.SymlinkPolicy,
		valid:            true,
	}, nil
}

func validateOpenSSHFileSpecOptions(spec OpenSSHImporterSpec) error {
	if id, ok := spec.LocalIdentity.Get(); ok && !id.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "LocalIdentity"))
	}
	if u, ok := spec.DefaultUser.Get(); ok && !u.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "DefaultUser"))
	}
	if base, ok := spec.IncludeBaseDir.Get(); ok && !base.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "IncludeBaseDir"))
	}
	if !spec.SymlinkPolicy.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SymlinkPolicy"))
	}
	if err := validateOptionalBoundedLimit64(spec.MaxTotalBytes, maxAllowedOpenSSHTotalBytes, "MaxTotalBytes"); err != nil {
		return err
	}
	if err := validateOptionalBoundedLimitInt(spec.MaxIncludeDepth, maxAllowedOpenSSHIncludeDepth, "MaxIncludeDepth"); err != nil {
		return err
	}
	return validateOptionalBoundedLimitInt(spec.MaxIncludedFiles, maxAllowedOpenSSHIncludedFiles, "MaxIncludedFiles")
}

// Format 返回规范小写格式标识 "openssh"。
func (i *OpenSSHImporter) Format() string { return openSSHFormatName }

// Import 解析单份内存 OpenSSH 配置流并构造格式无关 inventory.ImportBundle（零磁盘 I/O）。
func (i *OpenSSHImporter) Import(ctx context.Context, sourceName string, r io.Reader) (inventory.ImportBundle, error) {
	if err := checkCtxReady(ctx, i != nil && i.valid, "OpenSSHImporter"); err != nil {
		return zeroVal[inventory.ImportBundle](), err
	}
	if r == nil {
		return zeroVal[inventory.ImportBundle](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "r"))
	}
	syncKey, err := resolveStreamSyncSourceKey(openSSHFormatName, sourceName)
	if err != nil {
		return zeroVal[inventory.ImportBundle](), err
	}
	raw, err := readBoundedStream(r, i.maxImportBytes)
	if err != nil {
		return zeroVal[inventory.ImportBundle](), err
	}
	parseName := syncKey
	if parseName == "" {
		parseName = "ssh_config"
	}
	parsed, err := openssh.ParseConfigStream(parseName, raw, i.localIdentity)
	if err != nil {
		return zeroVal[inventory.ImportBundle](), domi18n.WrapSentinel(ports.ErrCorruptData, err)
	}
	return i.convertParsedResult(syncKey, algebraic.None[pathalg.LocalSourcePath](), parsed)
}

// ImportFile 离线只读解析本机 OpenSSH 配置文件（支持可选递归 Include 与跨文件诊断聚合）；
// 未注入 OperatorReadFS 时严格失败关闭返回包装 ports.ErrUnsupported 的错误。
func (i *OpenSSHImporter) ImportFile(
	ctx context.Context,
	path pathalg.LocalSourcePath,
	opts ports.FileImportOptions,
) (inventory.ImportBundle, error) {
	if err := validateImportFileArgs(ctx, i != nil && i.valid, "OpenSSHImporter", openSSHFormatName, i.readFS, path, opts); err != nil {
		return zeroVal[inventory.ImportBundle](), err
	}
	parsed, err := openssh.ParseConfigFile(ctx, openssh.FileParseSpec{
		Path:             path,
		IncludeBaseDir:   i.includeBaseDir,
		HomeDir:          i.homeDir,
		LocalIdentity:    i.localIdentity,
		ReadFS:           i.readFS,
		ScopedFS:         i.scopedFS,
		SymlinkPolicy:    i.symlinkPolicy,
		FollowIncludes:   opts.FollowIncludes(),
		MaxFileBytes:     i.fileMaxBytes,
		MaxTotalBytes:    i.maxTotalBytes,
		MaxIncludeDepth:  i.maxIncludeDepth,
		MaxIncludedFiles: i.maxIncludedFiles,
	})
	if err != nil {
		return zeroVal[inventory.ImportBundle](), wrapOpenSSHFileParseErr(err)
	}
	syncKey := resolveFileSyncSourceKey(path, opts)
	return i.convertParsedResult(syncKey, algebraic.Some(path), parsed)
}

func wrapOpenSSHFileParseErr(err error) error {
	if errors.Is(err, openssh.ErrInvalidConfig) ||
		errors.Is(err, openssh.ErrIncludeCycle) ||
		errors.Is(err, openssh.ErrIncludeDepthExceeded) {
		return domi18n.WrapSentinel(ports.ErrCorruptData, err)
	}
	return err
}

type stagedOpenSSHNode struct {
	nid  inventory.NodeID
	host openssh.ParsedHost
	ep   netaddr.Endpoint
	user option.Username
	auth inventory.AuthMethod
}

func (i *OpenSSHImporter) convertParsedResult(
	syncKey string,
	filePath algebraic.Option[pathalg.LocalSourcePath],
	parsed openssh.ParsedStreamResult,
) (inventory.ImportBundle, error) {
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
	// Pass 2 将同源配置内指向裸 IP 别名的 ProxyJump 级联改写为新 NodeID，剥离 node.options 冗余主字段并产出 OriginManaged + SyncSource。
	usedIDs := preallocateLiteralOpenSSHIDs(parsed.Hosts)
	remappedIP := make(map[string]string)
	staged := make([]stagedOpenSSHNode, 0, len(parsed.Hosts))
	for _, host := range parsed.Hosts {
		item, ok, err := i.stageParsedHost(&spec, host, usedIDs, remappedIP)
		if err != nil {
			return zeroVal[inventory.ImportBundle](), err
		}
		if ok {
			staged = append(staged, item)
		}
	}
	for _, item := range staged {
		if err := appendManagedOpenSSHEntities(&spec, syncKey, item, remappedIP); err != nil {
			return zeroVal[inventory.ImportBundle](), err
		}
	}
	if len(spec.Nodes) == 0 {
		if fp, ok := filePath.Get(); ok {
			return zeroVal[inventory.ImportBundle](), i18n.EF(ports.ErrCorruptData, i18n.KeyHostStoreOpenSSHFileNoNodes, i18n.BoundStr("path", fp.String()))
		}
		return zeroVal[inventory.ImportBundle](), i18n.EF(ports.ErrCorruptData, i18n.KeyHostStoreOpenSSHNoNodes)
	}
	return inventory.NewImportBundle(spec)
}

func preallocateLiteralOpenSSHIDs(hosts []openssh.ParsedHost) map[string]bool {
	used := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if nid, err := inventory.ParseNodeID(h.Alias()); err == nil {
			used[nid.String()] = true
		}
	}
	return used
}

func (i *OpenSSHImporter) stageParsedHost(
	spec *inventory.ImportBundleSpec,
	host openssh.ParsedHost,
	usedIDs map[string]bool,
	remappedIP map[string]string,
) (stagedOpenSSHNode, bool, error) {
	alias := host.Alias()
	literalNID, isLiteral := inventory.ParseNodeID(alias)
	if isLiteral != nil && !inventory.IsBareIPLiteral(alias) {
		appendLocalizedImportWarning(spec, "alias_skipped", alias, i18n.NewMessage(i18n.KeyHostStoreImportWarnAlias))
		return stagedOpenSSHNode{}, false, nil
	}
	ep, hasEP := host.Endpoint().Get()
	if !hasEP || !ep.IsValid() {
		appendLocalizedImportWarning(spec, "host_unresolved", alias, i18n.NewMessage(i18n.KeyHostStoreImportWarnHost))
		return stagedOpenSSHNode{}, false, nil
	}
	user, uErr := i.resolveImportUser(host)
	if uErr != nil {
		appendLocalizedImportWarning(spec, "user_missing", alias, i18n.NewMessage(i18n.KeyHostStoreImportWarnUser))
		return stagedOpenSSHNode{}, false, nil
	}
	auth, err := buildOpenSSHImportAuth(spec, alias, host.Layer())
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
	return stagedOpenSSHNode{nid: nid, host: host, ep: ep, user: user, auth: auth}, true, nil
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

func (i *OpenSSHImporter) resolveImportUser(host openssh.ParsedHost) (option.Username, error) {
	if u, ok := host.User().Get(); ok && u.IsValid() {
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

func appendManagedOpenSSHEntities(
	spec *inventory.ImportBundleSpec, syncKey string, item stagedOpenSSHNode, remappedIP map[string]string,
) error {
	// 以原始 OpenSSH 别名 host.Alias() 作为 Host/Identity/Node 的确定性稳定 ExternalID（裸 IP 重映射移位/重命名均不漂移）。
	syncSrc, err := buildOptionalSyncSource(openSSHFormatName, syncKey, item.host.Alias(), item.host.OriginFile())
	if err != nil {
		return err
	}
	h, id, err := buildImportedHostIdentity(item.nid, item.ep, item.user, item.auth, syncSrc)
	if err != nil {
		return err
	}
	proxy := item.host.Proxy()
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
		ID:          item.nid,
		HostRef:     h.ID(),
		IdentityRef: algebraic.Some(id.ID()),
		Proxy:       proxy,
		Options:     item.host.Layer().WithoutEntityTargetAndProxyFields(),
		Origin:      inventory.NewOriginManaged(),
		SyncSource:  syncSrc,
	})
	if err != nil {
		return err
	}
	spec.Hosts = append(spec.Hosts, h)
	spec.Identities = append(spec.Identities, id)
	spec.Nodes = append(spec.Nodes, n)
	return nil
}
