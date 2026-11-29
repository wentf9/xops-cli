package portscheck

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

// ValidateOpenSSHVirtualHostFields 校验并规范化 OpenSSH 虚拟主机的别名、来源文件、端点、用户、代理与选项层。
func ValidateOpenSSHVirtualHostFields(
	rawAlias, rawSource string,
	endpoint algebraic.Option[netaddr.Endpoint],
	user algebraic.Option[option.Username],
	rawProxy option.ProxyRoute,
	rawLayer option.OptionLayer,
	baseErr error,
) (alias, src string, proxy option.ProxyRoute, layer option.OptionLayer, err error) {
	alias = strings.TrimSpace(rawAlias)
	ep, hasEP := endpoint.Get()
	u, hasU := user.Get()
	if !IsValidASCIIToken(alias, MaxTokenLen) || strings.EqualFold(alias, "none") || (hasEP && !ep.IsValid()) || (hasU && !u.IsValid()) {
		return "", "", nil, Zero[option.OptionLayer](), FieldErr(baseErr, "openssh_virtual_host")
	}
	src, e1 := SanitizeBoundedText(rawSource, MaxDetailBytes, true, baseErr)
	if err = FirstErr(e1, option.ValidateProxyRoute(rawProxy), rawLayer.Validate()); err != nil {
		return "", "", nil, Zero[option.OptionLayer](), domi18n.WrapSentinel(baseErr, err)
	}
	p := PickIf[option.ProxyRoute](rawProxy != nil, rawProxy, option.NewProxyUnset())
	return alias, src, option.ComposeProxyRoute(p, nil), rawLayer.Compose(option.UnsetOptionLayer()), nil
}

// NormalizeKnownStores 校验、排序并去重凭据库存储后端名称清单。
func NormalizeKnownStores(raw []string, baseErr error) ([]string, error) {
	if slices.ContainsFunc(raw, func(s string) bool { return !IsValidASCIIToken(s, MaxTokenLen) }) {
		return nil, FieldErr(baseErr, "vault_status")
	}
	stores := CloneSliceNilIfEmpty(raw)
	slices.Sort(stores)
	return slices.Compact(stores), nil
}

// FormatTUNUnitAddr 按 TUN/TAP 模式与单元号格式化 OpenSSH 隧道端点名（如 tun0 / tapany）。
func FormatTUNUnitAddr(isEthernet bool, unit uint32) string {
	p := PickIf(isEthernet, "tap", "tun")
	return PickIf(unit == TUNUnitAny, p+"any", fmt.Sprintf("%s%d", p, unit))
}

// IsValidTUNUnit 判断 TUN/TAP 单元号是否在 [0, 4096] 或 TUNUnitAny 范围内。
func IsValidTUNUnit(u uint32) bool { return u <= MaxTUNUnit || u == TUNUnitAny }

// ValidateShellProbeFields 校验 Shell 探测结果字段并构造对应 LaunchProfile 与脱敏 Banner。
func ValidateShellProbeFields(dialect execution.LaunchDialect, interp execution.Interpreter, osFamily string, stage uint8, rawBanner string, baseErr error) (execution.LaunchProfile, string, error) {
	if !dialect.IsValid() || !interp.IsValid() || (stage != 1 && stage != 2) ||
		(osFamily != "" && !IsValidASCIIToken(osFamily, MaxTokenLen)) {
		return Zero[execution.LaunchProfile](), "", FieldErr(baseErr, "shell_probe_result")
	}
	profile, e1 := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(dialect), Interpreter: interp, Login: execution.LoginModeInherit})
	banner, e2 := SanitizeBoundedText(rawBanner, MaxDetailBytes, true, baseErr)
	if err := FirstErr(e1, e2); err != nil {
		return Zero[execution.LaunchProfile](), "", domi18n.WrapSentinel(baseErr, err)
	}
	return profile, banner, nil
}

// ValidateTypedForwardFields 校验非 TUN 隧道转发规则的端点类别与绑定/目标地址：
//   - ForwardDynamic（-D）：允许 TCP 或 Unix 绑定端点且无目标（targetKind==Invalid && target==""）；
//   - ForwardRemote（-R）：允许常规转发（TCP/Unix -> TCP/Unix）或反向动态 SOCKS5（TCP 绑定且无目标）；
//   - ForwardLocal（-L）：必须同时具备有效绑定与目标端点。
func ValidateTypedForwardFields(dir, bindKind, targetKind uint8, dirValid, bindValid, targetValid bool, bindAddr, targetAddr string, baseErr error) (string, string, error) {
	bind, e1 := SanitizeBoundedText(bindAddr, MaxDetailBytes, false, baseErr)
	allowEmptyTarget := dir == ForwardDirDynamicCode || (dir == ForwardDirRemoteCode && targetKind == ForwardEndInvalidCode)
	target, e2 := SanitizeBoundedText(targetAddr, MaxDetailBytes, allowEmptyTarget, baseErr)
	validKinds := isValidTypedForwardKinds(dir, bindKind, targetKind, bindValid, targetValid, target)
	if !dirValid || dir == ForwardDirTUNCode || FirstErr(e1, e2) != nil || !validKinds {
		return "", "", FieldErr(baseErr, "forward_spec")
	}
	return bind, target, nil
}

func isValidTypedForwardKinds(dir, bindKind, targetKind uint8, bindValid, targetValid bool, target string) bool {
	switch dir {
	case ForwardDirDynamicCode:
		return bindValid && targetKind == ForwardEndInvalidCode && target == ""
	case ForwardDirRemoteCode:
		if targetKind == ForwardEndInvalidCode && target == "" {
			return bindKind == ForwardEndTCPCode
		}
		return bindValid && targetValid && target != ""
	default:
		return bindValid && targetValid && target != ""
	}
}

// IsValidForwardFields 核验 ForwardSpec 在 TUN / Dynamic（含 Unix）/ Remote（含反向动态）/ Local 变体下的不变量。
func IsValidForwardFields(valid bool, dir, bindKind, targetKind uint8, dirValid, bindValid, targetValid bool, bindAddr, targetAddr string, hasTUN, tunValid bool) bool {
	if !valid || !dirValid || bindAddr == "" {
		return false
	}
	if dir == ForwardDirTUNCode {
		return hasTUN && tunValid && targetAddr != "" && bindKind == ForwardEndInvalidCode && targetKind == ForwardEndInvalidCode
	}
	return !hasTUN && isValidTypedForwardKinds(dir, bindKind, targetKind, bindValid, targetValid, targetAddr)
}

// ValidatePublicKeyFields 校验并克隆 SSH 公钥算法、线缆块与可选注释。
func ValidatePublicKeyFields(algo string, fpValid bool, blob []byte, comment string, baseErr error) ([]byte, string, error) {
	if !IsValidASCIIToken(algo, MaxKeyAlgoBytes) || !fpValid || len(blob) == 0 || len(blob) > MaxWireBlobBytes {
		return nil, "", FieldErr(baseErr, "public_key_info")
	}
	cleanComment, err := SanitizeBoundedText(comment, MaxDetailBytes, true, baseErr)
	if err != nil {
		return nil, "", err
	}
	return bytes.Clone(blob), cleanComment, nil
}

// ValidateSignatureFields 校验并克隆 SSH 数字签名格式与载荷。
func ValidateSignatureFields(format string, blob []byte, baseErr error) ([]byte, error) {
	if !IsValidASCIIToken(format, MaxKeyAlgoBytes) || len(blob) == 0 || len(blob) > MaxWireBlobBytes {
		return nil, FieldErr(baseErr, "signature")
	}
	return bytes.Clone(blob), nil
}

// ValidateSSHFPFields 校验 RFC 4255/6594 SSHFP 算法、摘要类型与长度并克隆摘要字节。
func ValidateSSHFPFields(algo, fpType uint8, digest []byte, baseErr error) ([]byte, error) {
	wantLen := PickIf(fpType == SSHFPTypeSHA1Code, SSHFPSHA1Bytes, PickIf(fpType == SSHFPTypeSHA256Code, SSHFPSHA256Bytes, 0))
	if algo == 0 || wantLen == 0 || len(digest) != wantLen {
		return nil, FieldErr(baseErr, "sshfp_record")
	}
	return bytes.Clone(digest), nil
}

// ValidateHostTrustCheckFields 校验主机密钥核验结论的状态、端点、公钥、预期指纹切片与可选原因文本。
func ValidateHostTrustCheckFields(statusValid, epValid, presentedValid bool, expected []inventory.KeyFingerprint, rawReason string, baseErr error) ([]inventory.KeyFingerprint, string, error) {
	if !statusValid || !epValid || !presentedValid || slices.ContainsFunc(expected, inventory.KeyFingerprint.IsZero) {
		return nil, "", FieldErr(baseErr, "host_trust_check")
	}
	reason, err := SanitizeBoundedText(rawReason, MaxDetailBytes, true, baseErr)
	if err != nil {
		return nil, "", err
	}
	return CloneSliceNilIfEmpty(expected), reason, nil
}

// ValidateRemoteAnchorFields 校验远端 SFTP 文件类型与可选 (dev, ino) 锚点一致性。
func ValidateRemoteAnchorFields(typeValid, hasDevIno bool, dev, ino uint64, baseErr error) error {
	if !typeValid || (!hasDevIno && (dev != 0 || ino != 0)) {
		return FieldErr(baseErr, "remote_file_anchor")
	}
	return nil
}

// ValidateRemotePrecond 校验远端写/重命名互斥前置条件（NoClobber 与 ExpectedAnchor 不可同设）。
func ValidateRemotePrecond[A interface{ IsValid() bool }](noClobber bool, anc algebraic.Option[A]) bool {
	a, ok := anc.Get()
	return !ok || (a.IsValid() && !noClobber)
}

// ValidateRemoteStatBase 校验远端对象状态或目录项的通用合法性与可选修改时间。
func ValidateRemoteStatBase(keyValid, typeValid bool, size int64, modTime time.Time, field string, baseErr error) (time.Time, error) {
	if !keyValid || !typeValid || size < 0 {
		return time.Time{}, FieldErr(baseErr, field)
	}
	return NormalizeOptionalModTime(modTime, baseErr)
}

// ValidateVaultStatusFields 校验凭据库状态、存储后端清单、可选诊断说明以及可选解锁模式与提示超时（必须严格正时长）。
func ValidateVaultStatusFields(
	stateValid bool,
	rawStores []string,
	rawDetail string,
	unlockModeSet, unlockModeValid bool,
	promptTimeout algebraic.Option[algebraic.Duration],
	baseErr error,
) ([]string, string, error) {
	detail, e1 := SanitizeBoundedText(rawDetail, MaxDetailBytes, true, baseErr)
	stores, e2 := NormalizeKnownStores(rawStores, baseErr)
	pt, hasPT := promptTimeout.Get()
	optBad := (unlockModeSet && !unlockModeValid) || (hasPT && !pt.IsPositive())
	if !stateValid || optBad || FirstErr(e1, e2) != nil {
		return nil, "", FirstErr(e1, e2, FieldErr(baseErr, "vault_status"))
	}
	return stores, detail, nil
}

// ValidatePTYFields 校验远端 PTY 终端类型与窗口尺寸合法性。
func ValidatePTYFields(term string, sizeValid bool, errInvalidArg, errInvalidTTY error) error {
	switch {
	case !IsValidASCIIToken(term, MaxTokenLen):
		return domi18n.EF(errInvalidArg, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "term"), domi18n.BoundStr("value", term))
	case !sizeValid:
		return domi18n.WrapSentinel(errInvalidArg, errInvalidTTY)
	default:
		return nil
	}
}

// ValidateMuxControlReq 校验多路复用控制动作、套接字路径与转发规格配对约束。
func ValidateMuxControlReq(actionValid, needsFwd, pathValid, hasFwd, fwdValid bool, baseErr error) error {
	if !actionValid || !pathValid || (needsFwd && (!hasFwd || !fwdValid)) || (!needsFwd && hasFwd) {
		return FieldErr(baseErr, "mux_control_request")
	}
	return nil
}

// ValidatePrivilegeRequestFields 校验远端提权请求参数及可选 RE2 口令提示正则（ADR-018）：
// 仅 su/doas 允许配置非空合法 RE2 PromptPattern（长度 1..256B）；sudo 协议采用随机令牌封套，设置时一律 fail-closed 拒绝。
func ValidatePrivilegeRequestFields(
	methodCode uint8,
	methodValid, cmdValid bool,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	promptPattern algebraic.Option[string],
	baseErr error,
) error {
	u, hasU := targetUser.Get()
	d, hasD := timeout.Get()
	if !methodValid || !cmdValid || (hasU && !u.IsValid()) || (hasD && !d.IsPositive()) {
		return FieldErr(baseErr, "privilege_request")
	}
	if pat, hasP := promptPattern.Get(); hasP {
		if methodCode == PrivilegeMethodSudoCode {
			return domi18n.EF(baseErr, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sudo_prompt_pattern"))
		}
		if len(pat) == 0 || len(pat) > MaxPromptPatternBytes || HasForbiddenControl(pat) {
			return domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "prompt_pattern"))
		}
		if _, err := regexp.Compile(pat); err != nil {
			return domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "prompt_pattern"), domi18n.BoundStr("value", pat))
		}
	}
	return nil
}

// IsValidForwardBindGatewayPorts 报告 GatewayPortsMode 是否为合法覆写值：
// 允许 GatewayPortsUnset（不覆写，继承 Forwarder 构造默认）及显式 No/Yes/ClientSpecified，拒绝未知枚举值。
func IsValidForwardBindGatewayPorts(gw option.GatewayPortsMode) bool {
	return gw == option.GatewayPortsUnset || gw.IsSet()
}

// IsValidForwardBindAddressFamily 报告 AddressFamily 是否为合法覆写值：
// 允许 AddressFamilyUnset（不覆写，继承 Forwarder 构造默认或 Any）及显式 Any/Inet/Inet6，拒绝未知枚举值。
func IsValidForwardBindAddressFamily(af option.AddressFamily) bool {
	return af == option.AddressFamilyUnset || af.IsSet()
}

// ValidateForwardBindOptions 校验本地隧道转发绑定策略五字段合法性：
// 保留 GatewayPortsUnset / AddressFamilyUnset（继承适配器默认）及显式有效枚举值，
// 拒绝未知枚举值、无效掩码、0777（0000 全零不可访问套接字）以及非绝对路径或文件系统根级 ConfineUnixRoot。
func ValidateForwardBindOptions(
	gw option.GatewayPortsMode,
	mask algebraic.Option[option.StreamLocalBindMask],
	af option.AddressFamily,
	confineRoot algebraic.Option[pathalg.LocalDir],
	baseErr error,
) error {
	if !IsValidForwardBindGatewayPorts(gw) {
		return FieldErr(baseErr, "gateway_ports")
	}
	if !IsValidForwardBindMask(mask) {
		return FieldErr(baseErr, "stream_local_bind_mask")
	}
	if !IsValidForwardBindAddressFamily(af) {
		return FieldErr(baseErr, "address_family")
	}
	if !IsValidForwardBindConfineRoot(confineRoot) {
		return FieldErr(baseErr, "confine_unix_root")
	}
	return nil
}

// IsValidForwardBindMask 报告可选 StreamLocalBindMask 是否合法且不产出 0000 全零套接字权限位。
func IsValidForwardBindMask(mask algebraic.Option[option.StreamLocalBindMask]) bool {
	m, ok := mask.Get()
	return !ok || (m.IsValid() && (^m.Value()&0o777) != 0)
}

// IsValidForwardBindConfineRoot 报告可选 Unix 套接字内核沙箱根目录是否合法：
// 缺失（None）合法；存在（Some）时必须为有效、绝对且非文件系统根目录（拒绝 "/"、"."、"C:/"）。
func IsValidForwardBindConfineRoot(confineRoot algebraic.Option[pathalg.LocalDir]) bool {
	dir, ok := confineRoot.Get()
	if !ok {
		return true
	}
	return dir.IsValid() && dir.IsAbs() && !IsFilesystemRootLocalDir(dir)
}

// IsFilesystemRootLocalDir 判断 LocalDir 是否指向 POSIX 根目录 "/" 或 Windows 盘符根目录（如 "C:/"）。
func IsFilesystemRootLocalDir(dir pathalg.LocalDir) bool {
	if !dir.IsValid() {
		return false
	}
	s := dir.String()
	switch dir.Kind() {
	case pathalg.LocalPathPOSIXAbs:
		return s == "/"
	case pathalg.LocalPathWindowsDrive:
		return len(s) == 3 && strings.HasSuffix(s, ":/")
	default:
		return false
	}
}
