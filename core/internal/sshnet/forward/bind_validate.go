package forward

import (
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultStreamLocalFilePerm fs.FileMode = 0o600 // 等价 OpenSSH 默认 StreamLocalBindMask 0177

type effectiveForwardOptions struct {
	gatewayPorts          option.GatewayPortsMode
	streamLocalBindUnlink bool
	streamLocalFilePerm   fs.FileMode
	streamLocalPeerPolicy osfs.SocketPeerPolicy
	confineUnixRoot       algebraic.Option[pathalg.LocalDir]
	addressFamily         option.AddressFamily
}

// resolveEffectiveOptions 按「单次 ports.ForwardBindOptions 优先、Forwarder 构造默认配置兜底」求得有效绑定策略，
// 零值与非法入参一律失败关闭，且仅当 Unix 掩码显式放宽非属主权限位（filePerm & 0o077 != 0）时启用 SocketPeerFilesystemPerm。
func (f *Forwarder) resolveEffectiveOptions(opts ports.ForwardBindOptions) (effectiveForwardOptions, error) {
	if !opts.IsValid() {
		return effectiveForwardOptions{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_bind_options"))
	}
	gw := f.gatewayPorts
	if opts.GatewayPorts().IsSet() {
		gw = opts.GatewayPorts()
	}
	if !gw.IsSet() {
		return effectiveForwardOptions{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "gateway_ports"), domi18n.Str("value", gw.String()))
	}
	af := f.addressFamily
	if opts.AddressFamily().IsSet() {
		af = opts.AddressFamily()
	}
	if !af.IsSet() {
		return effectiveForwardOptions{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "address_family"), domi18n.Str("value", af.String()))
	}
	unlink := f.streamLocalBindUnlink
	if override, ok := opts.StreamLocalBindUnlink().Get(); ok {
		unlink = override
	}
	maskOpt := f.streamLocalBindMask
	if opts.StreamLocalBindMask().IsSome() {
		maskOpt = opts.StreamLocalBindMask()
	}
	filePerm, peerPolicy, err := resolveStreamLocalBindPolicy(maskOpt)
	if err != nil {
		return effectiveForwardOptions{}, err
	}
	confineRoot, err := resolveConfineUnixRoot(f.confineUnixRoot, opts.ConfineUnixRoot())
	if err != nil {
		return effectiveForwardOptions{}, err
	}
	return effectiveForwardOptions{
		gatewayPorts:          gw,
		streamLocalBindUnlink: unlink,
		streamLocalFilePerm:   filePerm,
		streamLocalPeerPolicy: peerPolicy,
		confineUnixRoot:       confineRoot,
		addressFamily:         af,
	}, nil
}

// resolveConfineUnixRoot 单调合并 Forwarder 级沙箱上限与单次绑定选项的 ConfineUnixRoot：
// 上限非空时，请求省略则继承上限，请求越出上限时 fail-closed 返回 ErrPermissionDenied。
func resolveConfineUnixRoot(
	ceiling, req algebraic.Option[pathalg.LocalDir],
) (algebraic.Option[pathalg.LocalDir], error) {
	ceil, hasCeil := ceiling.Get()
	if !hasCeil {
		return req, nil
	}
	if _, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{ConfineUnixRoot: ceiling}); err != nil {
		return algebraic.None[pathalg.LocalDir](), err
	}
	r, hasReq := req.Get()
	if !hasReq {
		return ceiling, nil
	}
	if ceil.Equal(r) {
		return req, nil
	}
	within, err := osfs.IsPathWithinRoot(r.String(), ceil.String())
	if err != nil {
		return algebraic.None[pathalg.LocalDir](), err
	}
	if !within {
		return algebraic.None[pathalg.LocalDir](), domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyOSFSRootAccessDenied, domi18n.BoundStr("path", r.String()))
	}
	return req, nil
}

// resolveStreamLocalBindPolicy 将 OpenSSH StreamLocalBindMask 八进制掩码（0000..0777）转换为受控 Unix 文件权限
// (^mask & 0o777) 与正交对端策略：未设掩码默认 0o600 + SocketPeerOwnerOnly；显式掩码产出 0o000 时严格失败关闭；
// 仅当 filePerm & 0o077 != 0 时授权 osfs.SocketPeerFilesystemPerm，其余情况恒守 SocketPeerOwnerOnly 纵深防御。
func resolveStreamLocalBindPolicy(maskOpt algebraic.Option[option.StreamLocalBindMask]) (fs.FileMode, osfs.SocketPeerPolicy, error) {
	mask, hasMask := maskOpt.Get()
	if !hasMask {
		return defaultStreamLocalFilePerm, osfs.SocketPeerOwnerOnly, nil
	}
	if !mask.IsValid() {
		return 0, osfs.SocketPeerPolicyUnset, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "stream_local_bind_mask"))
	}
	perm := fs.FileMode((^mask.Value()) & 0o777)
	if perm == 0 {
		return 0, osfs.SocketPeerPolicyUnset, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonPermInvalid, domi18n.Str("perm", "0000"))
	}
	peerPolicy := osfs.SocketPeerOwnerOnly
	if perm&0o077 != 0 {
		peerPolicy = osfs.SocketPeerFilesystemPerm
	}
	return perm, peerPolicy, nil
}

// validateLocalTCPBindWithMode 按 OpenSSH GatewayPorts（no / yes / clientspecified）校验并规范化本地 TCP 绑定地址：
//   - no：仅允许回环地址（127.x/::1/localhost），拒绝 "" / * / 0.0.0.0 / :: 及非回环地址，绑定后强制二次核验；
//   - yes：允许回环、显式地址与通配地址（"" / * / 0.0.0.0 / ::）；
//   - clientspecified：省略主机（":port"）时安全默认绑定回环 127.0.0.1 并二次核验；显式指定地址（含 * / 0.0.0.0 / ::）按客户端意图放行。
func validateLocalTCPBindWithMode(raw string, mode option.GatewayPortsMode) (listenAddr string, requireLoopback bool, err error) {
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", false, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardBindAddrInvalid, domi18n.BoundStr("addr", raw))
	}
	if _, err := parseTCPBindPort(portStr); err != nil {
		return "", false, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardBindPortInvalid, domi18n.BoundStr("port", portStr))
	}
	clientSpecified := host != ""
	if host == "*" {
		host = ""
	}
	switch mode {
	case option.GatewayPortsNo:
		if err := checkLoopbackBindHost(host, raw); err != nil {
			return "", false, err
		}
		return net.JoinHostPort(host, portStr), true, nil
	case option.GatewayPortsYes:
		return net.JoinHostPort(host, portStr), false, nil
	case option.GatewayPortsClientSpecified:
		if !clientSpecified {
			return net.JoinHostPort("127.0.0.1", portStr), true, nil
		}
		return net.JoinHostPort(host, portStr), strings.EqualFold(host, "localhost"), nil
	default:
		return "", false, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "gateway_ports"), domi18n.Str("value", mode.String()))
	}
}

// verifyBoundLoopback 在真实内核绑定完成后二次核验实际监听 IP 必为回环地址，
// 防止 /etc/hosts 污染将 "localhost" 解析到非回环网卡从而绕过 GatewayPorts=no。
func verifyBoundLoopback(ln net.Listener) error {
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr == nil || tcpAddr.IP == nil || !tcpAddr.IP.IsLoopback() {
		addrStr := "<nil>"
		if ln.Addr() != nil {
			addrStr = ln.Addr().String()
		}
		return domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyForwardNonLoopback, domi18n.BoundStr("addr", addrStr))
	}
	return nil
}

// validateRemoteTCPBind 校验远端反向转发（-R）TCP 绑定地址，并将通配主机 "*" 规范化为空主机 ":port"，
// 匹配 RFC 4254 tcpip-forward 线缆语义并避免 x/crypto/ssh Client.Listen("tcp", "*:port") 触发 DNS lookup "*" 失败。
func validateRemoteTCPBind(raw string) (string, error) {
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardBindAddrInvalid, domi18n.BoundStr("addr", raw))
	}
	if _, err := parseTCPBindPort(portStr); err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardBindPortInvalid, domi18n.BoundStr("port", portStr))
	}
	if host == "*" {
		host = ""
	}
	if host != "" {
		if _, pErr := netaddr.ParseCanonicalHost(host); pErr != nil {
			return "", domi18n.WrapS(ports.ErrInvalidArgument, pErr, domi18n.KeyForwardBindAddrInvalid, domi18n.BoundStr("addr", host))
		}
	}
	return net.JoinHostPort(host, portStr), nil
}

func parseTCPBindPort(raw string) (uint16, error) {
	if raw == "" || strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "-") {
		return 0, ports.ErrInvalidArgument
	}
	v, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return 0, err
	}
	return uint16(v), nil
}

func checkLoopbackBindHost(host, raw string) error {
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() {
		return domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyForwardNonLoopback, domi18n.BoundStr("addr", raw))
	}
	return nil
}

func mapUnixSlotErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, osfs.ErrSlotOccupied) {
		return domi18n.WrapSentinel(ports.ErrAlreadyExists, err)
	}
	if errors.Is(err, osfs.ErrInvalidControlPath) || errors.Is(err, osfs.ErrControlPathTooLong) || errors.Is(err, osfs.ErrNotSocket) {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return err
}
