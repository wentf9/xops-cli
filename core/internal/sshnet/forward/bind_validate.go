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
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

// StartOptions 允许在单次转发启动时按需覆盖 Forwarder 级默认 OpenSSH 转发策略（零值/None 表示继承默认配置）。
type StartOptions struct {
	GatewayPorts          option.GatewayPortsMode
	StreamLocalBindUnlink algebraic.Option[bool]
	StreamLocalBindMask   algebraic.Option[option.StreamLocalBindMask]
}

type effectiveForwardOptions struct {
	gatewayPorts          option.GatewayPortsMode
	streamLocalBindUnlink bool
	streamLocalFilePerm   fs.FileMode
}

func (f *Forwarder) resolveEffectiveOptions(opts StartOptions) (effectiveForwardOptions, error) {
	gw := f.gatewayPorts
	if opts.GatewayPorts != option.GatewayPortsUnset {
		gw = opts.GatewayPorts
	}
	if !gw.IsSet() {
		return effectiveForwardOptions{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "gateway_ports"), domi18n.Str("value", gw.String()))
	}
	unlink := f.streamLocalBindUnlink
	if override, ok := opts.StreamLocalBindUnlink.Get(); ok {
		unlink = override
	}
	maskOpt := f.streamLocalBindMask
	if opts.StreamLocalBindMask.IsSome() {
		maskOpt = opts.StreamLocalBindMask
	}
	filePerm, err := resolveStreamLocalPerm(maskOpt)
	if err != nil {
		return effectiveForwardOptions{}, err
	}
	return effectiveForwardOptions{
		gatewayPorts:          gw,
		streamLocalBindUnlink: unlink,
		streamLocalFilePerm:   filePerm,
	}, nil
}

// resolveStreamLocalPerm 将 OpenSSH StreamLocalBindMask 八进制掩码（0000..0777）转换为受控 Unix 文件权限 0o777 &^ mask；
// 严禁修改进程全局 umask；若显式掩码导致权限位为 0o000 则严格失败关闭，防止静默放宽回 0o600。
func resolveStreamLocalPerm(maskOpt algebraic.Option[option.StreamLocalBindMask]) (fs.FileMode, error) {
	mask, hasMask := maskOpt.Get()
	if !hasMask {
		return 0, nil
	}
	if !mask.IsValid() {
		return 0, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "stream_local_bind_mask"))
	}
	perm := fs.FileMode(0o777 &^ mask.Value())
	if perm == 0 {
		return 0, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonPermInvalid, domi18n.Str("perm", "0000"))
	}
	return perm, nil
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

func validateRemoteTCPBind(raw string) error {
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardBindAddrInvalid, domi18n.BoundStr("addr", raw))
	}
	if _, err := parseTCPBindPort(portStr); err != nil {
		return domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardBindPortInvalid, domi18n.BoundStr("port", portStr))
	}
	if host != "" && host != "*" {
		if _, pErr := netaddr.ParseCanonicalHost(host); pErr != nil {
			return domi18n.WrapS(ports.ErrInvalidArgument, pErr, domi18n.KeyForwardBindAddrInvalid, domi18n.BoundStr("addr", host))
		}
	}
	return nil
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
