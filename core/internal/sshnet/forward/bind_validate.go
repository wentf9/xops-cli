package forward

import (
	"errors"
	"io/fs"
	"net"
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

const defaultStreamLocalFilePerm fs.FileMode = 0o600

type effectiveForwardOptions struct {
	gatewayPorts          option.GatewayPortsMode
	streamLocalBindUnlink bool
	streamLocalFilePerm   fs.FileMode
	streamLocalPeerPolicy osfs.SocketPeerPolicy
	confineUnixRoot       algebraic.Option[pathalg.LocalDir]
	addressFamily         option.AddressFamily
}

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
		return net.JoinHostPort(host, portStr), netaddr.EqualFoldASCII(host, "localhost"), nil
	default:
		return "", false, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "gateway_ports"), domi18n.Str("value", mode.String()))
	}
}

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

// validateRemoteTCPBind 将 '*' 规范化为 ':port'，防 x/crypto/ssh Client.Listen 对 '*' 发起 DNS 查询失败。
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
	if !netaddr.IsLoopbackBindHost(host) {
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
