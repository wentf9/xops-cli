package dial

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

// DialHop 按不可变 HopSpec 与 Merkle HopDigest 建立单跳或多跳（经 parent.DialTCP 隧道）SSH 传输连接。
// 拨号终点优先采用冻结的 EffectiveDialEndpoint()（保留 hop.Endpoint() 用于主机密钥校验与 %h/%p 展开），
// 握手期受可暂停 ConnectTimeout 看门狗监督，确保交互提示期间不误触发超时且取消仍即时生效。
func (d *Dialer) DialHop(ctx context.Context, hop plan.HopSpec, hopDigest plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	if err := d.checkDialArgs(ctx, hop, hopDigest, parent); err != nil {
		return nil, err
	}
	pd, hsCtx, releasePD := chanconn.NewPausableDeadline(ctx, hopConnectTimeout(hop.Transport()), d.clock)
	defer releasePD()

	sshCfg, markHandshakeDone, err := d.buildClientConfig(hsCtx, hop, pd.Pause)
	if err != nil {
		return nil, err
	}
	rawConn, err := d.dialUnderlyingWithDeadline(hsCtx, pd, hop, parent)
	if err != nil {
		return nil, err
	}
	sshConn, chans, reqs, err := performSSHHandshake(hsCtx, pd, rawConn, hop.Endpoint().String(), sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, classifyHandshakeErr(hsCtx, err)
	}
	// 握手成功后立即切换主机密钥回调至重协商模式，防止 defer releasePD() 取消 hsCtx 后击毙后续 SSH_MSG_KEXINIT。
	markHandshakeDone()
	defaultAgent, agentDisabled, agentSpecErr := d.resolveEffectiveAgentSpec(hop, algebraic.None[inventory.AgentSpec]())
	if agentSpecErr != nil {
		defaultAgent = algebraic.None[inventory.AgentSpec]()
		agentDisabled = true
	}
	return newTransportConn(transportConnConfig{
		sshConn:              sshConn,
		chans:                chans,
		reqs:                 reqs,
		rawConn:              rawConn,
		hopDigest:            hopDigest,
		endpoint:             hop.Endpoint(),
		clock:                d.clock,
		openRemoteFS:         d.openRemoteFS,
		agent:                d.agent,
		disallowForwardAgent: d.disallowForwardAgent || !hop.Transport().ForwardAgent(),
		defaultAgentSpec:     defaultAgent,
		identityAgentDisable: agentDisabled,
		diagSink:             d.diagSink,
	})
}

func (d *Dialer) checkDialArgs(ctx context.Context, hop plan.HopSpec, hopDigest plan.HopDigest, parent ports.TransportConn) error {
	if d == nil || !d.valid {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "Dialer"))
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !hop.IsValid() || !hopDigest.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "HopSpec/HopDigest"))
	}
	if parent == nil {
		if hop.HopIndex() > 0 {
			return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyDialParentRequired)
		}
		if _, isJump := hop.Transport().ProxyRoute().(*option.ProxyJumpChain); isJump {
			return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyDialParentRequired)
		}
	}
	return nil
}

func hopConnectTimeout(tp plan.TransportPolicySpec) time.Duration {
	if ct, ok := tp.ConnectTimeout().Get(); ok && ct.IsPositive() {
		return ct.Std()
	}
	return 0
}

func (d *Dialer) dialUnderlyingWithDeadline(hsCtx context.Context, pd *chanconn.PausableDeadline, hop plan.HopSpec, parent ports.TransportConn) (net.Conn, error) {
	dialCtx := hsCtx
	var cancel context.CancelFunc
	if rem, has := pd.Remaining(); has {
		if rem <= 0 {
			return nil, context.DeadlineExceeded
		}
		dialCtx, cancel = context.WithTimeout(hsCtx, rem)
		defer cancel()
	}
	return d.dialUnderlyingConn(dialCtx, hop, parent)
}

func (d *Dialer) buildClientConfig(ctx context.Context, hop plan.HopSpec, pauseDeadline func() func()) (*ssh.ClientConfig, func(), error) {
	tp := hop.Transport()
	ciphers, macs, kex, hostKeyAlgos, err := resolveSupportedSSHAlgos(tp)
	if err != nil {
		return nil, nil, err
	}
	preferred, err := d.preferredHostKeyAlgos(ctx, hop.Endpoint(), tp)
	if err != nil {
		return nil, nil, err
	}
	authCallback, err := d.buildAuthCallback(ctx, hop, pauseDeadline)
	if err != nil {
		return nil, nil, err
	}
	hostKeyCB, markHandshakeDone := d.buildHostKeyCallback(ctx, hop, pauseDeadline)
	orderedHostAlgos := orderHostKeyAlgorithms(hostKeyAlgos, preferred)
	emitDiag(ctx, d.diagSink, 3, "sshnet.dial", hop.Endpoint().String(),
		fmt.Sprintf("configured %d host key algorithms and %d ciphers", len(orderedHostAlgos), len(ciphers)))
	return &ssh.ClientConfig{
		Config: ssh.Config{
			Ciphers:      ciphers,
			MACs:         macs,
			KeyExchanges: kex,
		},
		User:              hop.Username().String(),
		AuthCallback:      authCallback,
		HostKeyCallback:   hostKeyCB,
		HostKeyAlgorithms: orderedHostAlgos,
		ClientVersion:     d.clientVersion,
	}, markHandshakeDone, nil
}

// resolveSupportedSSHAlgos 将策略求解结果与 golang.org/x/crypto/ssh 支持的算法集求有序交集；
// 保持策略优先级顺序（绝不私自注入未在策略中启用的不安全算法），任一集合交集为空均失败关闭。
func resolveSupportedSSHAlgos(tp plan.TransportPolicySpec) (ciphers, macs, kex, hostKey []string, err error) {
	sup, insec := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	ciphers = filterAlgorithms(tp.Ciphers(), sup.Ciphers, insec.Ciphers)
	macs = filterAlgorithms(tp.MACs(), sup.MACs, insec.MACs)
	kex = filterAlgorithms(tp.KexAlgorithms(), sup.KeyExchanges, insec.KeyExchanges)
	hostKey = filterAlgorithms(tp.HostKeyAlgos(), sup.HostKeys, insec.HostKeys)
	if len(ciphers) == 0 || len(macs) == 0 || len(kex) == 0 || len(hostKey) == 0 {
		return nil, nil, nil, nil, domi18n.EF(ports.ErrDialFailed, domi18n.KeyDialEmptyAlgoIntersect)
	}
	return ciphers, macs, kex, hostKey, nil
}

func filterAlgorithms(policy, supported, insecure []string) []string {
	out := make([]string, 0, len(policy))
	for _, algo := range policy {
		if (slices.Contains(supported, algo) || slices.Contains(insecure, algo)) && !slices.Contains(out, algo) {
			out = append(out, algo)
		}
	}
	return out
}

func (d *Dialer) dialUnderlyingConn(ctx context.Context, hop plan.HopSpec, parent ports.TransportConn) (net.Conn, error) {
	dialEP := hop.EffectiveDialEndpoint()
	if parent != nil {
		if !parent.IsAlive() {
			return nil, domi18n.EF(ports.ErrDialFailed, domi18n.KeyDialParentRequired)
		}
		emitDiag(ctx, d.diagSink, 1, "sshnet.dial", hop.Endpoint().String(),
			fmt.Sprintf("dialing direct-tcpip via parent hop to %s", dialEP.HostPort().String()))
		conn, err := parent.DialTCP(ctx, dialEP.HostPort())
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, domi18n.WrapS(ports.ErrDialFailed, err, domi18n.KeyDialDirectTCPIPFailed)
		}
		return conn, nil
	}
	if hop.HopIndex() > 0 {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyDialParentRequired)
	}
	switch route := hop.Transport().ProxyRoute().(type) {
	case nil, *option.ProxyUnset, *option.ProxyDisabled:
		return d.dialDirectTCP(ctx, hop)
	case *option.ProxyCommandSpec:
		if !route.IsValid() {
			return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ProxyCommandSpec"))
		}
		return d.dialProxyCommand(ctx, hop, route)
	case *option.ProxyJumpChain:
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyDialParentRequired)
	default:
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "ProxyRoute"))
	}
}

type tcpKeepAliveSetter interface{ SetKeepAlive(bool) error }

func dialTCPNetwork(af option.AddressFamily) (string, error) {
	switch af {
	case option.AddressFamilyAny:
		return "tcp", nil
	case option.AddressFamilyInet:
		return "tcp4", nil
	case option.AddressFamilyInet6:
		return "tcp6", nil
	default:
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "address_family"), domi18n.Str("value", af.String()))
	}
}

func (d *Dialer) dialDirectTCP(ctx context.Context, hop plan.HopSpec) (net.Conn, error) {
	tp := hop.Transport()
	network, err := dialTCPNetwork(tp.AddressFamily())
	if err != nil {
		return nil, err
	}
	dialEP := hop.EffectiveDialEndpoint()
	emitDiag(ctx, d.diagSink, 1, "sshnet.dial", hop.Endpoint().String(),
		fmt.Sprintf("connecting via %s to %s", network, dialEP.String()))
	var conn net.Conn
	switch {
	case d.hasCustomDialer:
		conn, err = d.dialContext(ctx, network, dialEP.String())
	case d.dnsResolver != nil && !dialEP.Host().IsIP():
		conn, err = d.dialTCPViaDNSResolver(ctx, hop, dialEP.Host().String(), dialEP.Port(), tp)
	default:
		var nd net.Dialer
		if !tp.TCPKeepAlive() {
			nd.KeepAlive = -1
		}
		conn, err = nd.DialContext(ctx, network, dialEP.String())
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, domi18n.WrapS(ports.ErrDialFailed, err, domi18n.KeyDialTCPFailed, domi18n.BoundStr("addr", dialEP.String()))
	}
	if ka, ok := conn.(tcpKeepAliveSetter); ok {
		_ = ka.SetKeepAlive(tp.TCPKeepAlive())
	}
	return conn, nil
}

const defaultPerIPDialFallbackCap = 5 * time.Second

func (d *Dialer) dialTCPViaDNSResolver(
	ctx context.Context,
	hop plan.HopSpec,
	host string,
	port uint16,
	tp plan.TransportPolicySpec,
) (net.Conn, error) {
	res, err := d.dnsResolver.LookupIP(ctx, host, tp.AddressFamily())
	if err != nil {
		return nil, err
	}
	addrs := res.Addrs()
	if len(addrs) == 0 {
		return nil, ports.ErrNotFound
	}
	emitDiag(ctx, d.diagSink, 2, "sshnet.dial", hop.Endpoint().String(),
		fmt.Sprintf("dns resolved %s via %s (%s) -> %d addr(s)", host, res.Meta().Source().String(), res.Meta().Server(), len(addrs)))
	return dialResolvedIPs(ctx, addrs, port, tp.TCPKeepAlive())
}

func dialResolvedIPs(ctx context.Context, addrs []netip.Addr, port uint16, keepAlive bool) (net.Conn, error) {
	portStr := strconv.Itoa(int(port))
	var nd net.Dialer
	if !keepAlive {
		nd.KeepAlive = -1
	}
	var lastErr error
	for i, ip := range addrs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attemptCtx, cancel := partialDialContext(ctx, len(addrs)-i)
		netName := "tcp6"
		if ip.Is4() {
			netName = "tcp4"
		}
		conn, err := nd.DialContext(attemptCtx, netName, net.JoinHostPort(ip.String(), portStr))
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// partialDialContext 将剩余连接预算均衡分片给多 IP 候选地址，避免首 IP 黑洞耗尽整次 ConnectTimeout。
func partialDialContext(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	if remaining <= 1 {
		return ctx, func() {}
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return ctx, func() {}
		}
		slice := rem / time.Duration(remaining)
		if slice < 250*time.Millisecond {
			slice = min(rem, 250*time.Millisecond)
		}
		return context.WithTimeout(ctx, slice)
	}
	return context.WithTimeout(ctx, defaultPerIPDialFallbackCap)
}

// dialProxyCommand 经 E3 两阶段零 Shell 解析器（先引号感知分词与原始模板元字符拦截、
// 剥离行首裸 exec，再单词元单遍无重叠展开）构造 ProcessSpec 并经 ProcessPort.DialStdio 启动代理连接。
func (d *Dialer) dialProxyCommand(ctx context.Context, hop plan.HopSpec, cmdSpec *option.ProxyCommandSpec) (net.Conn, error) {
	if d.process == nil {
		return nil, domi18n.EF(ports.ErrDialFailed, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ProcessPort"))
	}
	tc := d.buildHopTokenContext(hop)
	var lookupEnv func(string) (string, bool)
	if d.env != nil {
		lookupEnv = d.env.LookupEnv
	}
	parts, err := option.ExpandProxyCommand(cmdSpec.Command(), tc, lookupEnv)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrDialFailed, err, domi18n.KeyDialProxyCmdParseFailed)
	}
	if len(parts) == 0 {
		return nil, domi18n.EF(ports.ErrDialFailed, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "ProxyCommand"))
	}
	procSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command: parts[0],
		Args:    parts[1:],
	})
	if err != nil {
		return nil, domi18n.WrapSentinel(ports.ErrDialFailed, err)
	}
	emitDiag(ctx, d.diagSink, 1, "sshnet.dial", hop.Endpoint().String(),
		fmt.Sprintf("starting ProxyCommand executable %q with %d args", procSpec.Command(), len(procSpec.Args())))
	conn, err := d.process.DialStdio(ctx, procSpec)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, domi18n.WrapS(ports.ErrDialFailed, err, domi18n.KeyDialProxyCmdStartFailed)
	}
	return conn, nil
}

func (d *Dialer) buildHopTokenContext(hop plan.HopSpec) option.TokenContext {
	tc := option.TokenContext{
		TargetHost:   hop.Endpoint().Host().String(),
		Port:         hop.Endpoint().Port(),
		RemoteUser:   hop.Username().String(),
		OriginalHost: hop.OriginalHost().String(),
	}
	if d.env != nil {
		if id, err := d.env.LookupLocalIdentity(); err == nil {
			tc = id.ApplyToTokenContext(tc)
		}
	}
	return tc
}

// performSSHHandshake 在可暂停 ConnectTimeout 与 core/conc.RunScoped 看门狗保护下执行 ssh.NewClientConn，
// 确保取消或未暂停的超时均能立即关闭 rawConn 解阻，同时在交互提示期暂停超时倒计时。
func performSSHHandshake(
	ctx context.Context,
	pd *chanconn.PausableDeadline,
	rawConn net.Conn,
	addr string,
	cfg *ssh.ClientConfig,
) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	var sshConn ssh.Conn
	var chans <-chan ssh.NewChannel
	var reqs <-chan *ssh.Request
	var hsErr error
	err := pd.RunWithWatchdog(ctx, func() { _ = rawConn.Close() }, func() error {
		sshConn, chans, reqs, hsErr = ssh.NewClientConn(rawConn, addr, cfg)
		return nil
	})
	if hsErr != nil {
		return nil, nil, nil, hsErr
	}
	if err != nil {
		if sshConn != nil {
			_ = sshConn.Close()
		}
		return nil, nil, nil, err
	}
	if ctx.Err() != nil {
		if sshConn != nil {
			_ = sshConn.Close()
		}
		return nil, nil, nil, context.Cause(ctx)
	}
	return sshConn, chans, reqs, nil
}

func classifyHandshakeErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		return ctx.Err()
	}
	if errors.Is(err, ports.ErrHostKeyMismatch) || errors.Is(err, ports.ErrHostKeyUnknown) ||
		errors.Is(err, ports.ErrHostKeyRevoked) || errors.Is(err, ports.ErrAuthFailed) ||
		errors.Is(err, ports.ErrSignerUnavailable) || errors.Is(err, ports.ErrDialFailed) {
		return err
	}
	if strings.Contains(err.Error(), "unable to authenticate") {
		return domi18n.WrapSentinel(ports.ErrAuthFailed, err)
	}
	return domi18n.WrapSentinel(ports.ErrDialFailed, err)
}
