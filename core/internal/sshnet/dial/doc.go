// Package dial 实现 XOps v2 基于 golang.org/x/crypto/ssh 的真实 SSH 拨号、传输连接与会话适配器
// （ports.DialerPort / ports.TransportConn / ports.RemoteSession / ports.KeySignerPort，ADR-009 / ADR-015 / ADR-019）。
//
// 核心安全与并发不变量：
//   - 全包 0 裸 go 语句，所有异步看门狗、Agent 转发路由与数据面流泵均受 core/conc.Nursery（RunScoped/NewNursery）监督；
//   - 所有基于 ssh.Channel（无原生 SetDeadline）的多跳连接均封装为 chanconn.WatchedConn，
//     在取消或截止时间到期时经看门狗立即关闭通道唤醒阻塞读写（ADR-015）；
//   - 严禁给 ssh.Session.Stdin 赋值（规避 x/crypto/ssh 孤儿拷贝协程泄漏），统一由 remotesess.Session 预绑定管道或直控通道；
//   - 严禁使用 ssh.InsecureIgnoreHostKey，所有服务端主机密钥均经 ports.HostTrustPort 强制核验；
//   - 全部明文凭据均通过 SecretVault.WithSecret + box.Use 或 secret.WithBytes 同步消费，全包零 nolint 豁免；
//   - 面向 Wave 2（sshnet/{sftp,forward,mux}）在 TransportConn 上暴露受 lifeNursery 监督的通道、子系统、快照与全局请求原语
//     （OpenChannel / OpenWatchedChannel / OpenSubsystem / SendGlobalRequest / WaitDone / OpenRemoteFS / ActiveChannels）。
package dial

import (
	"context"
	"net"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultClientVersion          = "SSH-2.0-XOps-2.0"
	defaultTOTPDigits             = 6
	defaultTOTPPeriodSecond int64 = 30
	maxKIChallengeRounds          = 16
	maxKIQuestionsPerRound        = 32
	maxKIBannerBytes              = 4096
)

// DialContextFunc 定义底层流传输拨号函数签名（为空时默认使用 (&net.Dialer{}).DialContext）。
// 测试夹具可注入回环重定向函数将测试端点映射至进程内 127.0.0.1 SSH 桩，绝不连接外部真实主机。
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// RemoteFSFactory 为 Phase 4（P4-T2 sshnet/sftp）预留的 SFTP 客户端构造注入点：
// 接收 *TransportConn 以便直接复用 OpenSubsystem(ctx, "sftp")、WaitDone 与 lifeNursery/WatchedConn 护栏。
type RemoteFSFactory func(ctx context.Context, conn *TransportConn) (ports.RemoteFSPort, error)

// KeySignerConfig 与 KeySigner 为 core/internal/sshnet/dial/keysigner 的便捷别名，
// 供上层装配与测试在不直接感知子包路径时统一构造 ports.KeySignerPort。
type (
	KeySignerConfig = keysigner.Config
	KeySigner       = keysigner.KeySigner
)

// NewKeySigner 构造基于 OperatorReadFS / SecretVault / SSHAgentPort 的真实 ports.KeySignerPort 适配器。
func NewKeySigner(cfg KeySignerConfig) (*KeySigner, error) {
	return keysigner.NewKeySigner(cfg)
}

// Config 描述 Dialer 的显式出站依赖配置（全依赖注入，零全局单例与隐式环境变量）。
type Config struct {
	// HostTrust 是必填的主机密钥信任库端口（严禁缺省或降级为不校验模式）。
	HostTrust ports.HostTrustPort
	// DNSResolver 可选注入全仓统一网络 DNS 解析端口（自定义 DNS → 系统 DNS），同时承载拨号期 A/AAAA 解析与 VerifyHostKeyDNS SSHFP 核验。
	DNSResolver ports.DNSResolverPort
	// Vault 可选注入凭据库，用于 Password、加密私钥口令及 Keyboard-Interactive 凭据/TOTP 消费。
	Vault ports.SecretVault
	// KeySigner 可选注入外部公钥签名器端口（仅在 ReadFS == nil 时由 Dialer 委托使用）。
	KeySigner ports.KeySignerPort
	// Agent 可选注入本机 SSH Agent 端口。
	Agent ports.SSHAgentPort
	// ReadFS 可选注入操作员本地只读文件端口，用于按策略读取私钥与证书文件（绝不直接调用 os.Open）。
	ReadFS ports.OperatorReadFS
	// Process 可选注入子进程端口，用于执行 ProxyCommand（DialStdio）与 Keyboard-Interactive RuleCommand。
	Process ports.ProcessPort
	// Interaction 可选注入人工交互端口，用于 StrictHostKeyChecking=ask 确认、加密私钥口令及未知质询应答。
	Interaction ports.InteractionPort
	// Clock 可选注入时钟端口（用于 TOTP 窗口与通道截止时间判断，为空时回退系统时间）。
	Clock ports.Clock
	// Env 可选注入只读环境与本机身份信息端口，用于展开私钥路径 "~/" 与 ProxyCommand 令牌。
	Env ports.EnvPort
	// DialContext 可选覆盖底层 TCP 拨号器。
	DialContext DialContextFunc
	// OpenRemoteFS 可选注入 SFTP 子系统工厂（未配置时 TransportConn.OpenRemoteFS 返回 ErrUnsupported）。
	OpenRemoteFS RemoteFSFactory
	// ClientVersion 可选覆盖 SSH 客户端标识串（须以 "SSH-2.0-" 开头且不含换行）。
	ClientVersion string
	// DisallowForwardAgent 为 true 时从传输层物理封堵全部 auth-agent-req@openssh.com 与 auth-agent@openssh.com 转发（ADR-019 A2，MCP 恒置 true）。
	DisallowForwardAgent bool
	// DiagnosticSink 可选注入专用有界诊断接收器（ADR-019 C3；为 nil 时零开销，严禁持锁调用或传入明文机密）。
	DiagnosticSink ports.DiagnosticSink
}

// Dialer 是基于 golang.org/x/crypto/ssh 的真实多跳拨号适配器，实现 ports.DialerPort；零值恒失败关闭。
//
//xops:opaque
//xops:failclosed
type Dialer struct {
	hostTrust            ports.HostTrustPort
	dnsResolver          ports.DNSResolverPort
	vault                ports.SecretVault
	keySigner            ports.KeySignerPort
	agent                ports.SSHAgentPort
	readFS               ports.OperatorReadFS
	process              ports.ProcessPort
	interaction          ports.InteractionPort
	clock                ports.Clock
	env                  ports.EnvPort
	dialContext          DialContextFunc
	hasCustomDialer      bool
	openRemoteFS         RemoteFSFactory
	clientVersion        string
	disallowForwardAgent bool
	diagSink             ports.DiagnosticSink
	valid                bool
}

// NewDialer 校验必填 HostTrustPort 与可选客户端版本标识并构造不可变 Dialer。
func NewDialer(cfg Config) (*Dialer, error) {
	if cfg.HostTrust == nil {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "HostTrust"))
	}
	clientVer := cfg.ClientVersion
	if clientVer == "" {
		clientVer = defaultClientVersion
	}
	if !strings.HasPrefix(clientVer, "SSH-2.0-") || strings.ContainsAny(clientVer, "\r\n") {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "ClientVersion"), domi18n.BoundStr("value", clientVer))
	}
	return &Dialer{
		hostTrust:            cfg.HostTrust,
		dnsResolver:          cfg.DNSResolver,
		vault:                cfg.Vault,
		keySigner:            cfg.KeySigner,
		agent:                cfg.Agent,
		readFS:               cfg.ReadFS,
		process:              cfg.Process,
		interaction:          cfg.Interaction,
		clock:                cfg.Clock,
		env:                  cfg.Env,
		dialContext:          cfg.DialContext,
		hasCustomDialer:      cfg.DialContext != nil,
		openRemoteFS:         cfg.OpenRemoteFS,
		clientVersion:        clientVer,
		disallowForwardAgent: cfg.DisallowForwardAgent,
		diagSink:             cfg.DiagnosticSink,
		valid:                true,
	}, nil
}

// emitDiag 在锁外向可选 DiagnosticSink 发送单条脱敏规范英文诊断记录（nil 接收器零开销）。
func emitDiag(ctx context.Context, sink ports.DiagnosticSink, level uint8, scope, hostLabel, msg string) {
	if sink == nil || msg == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	traceOpt := algebraic.None[security.TraceID]()
	if tid, ok := trace.TraceIDFromContext(ctx); ok {
		traceOpt = algebraic.Some(tid)
	}
	rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     level,
		Scope:     scope,
		TraceID:   traceOpt,
		HostLabel: hostLabel,
		Message:   msg,
	})
	if err != nil {
		return
	}
	sink.Emit(ctx, rec)
}
