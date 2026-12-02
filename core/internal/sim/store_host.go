package sim

import (
	"bytes"
	"context"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

// 存储、日志、导入、密钥签名与主机信任纯内存仿真端口的类型别名（零开销复用无环叶包 simports；
// //xops:opaque 与 //xops:failclosed 契约唯一归属 simports 原定义，不在别名处重复标注）。
type (
	SimInventoryStore     = simports.InventoryStore
	SimJournalStore       = simports.JournalStore
	SimFormatImporter     = simports.FormatImporter
	SimFileFormatImporter = simports.FileFormatImporter
	SimKeySigner          = simports.KeySigner
	SimHostTrust          = simports.HostTrust
)

// NewSimInventoryStore 以初始资产图（无效时自动构造空有效图，有效时按值深拷贝隔离）创建存储仿真器。
func NewSimInventoryStore(initial inventory.Graph) (*SimInventoryStore, error) {
	return simports.NewInventoryStore(initial)
}

// NewSimJournalStore 创建空白双代传输 Journal 仿真器。
func NewSimJournalStore() *SimJournalStore { return simports.NewJournalStore() }

// NewSimFormatImporter 创建纯流格式导入仿真器（空格式名默认 "csv"）。
func NewSimFormatImporter(format string) *SimFormatImporter {
	return simports.NewFormatImporter(format)
}

// NewSimFileFormatImporter 创建支持本地文件与递归 include 的离线格式导入仿真器（空格式名默认 "openssh"）。
func NewSimFileFormatImporter(format string) *SimFileFormatImporter {
	return simports.NewFileFormatImporter(format)
}

// NewSimFileFormatImporterWithFS 创建绑定指定 SimOperatorReadFS 的离线格式导入仿真器。
func NewSimFileFormatImporterWithFS(format string, readFS *SimOperatorReadFS) *SimFileFormatImporter {
	return simports.NewFileFormatImporterWithFS(format, readFS)
}

// NewSimKeySigner 创建预置公钥的密钥签名仿真器。
func NewSimKeySigner(keys ...ports.PublicKeyInfo) *SimKeySigner {
	return simports.NewKeySigner(keys...)
}

// NewSimHostTrust 创建空白主机密钥信任库仿真器。
func NewSimHostTrust() *SimHostTrust { return simports.NewHostTrust() }

// SimInteractionPort 实现 ports.InteractionPort 与具名可选接口 ports.SecretPromptCapable（ADR-019 B3）的仿真器；
// CanInteract() 严格代表真实控制 TTY，askpassAvailable 仅对 AllowAskpass()==true 的 Confirm / PromptSecret 生效，
// PromptApproval 与 PromptText 及 AllowAskpass()==false 请求绝不走 askpass 路径。
//
//xops:opaque
//xops:failclosed
type SimInteractionPort struct {
	simBase
	interactive, askpassAvailable   bool
	tamperDigest                    bool
	confirmVerdict, approvalVerdict security.Verdict
	approvalErr                     error
	textReply                       string
	secretReply                     []byte
	lastSecretAllowAskpass          bool
	lastConfirmAllowAskpass         bool
}

// NewSimInteractionPort 创建确定性交互端口仿真器。
func NewSimInteractionPort(interactive bool) *SimInteractionPort {
	return &SimInteractionPort{
		simBase: newSimBase(nil), interactive: interactive,
		confirmVerdict: security.VerdictAllow, approvalVerdict: security.VerdictAllow, textReply: "sim-text",
	}
}

// SetInteractive / SetAskpassAvailable / SetApprovalPolicy / SetReplies 配置交互可用性、askpass 能力与预设回答。
func (i *SimInteractionPort) SetInteractive(en bool) { i.withLock(func() { i.interactive = en }) }
func (i *SimInteractionPort) SetAskpassAvailable(en bool) {
	i.withLock(func() { i.askpassAvailable = en })
}
func (i *SimInteractionPort) SetApprovalPolicy(v security.Verdict, err error, tamper bool) {
	i.withLock(func() { i.approvalVerdict, i.approvalErr, i.tamperDigest = v.Normalize(), err, tamper })
}
func (i *SimInteractionPort) SetReplies(text string, secretBytes []byte) {
	i.withLock(func() { i.textReply, i.secretReply = text, bytes.Clone(secretBytes) })
}

// LastSecretAllowAskpass 与 LastConfirmAllowAskpass 返回最近一次对应请求的 AllowAskpass 标志（供测试观测）。
func (i *SimInteractionPort) LastSecretAllowAskpass() bool {
	return withLockRet(&i.simBase, false, func() bool { return i.lastSecretAllowAskpass })
}
func (i *SimInteractionPort) LastConfirmAllowAskpass() bool {
	return withLockRet(&i.simBase, false, func() bool { return i.lastConfirmAllowAskpass })
}

func (i *SimInteractionPort) CanInteract() bool {
	return withLockRet(&i.simBase, false, func() bool { return i.interactive })
}

// CanPromptSecret 实现 ports.SecretPromptCapable，当具备真实 TTY 或合规 askpass 能力时返回 true。
func (i *SimInteractionPort) CanPromptSecret() bool {
	return withLockRet(&i.simBase, false, func() bool { return i.interactive || i.askpassAvailable })
}

func (i *SimInteractionPort) checkUI(ctx context.Context, hasFn bool, op string, valid, allowAskpass bool) error {
	if err := i.checkFn(ctx, hasFn, op, valid); err != nil {
		return err
	}
	canServe := withLockRet(&i.simBase, false, func() bool {
		return i.interactive || (allowAskpass && i.askpassAvailable)
	})
	if !canServe {
		return ports.ErrInteractionUnavailable
	}
	return nil
}
func (i *SimInteractionPort) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	if err := i.checkUI(ctx, true, "ui.confirm", req.IsValid(), req.AllowAskpass()); err != nil {
		return security.VerdictDeny, err
	}
	return withLockRet(&i.simBase, security.VerdictDeny, func() security.Verdict {
		i.lastConfirmAllowAskpass = req.AllowAskpass()
		return i.confirmVerdict.Normalize()
	}), nil
}
func (i *SimInteractionPort) PromptApproval(ctx context.Context, env security.ApprovalEnvelope) (out ports.ApprovalDecisionResponse, err error) {
	if err = i.checkUI(ctx, true, "ui.approval", env.IsValid(), false); err != nil {
		return out, err
	}
	i.mu.Lock()
	v, aErr, tamper := i.approvalVerdict, i.approvalErr, i.tamperDigest
	i.mu.Unlock()
	dig, dErr := env.Digest()
	if err = firstErr(aErr, dErr); err != nil {
		return out, err
	}
	if tamper {
		raw, _ := dig.Bytes()
		raw[0] ^= 0xff
		dig = security.DigestFromSHA256(raw)
	}
	return ports.NewApprovalDecisionResponse(v.Normalize(), dig, "sim approval")
}
func (i *SimInteractionPort) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	if err := i.checkUI(ctx, true, "ui.text", req.IsValid(), false); err != nil {
		return "", err
	}
	reply := withLockRet(&i.simBase, "", func() string { return i.textReply })
	if reply == "" && !req.AllowEmpty() {
		return "", ports.ErrInteractionCanceled
	}
	return reply, nil
}

// PromptSecret 经 secret.WithBytes 借出受管 *secret.SecretBox，回调退出前无条件清零；
// 无真实 TTY 时严格仅对 req.AllowAskpass()==true 且 askpassAvailable==true 的请求放行。
//
//xops:syncclosure
//xops:borrowed
func (i *SimInteractionPort) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if err := i.checkUI(ctx, fn != nil, "ui.secret", req.IsValid(), req.AllowAskpass()); err != nil {
		return err
	}
	raw := withLockRet(&i.simBase, nil, func() []byte {
		i.lastSecretAllowAskpass = req.AllowAskpass()
		return bytes.Clone(i.secretReply)
	})
	if len(raw) == 0 && !req.AllowEmpty() {
		return ports.ErrInteractionCanceled
	}
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}
