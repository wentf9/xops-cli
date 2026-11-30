package interact

import (
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// StreamSpec 是构造基于自定义输入/输出流的确定性 Interaction 的显式入参规格（供 TCK 与单元测试使用）。
// Localizer 为可选配置：为 nil 时自动回退至内置英文默认 Localizer；
// 若传入非 nil 但未初始化或无效的 *i18n.Localizer，NewStreamInteraction 严格失败关闭返回 ports.ErrInvalidArgument。
type StreamSpec struct {
	In          io.Reader
	Out         io.Writer
	Interactive bool
	Localizer   *i18n.Localizer
	// Askpass 可选配置确定性 SSH_ASKPASS 依赖（仅显式提供非 nil Env 且 !Disabled 时生效，避免测试误触宿主环境）。
	Askpass AskpassConfig
}

// Interaction 实现 ports.InteractionPort 与 ports.SecretPromptCapable，支持真实本机 TTY（含 Unix /dev/tty 回退、
// Windows Console 与按请求级 AllowAskpass 隔离的 SSH_ASKPASS 外部程序钩子）以及确定性自定义流模式；
// 持有并发安全可热替换的本地化渲染器，零值恒不可交互并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type Interaction struct {
	mu          sync.Mutex
	inFile      *os.File
	outFile     *os.File
	allowDevTTY bool

	streamMode  bool
	streamIn    io.Reader
	streamOut   io.Writer
	interactive bool
	localizer   atomic.Pointer[i18n.Localizer]
	fallbackLoc *i18n.Localizer
	askpassCfg  atomic.Pointer[askpassRuntime]
	valid       bool
}

// 编译期接口契约断言。
var (
	_ ports.InteractionPort     = (*Interaction)(nil)
	_ ports.SecretPromptCapable = (*Interaction)(nil)
)

// NewTTYInteraction 构造绑定当前进程标准输入/输出（Unix 下允许回退 /dev/tty，并默认启用进程环境 SSH_ASKPASS）的交互适配器。
func NewTTYInteraction() *Interaction {
	ui := &Interaction{
		inFile:      os.Stdin,
		outFile:     os.Stdout,
		allowDevTTY: true,
		valid:       true,
	}
	ui.initLocalizer(nil)
	ui.askpassCfg.Store(newAskpassRuntime(AskpassConfig{}, true))
	return ui
}

// NewFileInteraction 构造绑定显式文件句柄的交互适配器（不回退 /dev/tty，便于确定性测试非 TTY 拒绝路径）。
func NewFileInteraction(in, out *os.File) (*Interaction, error) {
	if in == nil || out == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractNilFileHandles)
	}
	ui := &Interaction{
		inFile:  in,
		outFile: out,
		valid:   true,
	}
	ui.initLocalizer(nil)
	ui.askpassCfg.Store(newAskpassRuntime(AskpassConfig{}, true))
	return ui, nil
}

// NewStreamInteraction 构造基于内存/管道流的确定性交互适配器，供 TCK 与上层测试驱动。
// 若 spec.Localizer 非 nil 但无效（!spec.Localizer.IsValid()），严格失败关闭返回 ports.ErrInvalidArgument。
func NewStreamInteraction(spec StreamSpec) (*Interaction, error) {
	if spec.In == nil || spec.Out == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractNilStreamHandles)
	}
	if spec.Localizer != nil && !spec.Localizer.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractInvalidRequest, i18n.Str("kind", "StreamSpec.Localizer"))
	}
	ui := &Interaction{
		streamMode:  true,
		streamIn:    spec.In,
		streamOut:   spec.Out,
		interactive: spec.Interactive,
		valid:       true,
	}
	ui.initLocalizer(spec.Localizer)
	ui.askpassCfg.Store(newAskpassRuntime(spec.Askpass, spec.Askpass.Env != nil && !spec.Askpass.Disabled))
	return ui, nil
}

// SetAskpassConfig 并发安全地配置当前交互适配器用于 SSH_ASKPASS 的环境变量与只读文件端口；
// 接收者为 nil 或零值时安全忽略。
func (i *Interaction) SetAskpassConfig(cfg AskpassConfig) {
	if i == nil || !i.valid {
		return
	}
	i.askpassCfg.Store(newAskpassRuntime(cfg, !cfg.Disabled))
}

// SetLocalizer 并发安全地热切换当前交互适配器使用的本地化渲染器（供 TUI 切换语言后同步 SSH 接管提示）。
// 契约约定：
//   - 接收者为 nil 或未初始化零值时安全忽略（保持失败关闭）；
//   - 传入有效 *i18n.Localizer 时原子切换为新渲染器；
//   - 传入 nil（显式重置）或非 nil 无效 *i18n.Localizer（失败关闭降级）均原子重置为内置规范英文回退渲染器。
func (i *Interaction) SetLocalizer(loc *i18n.Localizer) {
	if i == nil || !i.valid {
		return
	}
	if loc != nil && loc.IsValid() {
		i.localizer.Store(loc)
		return
	}
	i.localizer.Store(nil)
}

func (i *Interaction) initLocalizer(loc *i18n.Localizer) {
	if loc != nil && loc.IsValid() {
		i.fallbackLoc = loc.WithLocale(domi18n.LocaleEn)
		i.localizer.Store(loc)
		return
	}
	if defLoc, err := i18n.DefaultLocalizer(); err == nil && defLoc.IsValid() {
		i.fallbackLoc = defLoc
		i.localizer.Store(defLoc)
	}
}

func (i *Interaction) activeLocalizer() *i18n.Localizer {
	if i == nil || !i.valid {
		return nil
	}
	if loc := i.localizer.Load(); loc != nil && loc.IsValid() {
		return loc
	}
	if i.fallbackLoc != nil && i.fallbackLoc.IsValid() {
		return i.fallbackLoc
	}
	return nil
}

// ttyAvailability 表示实时控制终端探测的失败关闭三态快照（零值恒不可用）。
type ttyAvailability uint8

const (
	ttyUnavailable ttyAvailability = iota
	ttyAvailable
)

// CanInteract 实时探测当前适配器是否具备真实控制终端能力（零值与非 TTY 管道恒返回 false；绝不因 SSH_ASKPASS 放行）。
func (i *Interaction) CanInteract() bool {
	if i == nil || !i.valid {
		return false
	}
	if i.streamMode {
		return i.interactive
	}
	return probeLiveTTYOS(i.inFile, i.outFile, i.allowDevTTY) == ttyAvailable
}

// CanPromptSecret 实现 ports.SecretPromptCapable（ADR-019 B3）：
// 报告是否可通过真实控制 TTY 或合规 SSH_ASKPASS 采集 SSH 认证机密/主机密钥确认；零值恒返回 false。
func (i *Interaction) CanPromptSecret() bool {
	if i == nil || !i.valid {
		return false
	}
	hasTTY := i.CanInteract()
	dec, _, _ := i.resolveAskpassDecision(hasTTY)
	switch dec {
	case askpassUse:
		return true
	case askpassUnavailable:
		return false
	default:
		return hasTTY
	}
}

// Confirm 向用户展示脱敏并本地化的风险提示并要求显式输入 ASCII yes/y 确认（或仅在 req.AllowAskpass()==true 且命中规则时调用 SSH_ASKPASS），
// 其他输入、空行或非零退出码一律失败关闭返回 VerdictDeny。
func (i *Interaction) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	if err := i.checkContext(ctx); err != nil {
		return security.VerdictDeny, err
	}
	if !req.IsValid() {
		return security.VerdictDeny, i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractInvalidRequest, i18n.Str("kind", "ConfirmRequest"))
	}
	if req.AllowAskpass() {
		dec, prog, rt := i.resolveAskpassDecision(i.CanInteract())
		switch dec {
		case askpassUse:
			return i.confirmWithAskpass(ctx, rt, prog, req)
		case askpassUnavailable:
			return security.VerdictDeny, ports.ErrInteractionUnavailable
		}
	}
	prompt := formatConfirmPrompt(i.activeLocalizer(), req)
	line, err := i.promptLine(ctx, prompt, false)
	if err != nil {
		return security.VerdictDeny, err
	}
	defer clear(line)
	answer := strings.ToLower(strings.TrimSpace(string(line)))
	if answer == "y" || answer == "yes" {
		return security.VerdictAllow, nil
	}
	return security.VerdictDeny, nil
}

// PromptApproval 向用户展示不可变 ApprovalEnvelope 摘要并要求显式输入 ASCII 批准词，响应强制绑定规范摘要（INV-E5）。
func (i *Interaction) PromptApproval(ctx context.Context, envelope security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	if err := i.checkContext(ctx); err != nil {
		return zeroVal[ports.ApprovalDecisionResponse](), err
	}
	if !envelope.IsValid() {
		return zeroVal[ports.ApprovalDecisionResponse](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractInvalidRequest, i18n.Str("kind", "ApprovalEnvelope"))
	}
	dig, err := envelope.Digest()
	if err != nil {
		return zeroVal[ports.ApprovalDecisionResponse](), err
	}
	prompt := formatApprovalPrompt(i.activeLocalizer(), envelope, dig)
	line, err := i.promptLine(ctx, prompt, false)
	if err != nil {
		return zeroVal[ports.ApprovalDecisionResponse](), err
	}
	defer clear(line)
	answer := strings.ToLower(strings.TrimSpace(string(line)))
	verdict := security.VerdictDeny
	if answer == "approve" || answer == "yes" || answer == "y" {
		verdict = security.VerdictAllow
	}
	return ports.NewApprovalDecisionResponse(verdict, dig, "")
}

// PromptText 采集非敏感单行文本输入；当 !req.AllowEmpty() 且输入为空时拒绝返回 ErrInvalidArgument。
func (i *Interaction) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	if err := i.checkContext(ctx); err != nil {
		return "", err
	}
	if !req.IsValid() {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractInvalidRequest, i18n.Str("kind", "TextPromptRequest"))
	}
	prompt := formatTextPrompt(i.activeLocalizer(), req.TitleMessage(), req.Title(), req.Subject(), req.BodyMessage(), req.Prompt())
	line, err := i.promptLine(ctx, prompt, false)
	if err != nil {
		return "", err
	}
	text := string(trimLineEnding(line))
	if text == "" && !req.AllowEmpty() {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractEmptyText)
	}
	return text, nil
}

// PromptSecret 以无回显方式采集机密输入并在同步闭包内借出 *secret.SecretBox，退出前无条件清零。
//
//xops:syncclosure
//xops:borrowed
func (i *Interaction) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if err := i.checkContext(ctx); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if !req.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractInvalidRequest, i18n.Str("kind", "SecretPromptRequest"))
	}
	line, err := i.collectSecretLine(ctx, req)
	if err != nil {
		return err
	}
	defer clear(line)
	trimmed := trimLineEnding(line)
	if len(trimmed) == 0 && !req.AllowEmpty() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractEmptySecret)
	}
	return secret.WithBytes(trimmed, func(box *secret.SecretBox) error { return fn(box) })
}

func (i *Interaction) checkContext(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if i == nil || !i.valid {
		return ports.ErrInteractionUnavailable
	}
	return nil
}
