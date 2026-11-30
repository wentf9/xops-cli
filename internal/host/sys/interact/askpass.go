package interact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	maxAskpassOutputBytes  = 64 * 1024 // SSH_ASKPASS 标准输出首行字节上限（64 KiB，ADR-019 B3）
	maxAskpassShebangBytes = 512       // Windows #! shebang 首行有界读取上限（512 B，ADR-019 B3）
	askpassWaitDelay       = time.Second
)

// AskpassConfig 配置交互适配器在满足 OpenSSH SSH_ASKPASS 触发条件时所使用的只读环境变量与文件读取端口。
// 零值字段在 TTY/File 适配器中默认回退至当前进程环境与 osfs.NewOperatorReadFS()；
// 在 StreamSpec 中仅当显式提供非 nil Env 且 Disabled 为 false 时生效，避免测试意外读取宿主环境。
type AskpassConfig struct {
	// Env 提供只读环境变量查询（SSH_ASKPASS / SSH_ASKPASS_REQUIRE / DISPLAY / WAYLAND_DISPLAY）；为 nil 时读取本机进程环境。
	Env ports.EnvPort
	// ReadFS 提供 Windows #! shebang 首行有界只读访问；为 nil 时默认使用 osfs.NewOperatorReadFS()。
	ReadFS ports.OperatorReadFS
	// Disabled 显式置为 true 时彻底禁用 SSH_ASKPASS 回退。
	Disabled bool
}

type askpassRuntime struct {
	enabled bool
	env     ports.EnvPort
	readFS  ports.OperatorReadFS
}

func newAskpassRuntime(cfg AskpassConfig, enabled bool) *askpassRuntime {
	if !enabled || cfg.Disabled {
		return &askpassRuntime{enabled: false}
	}
	readFS := cfg.ReadFS
	if readFS == nil {
		readFS = osfs.NewOperatorReadFS()
	}
	return &askpassRuntime{
		enabled: true,
		env:     cfg.Env,
		readFS:  readFS,
	}
}

func (r *askpassRuntime) lookupEnv(key string) (string, bool) {
	if r == nil {
		return "", false
	}
	if r.env != nil {
		return r.env.LookupEnv(key)
	}
	return os.LookupEnv(key)
}

func (r *askpassRuntime) childEnviron(promptMode string) []string {
	var base []string
	if r != nil && r.env != nil {
		envMap := r.env.Environ()
		base = make([]string, 0, len(envMap)+1)
		for _, k := range slices.Sorted(maps.Keys(envMap)) {
			base = append(base, k+"="+envMap[k])
		}
	} else {
		base = slices.Clone(os.Environ())
	}
	return append(base, "SSH_ASKPASS_PROMPT="+promptMode)
}

type askpassDecision uint8

const (
	askpassFallbackTTY askpassDecision = iota
	askpassUse
	askpassUnavailable
)

func (i *Interaction) resolveAskpassDecision(hasTTY bool) (askpassDecision, string, *askpassRuntime) {
	rt := i.askpassCfg.Load()
	if rt == nil || !rt.enabled {
		return askpassFallbackTTY, "", nil
	}
	progRaw, _ := rt.lookupEnv("SSH_ASKPASS")
	prog := strings.TrimSpace(progRaw)
	reqRaw, _ := rt.lookupEnv("SSH_ASKPASS_REQUIRE")
	reqMode := strings.ToLower(strings.TrimSpace(reqRaw))
	disp, _ := rt.lookupEnv("DISPLAY")
	wayland, _ := rt.lookupEnv("WAYLAND_DISPLAY")
	hasDisplay := strings.TrimSpace(disp) != "" || strings.TrimSpace(wayland) != ""

	switch reqMode {
	case "never":
		return askpassFallbackTTY, "", rt
	case "force":
		if prog != "" {
			return askpassUse, prog, rt
		}
		return askpassUnavailable, "", rt
	case "prefer":
		if prog != "" && hasDisplay {
			return askpassUse, prog, rt
		}
		return askpassFallbackTTY, "", rt
	case "":
		if !hasTTY && prog != "" && hasDisplay {
			return askpassUse, prog, rt
		}
		return askpassFallbackTTY, "", rt
	default:
		// 未知 SSH_ASKPASS_REQUIRE 取值按失败关闭语义禁用 askpass 触发。
		return askpassFallbackTTY, "", rt
	}
}

func (i *Interaction) collectSecretLine(ctx context.Context, req ports.SecretPromptRequest) ([]byte, error) {
	if req.AllowAskpass() {
		dec, prog, rt := i.resolveAskpassDecision(i.CanInteract())
		switch dec {
		case askpassUse:
			prompt := strings.TrimSpace(formatTextPrompt(i.activeLocalizer(), req.TitleMessage(), req.Title(), req.Subject(), req.BodyMessage(), req.Prompt()))
			return runAskpassSecret(ctx, rt, prog, prompt)
		case askpassUnavailable:
			return nil, ports.ErrInteractionUnavailable
		}
	}
	prompt := formatTextPrompt(i.activeLocalizer(), req.TitleMessage(), req.Title(), req.Subject(), req.BodyMessage(), req.Prompt())
	return i.promptLine(ctx, prompt, true)
}

func (i *Interaction) confirmWithAskpass(ctx context.Context, rt *askpassRuntime, prog string, req ports.ConfirmRequest) (security.Verdict, error) {
	prompt := formatAskpassConfirmPrompt(i.activeLocalizer(), req)
	execPath, args, err := resolveAskpassCommandOS(ctx, prog, prompt, rt.readFS)
	if err != nil {
		return security.VerdictDeny, err
	}
	waitErr, err := runAskpassProcess(ctx, rt, execPath, args, "confirm", io.Discard)
	if err != nil {
		return security.VerdictDeny, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return security.VerdictDeny, ctxErr
	}
	if waitErr == nil {
		return security.VerdictAllow, nil
	}
	if _, ok := errors.AsType[*exec.ExitError](waitErr); ok {
		return security.VerdictDeny, nil
	}
	return security.VerdictDeny, waitErr
}

func runAskpassSecret(ctx context.Context, rt *askpassRuntime, prog, prompt string) ([]byte, error) {
	execPath, args, err := resolveAskpassCommandOS(ctx, prog, prompt, rt.readFS)
	if err != nil {
		return nil, err
	}
	buf := &askpassFirstLineBuffer{limit: maxAskpassOutputBytes}
	waitErr, err := runAskpassProcess(ctx, rt, execPath, args, "", buf)
	if err != nil {
		buf.wipe()
		return nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		buf.wipe()
		return nil, ctxErr
	}
	if waitErr != nil {
		buf.wipe()
		if _, ok := errors.AsType[*exec.ExitError](waitErr); ok {
			return nil, ports.ErrInteractionCanceled
		}
		return nil, waitErr
	}
	if buf.isTooLong() {
		buf.wipe()
		return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyInteractLineTooLong, i18n.Int("max", maxAskpassOutputBytes))
	}
	// 所有权移交调用方（PromptSecret 的 defer clear(line) 负责最终零化）。
	return buf.takeLine(), nil
}

func runAskpassProcess(ctx context.Context, rt *askpassRuntime, execPath string, args []string, promptMode string, stdout io.Writer) (waitErr error, startErr error) {
	nullDev, err := osfs.OpenNullDevice()
	if err != nil {
		return nil, err
	}
	defer func() { _ = nullDev.Close() }()

	cmd := exec.CommandContext(ctx, execPath, args...)
	cmd.WaitDelay = askpassWaitDelay
	cmd.Stdin = nullDev
	cmd.Stdout = stdout
	cmd.Stderr = io.Discard
	cmd.Env = rt.childEnviron(promptMode)
	configureAskpassCmdOS(cmd)

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	cleanup := attachAskpassCleanupOS(cmd)
	stopCancel := context.AfterFunc(ctx, cleanup)
	defer stopCancel()
	defer cleanup()

	return cmd.Wait(), nil
}

// askpassFirstLineBuffer 仅捕获 SSH_ASKPASS 标准输出首行（上限 64 KiB），丢弃后续行避免 EPIPE，并支持显式 clear 零化。
type askpassFirstLineBuffer struct {
	mu       sync.Mutex
	limit    int
	data     []byte
	doneLine bool
	tooLong  bool
}

func (b *askpassFirstLineBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ch := range p {
		if b.doneLine {
			break
		}
		if ch == '\n' {
			b.doneLine = true
			break
		}
		if len(b.data) < b.limit+1 {
			b.data = append(b.data, ch)
		} else {
			b.tooLong = true
		}
	}
	return len(p), nil
}

func (b *askpassFirstLineBuffer) isTooLong() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tooLong {
		return true
	}
	trimmed := bytes.TrimRight(b.data, "\r")
	return len(trimmed) > b.limit
}

func (b *askpassFirstLineBuffer) takeLine() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.data
	b.data = nil
	return out
}

func (b *askpassFirstLineBuffer) wipe() {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.data)
	b.data = nil
}

func formatAskpassConfirmPrompt(loc *i18n.Localizer, req ports.ConfirmRequest) string {
	var b strings.Builder
	b.WriteString("[")
	b.WriteString(boundPromptSegment(localizeRiskLevel(loc, req.Risk()), maxInteractTitleBytes))
	b.WriteString("] ")
	if title := renderOptionalMessage(loc, req.TitleMessage(), req.Title(), maxInteractTitleBytes); title != "" {
		b.WriteString(title)
		b.WriteString(": ")
	}
	if subject := boundPromptSegment(req.Subject(), maxInteractTitleBytes); subject != "" {
		b.WriteString("(")
		b.WriteString(subject)
		b.WriteString(") ")
	}
	b.WriteString(renderOptionalMessage(loc, req.BodyMessage(), req.Message(), maxInteractBodyBytes))
	return b.String()
}
