package wizard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

var _ Prompter = (*LinePrompter)(nil)

// LinePrompter 是基于显式注入 io.Reader / io.Writer 与 isTTY 标志的标准行交互 Prompter 实现
// （零裸 os.Stdin/os.Stdout、零裸 goroutine、有界单行读取，供 cmd/xops-migrate 直接接入）。
type LinePrompter struct {
	reader *bufio.Reader
	out    io.Writer
	isTTY  bool
	loc    *i18n.Localizer
}

// NewLinePrompter 构造绑定到指定输入流、输出流与 TTY 标识的标准行交互 Prompter。
func NewLinePrompter(in io.Reader, out io.Writer, isTTY bool) *LinePrompter {
	var r *bufio.Reader
	if in != nil {
		r = bufio.NewReader(in)
	}
	return &LinePrompter{
		reader: r,
		out:    out,
		isTTY:  isTTY,
	}
}

// WithLocalizer 为无效选项重试提示绑定本地化渲染器，返回当前实例以便链式装配。
func (p *LinePrompter) WithLocalizer(loc *i18n.Localizer) *LinePrompter {
	if p != nil {
		p.loc = loc
	}
	return p
}

// IsInteractive 报告当前 Prompter 是否具备有效终端流与交互模式（零值与 nil 严格失败关闭）。
func (p *LinePrompter) IsInteractive() bool {
	return p != nil && p.isTTY && p.reader != nil && p.out != nil
}

// Confirm 渲染确认提示并解析 y/yes/n/no 输入（空行取 defaultYes），遇到无效输入最多重试 maxPromptAttempts 次。
func (p *LinePrompter) Confirm(ctx context.Context, prompt string, defaultYes bool) (bool, error) {
	if err := p.checkReady(ctx); err != nil {
		return false, err
	}
	var lastVal string
	for range maxPromptAttempts {
		line, err := p.InputLine(ctx, prompt)
		if err != nil {
			return false, err
		}
		norm := strings.ToLower(strings.TrimSpace(line))
		switch norm {
		case "":
			return defaultYes, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		default:
			lastVal = norm
			p.writeInvalidChoice(norm, "y/n")
		}
	}
	return false, i18n.EF(ErrCanceled, i18n.KeyMigrateWizardInvalidChoice,
		i18n.BoundStr("value", lastVal),
		i18n.Str("allowed", "y/n"),
	)
}

// Choose 打印 1-based 编号选项并读取用户选择，支持编号、完整标签或无歧义唯一前缀匹配，返回 0-based 索引。
func (p *LinePrompter) Choose(ctx context.Context, prompt string, options []string) (int, error) {
	if err := p.checkReady(ctx); err != nil {
		return -1, err
	}
	if len(options) == 0 {
		return -1, domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "options"))
	}
	if err := writeNumberedOptions(p.out, options); err != nil {
		return -1, err
	}
	allowed := "1-" + strconv.Itoa(len(options))
	var lastVal string
	for range maxPromptAttempts {
		line, err := p.InputLine(ctx, prompt)
		if err != nil {
			return -1, err
		}
		if idx, ok := matchChoice(line, options); ok {
			return idx, nil
		}
		lastVal = strings.TrimSpace(line)
		p.writeInvalidChoice(lastVal, allowed)
	}
	return -1, i18n.EF(ErrCanceled, i18n.KeyMigrateWizardInvalidChoice,
		i18n.BoundStr("value", lastVal),
		i18n.Str("allowed", allowed),
	)
}

// InputLine 输出提示并有界读取单行文本（去除尾随 CR/LF）；空输入遇 EOF 视为用户中断并返回 ErrCanceled。
func (p *LinePrompter) InputLine(ctx context.Context, prompt string) (string, error) {
	if err := p.checkReady(ctx); err != nil {
		return "", err
	}
	if prompt != "" {
		if _, err := io.WriteString(p.out, prompt); err != nil {
			return "", err
		}
	}
	line, err := readBoundedLine(p.reader, maxPromptLineBytes)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return line, nil
}

func (p *LinePrompter) checkReady(ctx context.Context) error {
	if ctx == nil {
		return i18n.E(i18n.KeyMigrateSchemaNilContext)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.IsInteractive() {
		return ErrNonInteractiveBlocked
	}
	return nil
}

func (p *LinePrompter) writeInvalidChoice(value, allowed string) {
	msg := i18n.NewMessage(
		i18n.KeyMigrateWizardInvalidChoice,
		i18n.BoundStr("value", value),
		i18n.BoundStr("allowed", allowed),
	)
	text := msg.Canonical()
	if loc := ensureLocalizer(p.loc); loc != nil {
		text = loc.Render(msg)
	}
	_, _ = io.WriteString(p.out, text+"\n")
}

func writeNumberedOptions(w io.Writer, options []string) error {
	for i, opt := range options {
		if _, err := fmt.Fprintf(w, "  %d) %s\n", i+1, opt); err != nil {
			return err
		}
	}
	return nil
}

func matchChoice(raw string, options []string) (int, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return -1, false
	}
	if n, ok := parsePositiveChoiceIndex(trimmed, len(options)); ok {
		return n - 1, true
	}
	for i, opt := range options {
		if strings.EqualFold(trimmed, strings.TrimSpace(opt)) {
			return i, true
		}
	}
	return matchUniquePrefix(strings.ToLower(trimmed), options)
}

func parsePositiveChoiceIndex(s string, maxVal int) (int, bool) {
	if len(s) == 0 || len(s) > 4 {
		return 0, false
	}
	val := 0
	for i := range len(s) {
		ch := s[i]
		if ch < '0' || ch > '9' {
			return 0, false
		}
		val = val*10 + int(ch-'0')
	}
	if val < 1 || val > maxVal {
		return 0, false
	}
	return val, true
}

func matchUniquePrefix(lowerAns string, options []string) (int, bool) {
	matched := -1
	for i, opt := range options {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(opt)), lowerAns) {
			if matched >= 0 {
				return -1, false
			}
			matched = i
		}
	}
	if matched < 0 {
		return -1, false
	}
	return matched, true
}

func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var raw []byte
	exceeded := false
	total := 0
	for {
		chunk, err := r.ReadSlice('\n')
		total += len(chunk)
		if exceeded || total > maxBytes {
			exceeded = true
		} else {
			raw = append(raw, chunk...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return finishBoundedLine(raw, total, maxBytes, exceeded, err)
	}
}

func finishBoundedLine(raw []byte, total, maxBytes int, exceeded bool, readErr error) (string, error) {
	if exceeded {
		return "", domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonFieldMaxExceeded,
			domi18n.Str("field", "input"),
			domi18n.Int("value", total),
			domi18n.Int("max", maxBytes),
		)
	}
	if readErr == nil {
		return strings.TrimRight(string(raw), "\r\n"), nil
	}
	if !errors.Is(readErr, io.EOF) {
		return "", readErr
	}
	if len(raw) == 0 {
		return "", ErrCanceled
	}
	return strings.TrimRight(string(raw), "\r\n"), nil
}
