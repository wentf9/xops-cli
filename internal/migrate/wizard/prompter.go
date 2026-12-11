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
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

var _ Prompter = (*LinePrompter)(nil)

type LinePrompter struct {
	ctxReader ports.ContextReader
	reader    *bufio.Reader
	out       io.Writer
	isTTY     bool
	loc       *i18n.Localizer
}

func NewLinePrompter(in io.Reader, out io.Writer, isTTY bool) *LinePrompter {
	var cr ports.ContextReader
	var r *bufio.Reader
	if in != nil {
		if cReader, ok := in.(ports.ContextReader); ok {
			cr = cReader
		} else {
			r = bufio.NewReader(in)
		}
	}
	return &LinePrompter{
		ctxReader: cr,
		reader:    r,
		out:       out,
		isTTY:     isTTY,
	}
}

func (p *LinePrompter) WithLocalizer(loc *i18n.Localizer) *LinePrompter {
	if p != nil {
		p.loc = loc
	}
	return p
}

func (p *LinePrompter) IsInteractive() bool {
	return p != nil && p.isTTY && (p.ctxReader != nil || p.reader != nil) && p.out != nil
}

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

func (p *LinePrompter) InputLine(ctx context.Context, prompt string) (string, error) {
	if err := p.checkReady(ctx); err != nil {
		return "", err
	}
	if prompt != "" {
		if _, err := io.WriteString(p.out, prompt); err != nil {
			return "", err
		}
	}
	var (
		line string
		err  error
	)
	if p.ctxReader != nil {
		line, err = readBoundedContextLine(ctx, p.ctxReader, maxPromptLineBytes)
	} else {
		line, err = readBoundedLine(p.reader, maxPromptLineBytes)
	}
	if err != nil {
		if prompt != "" && (ctx.Err() != nil || errors.Is(err, ErrCanceled)) {
			_, _ = io.WriteString(p.out, "\n")
		}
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

func readBoundedContextLine(ctx context.Context, r ports.ContextReader, maxBytes int) (string, error) {
	var raw []byte
	var one [1]byte
	exceeded := false
	total := 0
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		n, err := r.ReadContext(ctx, one[:])
		if n > 0 {
			if appendContextLineByte(&raw, one[0], &total, maxBytes, &exceeded) {
				return finishBoundedLine(raw, total, maxBytes, exceeded, nil)
			}
		}
		if err != nil {
			return finishContextLineErr(ctx, raw, total, maxBytes, exceeded, err)
		}
	}
}

func appendContextLineByte(raw *[]byte, ch byte, total *int, maxBytes int, exceeded *bool) bool {
	*total++
	if *exceeded || *total > maxBytes {
		*exceeded = true
	} else {
		*raw = append(*raw, ch)
	}
	return ch == '\n'
}

func finishContextLineErr(ctx context.Context, raw []byte, total, maxBytes int, exceeded bool, err error) (string, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", ctxErr
	}
	return finishBoundedLine(raw, total, maxBytes, exceeded, err)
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
