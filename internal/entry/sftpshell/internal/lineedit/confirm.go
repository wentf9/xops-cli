package lineedit

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const defaultConfirmMaxBytes = 256

//xops:failclosed
type ConfirmOutcome uint8

const (
	ConfirmInvalid ConfirmOutcome = iota
	ConfirmYes
	ConfirmNo
	ConfirmAborted
	ConfirmAll
	ConfirmSkipAll
	ConfirmQuit
)

type ConfirmMode uint8

const (
	ConfirmModeBinary ConfirmMode = iota
	ConfirmModeMulti
)

type ConfirmConfig struct {
	Prompt         string
	MaxLineBytes   int
	DisconnectCh   <-chan struct{}
	EscTimeout     time.Duration
	Session        *SessionState
	Mode           ConfirmMode
	Style          termstyle.Styler
	SuppressOutput bool
}

type ConfirmResult struct {
	Outcome      ConfirmOutcome
	Answer       string
	Disconnected bool
}

func ReadConfirm(
	ctx context.Context,
	cfg ConfirmConfig,
	//xops:borrowed
	term TermHandle,
) (ConfirmResult, error) {
	if ctx == nil {
		return ConfirmResult{}, i18n.E(i18n.KeySFTPNilContext)
	}
	if err := ctx.Err(); err != nil {
		return ConfirmResult{}, err
	}
	maxBytes := cfg.MaxLineBytes
	if maxBytes <= 0 {
		maxBytes = defaultConfirmMaxBytes
	}
	st := newEditState(Config{
		Prompt:         cfg.Prompt,
		MaxLineBytes:   maxBytes,
		DisconnectCh:   cfg.DisconnectCh,
		EscTimeout:     cfg.EscTimeout,
		Session:        cfg.Session,
		Style:          cfg.Style,
		SuppressOutput: cfg.SuppressOutput,
	})
	st.confirmMode = true
	res, err := runEditState(ctx, st, term)
	if err != nil {
		return ConfirmResult{Outcome: ConfirmAborted}, err
	}
	if res.Disconnected {
		return ConfirmResult{Outcome: ConfirmAborted, Disconnected: true}, nil
	}
	if res.Interrupted {
		return ConfirmResult{Outcome: ConfirmAborted}, nil
	}
	if res.EOF && res.Line == "" {
		return ConfirmResult{Outcome: ConfirmAborted}, io.EOF
	}
	return classifyConfirmAnswer(res.Line, cfg.Mode == ConfirmModeMulti), nil
}

func classifyConfirmAnswer(raw string, multi bool) ConfirmResult {
	ans := strings.ToLower(strings.TrimSpace(raw))
	switch ans {
	case "y", "yes":
		return ConfirmResult{Outcome: ConfirmYes, Answer: raw}
	case "a", "all":
		if multi {
			return ConfirmResult{Outcome: ConfirmAll, Answer: raw}
		}
	case "s", "skip", "skip-all":
		if multi {
			return ConfirmResult{Outcome: ConfirmSkipAll, Answer: raw}
		}
	case "q", "quit":
		if multi {
			return ConfirmResult{Outcome: ConfirmQuit, Answer: raw}
		}
	}
	return ConfirmResult{Outcome: ConfirmNo, Answer: raw}
}
