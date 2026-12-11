package interact

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type StreamSpec struct {
	In          io.Reader
	Out         io.Writer
	Interactive bool
	Localizer   *i18n.Localizer
	Askpass     AskpassConfig
	ColorPolicy termstyle.Policy
}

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
	skipNextLF  bool
	ttyBlocked  atomic.Bool
	hooksMu     sync.Mutex
	nextHookID  uint64
	hooks       []promptHookEntry
	localizer   atomic.Pointer[i18n.Localizer]
	fallbackLoc *i18n.Localizer
	askpassCfg  atomic.Pointer[askpassRuntime]
	colorPolicy atomic.Pointer[termstyle.Policy]
	valid       bool
}

type promptHookEntry struct {
	id      uint64
	onStart func()
	onEnd   func()
}

var (
	_ ports.InteractionPort     = (*Interaction)(nil)
	_ ports.ApprovalPort        = (*Interaction)(nil)
	_ ports.SecretPromptCapable = (*Interaction)(nil)
)

func NewTTYInteraction() *Interaction {
	return NewTTYInteractionWithOut(os.Stdout)
}

func NewTTYInteractionWithOut(out *os.File) *Interaction {
	if out == nil {
		out = os.Stdout
	}
	ui := &Interaction{
		inFile:      os.Stdin,
		outFile:     out,
		allowDevTTY: true,
		valid:       true,
	}
	ui.initLocalizer(nil)
	ui.askpassCfg.Store(newAskpassRuntime(AskpassConfig{}, true))
	return ui
}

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
	if spec.ColorPolicy != (termstyle.Policy{}) {
		ui.SetColorPolicy(spec.ColorPolicy)
	}
	return ui, nil
}

func (i *Interaction) SetTTYBlocked(blocked bool) {
	if i == nil || !i.valid {
		return
	}
	i.ttyBlocked.Store(blocked)
}

func (i *Interaction) RegisterPromptHooks(onStart, onEnd func()) (unregister func()) {
	if i == nil || !i.valid || (onStart == nil && onEnd == nil) {
		return func() {}
	}
	i.hooksMu.Lock()
	i.nextHookID++
	id := i.nextHookID
	i.hooks = append(i.hooks, promptHookEntry{
		id:      id,
		onStart: onStart,
		onEnd:   onEnd,
	})
	i.hooksMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			i.removePromptHook(id)
		})
	}
}

func (i *Interaction) removePromptHook(id uint64) {
	i.hooksMu.Lock()
	defer i.hooksMu.Unlock()
	for idx, h := range i.hooks {
		if h.id == id {
			copy(i.hooks[idx:], i.hooks[idx+1:])
			i.hooks[len(i.hooks)-1] = promptHookEntry{}
			i.hooks = i.hooks[:len(i.hooks)-1]
			return
		}
	}
}

func (i *Interaction) beginPromptHooks() func() {
	i.hooksMu.Lock()
	if len(i.hooks) == 0 {
		i.hooksMu.Unlock()
		return func() {}
	}
	active := make([]promptHookEntry, len(i.hooks))
	copy(active, i.hooks)
	i.hooksMu.Unlock()

	for _, h := range active {
		if h.onStart != nil {
			h.onStart()
		}
	}
	return func() {
		for idx := len(active) - 1; idx >= 0; idx-- {
			if active[idx].onEnd != nil {
				active[idx].onEnd()
			}
		}
	}
}

func (i *Interaction) SetAskpassConfig(cfg AskpassConfig) {
	if i == nil || !i.valid {
		return
	}
	i.askpassCfg.Store(newAskpassRuntime(cfg, !cfg.Disabled))
}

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

func (i *Interaction) SetColorPolicy(policy termstyle.Policy) {
	if i == nil || !i.valid {
		return
	}
	p := policy
	i.colorPolicy.Store(&p)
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

type ttyAvailability uint8

const (
	ttyUnavailable ttyAvailability = iota
	ttyAvailable
)

func (i *Interaction) CanInteract() bool {
	if i == nil || !i.valid || i.ttyBlocked.Load() {
		return false
	}
	if i.streamMode {
		return i.interactive
	}
	return probeLiveTTYOS(i.inFile, i.outFile, i.allowDevTTY) == ttyAvailable
}

func (i *Interaction) CanApprove() bool {
	return i.CanInteract()
}

func (i *Interaction) Channel() ports.ApprovalChannel {
	if i == nil || !i.valid {
		return ports.ApprovalChannelInvalid
	}
	return ports.ApprovalChannelTTY
}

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
	loc := i.activeLocalizer()
	line, err := i.promptLine(ctx, func(st termstyle.Styler) string {
		return formatConfirmPromptStyled(loc, st, req)
	}, false)
	if err != nil {
		return security.VerdictDeny, err
	}
	defer clear(line[:cap(line)])
	answer := strings.ToLower(strings.TrimSpace(string(line)))
	if answer == "y" || answer == "yes" {
		return security.VerdictAllow, nil
	}
	return security.VerdictDeny, nil
}

func (i *Interaction) PromptApproval(ctx context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
	if err := i.checkApprovalContext(ctx); err != nil {
		return algebraic.Zero[ports.ApprovalDecisionResponse](), err
	}
	if !req.IsValid() {
		return algebraic.Zero[ports.ApprovalDecisionResponse](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractInvalidRequest, i18n.Str("kind", "ApprovalPromptRequest"))
	}
	if !i.CanApprove() {
		return algebraic.Zero[ports.ApprovalDecisionResponse](), ports.ErrApprovalChannelUnavailable
	}
	loc := i.activeLocalizer()
	line, err := i.promptLine(ctx, func(st termstyle.Styler) string {
		return formatApprovalPromptStyled(loc, st, req)
	}, false)
	if err != nil {
		return i.handleApprovalPromptErr(req, err)
	}
	defer clear(line[:cap(line)])
	decision := classifyApprovalAnswer(string(line))
	return ports.NewApprovalDecisionResponse(decision, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
}

func (i *Interaction) checkApprovalContext(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if i == nil || !i.valid {
		return ports.ErrApprovalChannelUnavailable
	}
	return nil
}

func (i *Interaction) handleApprovalPromptErr(req ports.ApprovalPromptRequest, err error) (ports.ApprovalDecisionResponse, error) {
	if errors.Is(err, ports.ErrInteractionUnavailable) {
		return algebraic.Zero[ports.ApprovalDecisionResponse](), ports.ErrApprovalChannelUnavailable
	}
	if errors.Is(err, ports.ErrInteractionCanceled) {
		return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionCanceled, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
	}
	return algebraic.Zero[ports.ApprovalDecisionResponse](), err
}

func classifyApprovalAnswer(raw string) ports.ApprovalDecisionKind {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "approve", "yes", "y":
		return ports.ApprovalDecisionApproved
	case "cancel":
		return ports.ApprovalDecisionCanceled
	default:
		return ports.ApprovalDecisionDenied
	}
}

func (i *Interaction) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	if err := i.checkContext(ctx); err != nil {
		return "", err
	}
	if !req.IsValid() {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractInvalidRequest, i18n.Str("kind", "TextPromptRequest"))
	}
	loc := i.activeLocalizer()
	line, err := i.promptLine(ctx, func(st termstyle.Styler) string {
		return formatTextPromptStyled(loc, st, req.TitleMessage(), req.Title(), req.Subject(), req.BodyMessage(), req.Prompt())
	}, false)
	if err != nil {
		return "", err
	}
	text := string(trimLineEnding(line))
	if text == "" && !req.AllowEmpty() {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyInteractEmptyText)
	}
	return text, nil
}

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
	defer clear(line[:cap(line)])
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
