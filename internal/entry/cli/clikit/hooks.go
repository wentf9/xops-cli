package clikit

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type EngineInitOptions struct {
	DNSServers     []string
	PolicyProfile  engine.PolicyProfile
	Locale         domi18n.Locale
	DiagnosticSink engine.DiagnosticSink
	Quiet          bool
	JSONOut        bool
	ColorMode      termstyle.Mode
}

type EngineHandle struct {
	Session                   any
	Inventory                 any
	Vault                     any
	Transfer                  any
	Automation                any
	Streams                   OperationStreamClient
	Reconciler                any
	Close                     func(ctx context.Context) error
	LegacyConfigHintPath      string
	BindPromptPause           func(onStart, onEnd func()) (unregister func())
	StreamTTYCols             func(io.Writer) (int, bool)
	InteractiveRememberActive bool
}

func nonNilPtr[T any](p *T) any {
	if p == nil {
		return nil
	}
	return p
}

func NewEngineHandle(eng *engine.Engine) EngineHandle {
	if eng == nil {
		return EngineHandle{}
	}
	return EngineHandle{
		Session:    nonNilPtr(eng.Session()),
		Inventory:  nonNilPtr(eng.Inventory()),
		Vault:      nonNilPtr(eng.Vault()),
		Transfer:   nonNilPtr(eng.Transfer()),
		Automation: nonNilPtr(eng.Automation()),
		Streams:    eng,
		Reconciler: eng,
		Close:      eng.Close,
	}
}

func BindAll(dst *EngineHandle, src any) {
	if dst == nil || src == nil {
		return
	}
	var c EngineClients
	BindClients(&c, src)
	dst.Session, dst.Inventory, dst.Vault, dst.Transfer = c.Session, c.Inventory, c.Vault, c.Transfer
	dst.Automation, dst.Streams, dst.Reconciler = c.Automation, c.Streams, c.Reconciler
}

func (h EngineHandle) Clients() EngineClients {
	return EngineClients{
		Session:    h.Session,
		Inventory:  h.Inventory,
		Vault:      h.Vault,
		Transfer:   h.Transfer,
		Automation: h.Automation,
		Streams:    h.Streams,
		Reconciler: h.Reconciler,
	}
}

type EngineFactory func(ctx context.Context, opts EngineInitOptions) (EngineHandle, error)

type Runtime struct {
	Stdin                     io.Reader
	Stdout                    io.Writer
	Stderr                    io.Writer
	EngineFactory             EngineFactory
	ShutdownTimeout           time.Duration
	Hooks                     SubEntryHooks
	Global                    CommonFlags
	Catalog                   *i18n.Catalog
	Localizer                 *i18n.Localizer
	LegacyConfigHintPath      string
	SuppressLegacyHint        bool
	PreScannedJSON            algebraic.Option[bool]
	HostColor                 termstyle.HostCaps
	PreScannedColor           algebraic.Option[termstyle.Mode]
	diagFlush                 func()
	bindPromptPause           func(onStart, onEnd func()) (unregister func())
	streamTTYCols             func(io.Writer) (int, bool)
	interactiveRememberActive bool
	commandPath               string
}

func EnsureLocalizer(loc *i18n.Localizer) *i18n.Localizer {
	if loc != nil && loc.IsValid() {
		return loc
	}
	if def, err := i18n.DefaultLocalizer(); err == nil && def.IsValid() {
		return def
	}
	return nil
}

func (r *Runtime) Loc() *i18n.Localizer {
	if r != nil && r.Localizer != nil && r.Localizer.IsValid() {
		return r.Localizer
	}
	if r != nil && r.Catalog != nil && r.Catalog.IsValid() {
		if loc, ok := r.Global.Locale.Get(); ok && loc.IsValid() {
			return r.Catalog.For(loc)
		}
		return r.Catalog.For(domi18n.LocaleEn)
	}
	return EnsureLocalizer(nil)
}

func (r *Runtime) WithPrefix(prefix CommonFlags) *Runtime {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Global = MergeCommonFlags(r.Global, prefix)
	if cp.PreScannedColor.IsNone() {
		if m, ok := prefix.Color.Get(); ok && m.IsValid() {
			cp.PreScannedColor = algebraic.Some(m)
		}
	}
	if baseLoc, ok := r.Global.Locale.Get(); ok && baseLoc.IsValid() {
		cp.Global.Locale = algebraic.Some(baseLoc)
		return &cp
	}
	if loc, ok := prefix.Locale.Get(); ok && loc.IsValid() {
		if resolved := resolvePrefixLocalizer(cp.Catalog, loc); resolved != nil {
			cp.Localizer = resolved
		}
	}
	return &cp
}

func (r *Runtime) WithCommon(local CommonFlags) *Runtime {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Global = MergeCommonFlags(r.Global, local)
	if loc, ok := local.Locale.Get(); ok && loc.IsValid() {
		if resolved := resolvePrefixLocalizer(cp.Catalog, loc); resolved != nil {
			cp.Localizer = resolved
		}
	}
	if cp.PreScannedJSON.IsNone() && local.JSONExplicit.IsSome() {
		cp.PreScannedJSON = local.JSONExplicit
	}
	if m, ok := local.Color.Get(); ok && m.IsValid() {
		cp.PreScannedColor = algebraic.Some(m)
	}
	return &cp
}

type SubcommandDispatch struct {
	RT       *Runtime
	Sub      string
	Rest     []string
	ExitCode int
	Handled  bool
}

func (r *Runtime) PrepareSubcommand(
	cmd string,
	args []string,
	helpText func(*i18n.Localizer) string,
) SubcommandDispatch {
	prefix, rem, err := consumeSubcommandPrefix(args)
	if err != nil {
		return SubcommandDispatch{
			ExitCode: r.withEffectiveColorForCommand(cmd, args).Fail(ExitUsage, r.effectiveJSONForCommand(cmd, args), err),
			Handled:  true,
		}
	}
	if prefix.ShowHelp || len(rem) == 0 || rem[0] == "help" {
		return r.finishSubcommandHelp(cmd, args, prefix, helpText)
	}
	next := r.applySubcommandPrefix(cmd, args, prefix)
	if rem[0] == "--" {
		return SubcommandDispatch{RT: next, Sub: rem[0], Rest: rem}
	}
	return SubcommandDispatch{RT: next, Sub: rem[0], Rest: rem[1:]}
}

func (r *Runtime) finishSubcommandHelp(
	cmd string,
	args []string,
	prefix CommonFlags,
	helpText func(*i18n.Localizer) string,
) SubcommandDispatch {
	helpCommon, hErr := ResolveHelpCommon(resolveCommandSpecForPreScan(cmd), args, prefix)
	if hErr != nil {
		return SubcommandDispatch{
			ExitCode: r.withEffectiveColorForCommand(cmd, args).Fail(ExitUsage, r.effectiveJSONForCommand(cmd, args), hErr),
			Handled:  true,
		}
	}
	next := r.WithCommon(helpCommon)
	if helpText != nil && next != nil {
		_, _ = io.WriteString(next.Stdout, helpText(next.Loc()))
	}
	return SubcommandDispatch{ExitCode: ExitOK, Handled: true}
}

func (r *Runtime) EffectiveLocale() domi18n.Locale {
	if r != nil && r.Localizer != nil && r.Localizer.IsValid() {
		return r.Localizer.Locale()
	}
	if r != nil {
		if loc, ok := r.Global.Locale.Get(); ok && loc.IsValid() {
			return loc
		}
	}
	return domi18n.LocaleEn
}

func (r *Runtime) EffectiveInitOptions(localPolicy engine.PolicyProfile) EngineInitOptions {
	return r.EffectiveInitOptionsFromCommon(CommonFlags{Policy: localPolicy})
}

func (r *Runtime) EffectiveInitOptionsFromCommon(local CommonFlags) EngineInitOptions {
	var base CommonFlags
	if r != nil {
		base = r.Global
	}
	merged := MergeCommonFlags(base, local)
	loc := r.EffectiveLocale()
	if ml, ok := merged.Locale.Get(); ok && ml.IsValid() {
		loc = ml
	}
	colorMode := r.EffectiveColorMode()
	if m, ok := local.Color.Get(); ok && m.IsValid() {
		colorMode = m
	}
	return EngineInitOptions{
		DNSServers:    append([]string(nil), merged.DNSServers...),
		PolicyProfile: merged.Policy,
		Locale:        loc,
		ColorMode:     colorMode,
	}
}

func (r *Runtime) EffectiveJSON(localJSON bool) bool {
	if r == nil {
		return localJSON
	}
	if v, ok := r.PreScannedJSON.Get(); ok {
		return v
	}
	return r.Global.JSON || localJSON
}

func (r *Runtime) EffectiveJSONFromCommon(local CommonFlags) bool {
	if r != nil {
		if v, ok := r.PreScannedJSON.Get(); ok {
			return v
		}
	}
	if v, ok := local.JSONExplicit.Get(); ok {
		return v
	}
	if r == nil {
		return local.JSON
	}
	return r.Global.JSON || local.JSON
}

func (r *Runtime) IsStdinTTY() bool {
	return r != nil && r.Hooks.StdinIsTTY != nil && r.Hooks.StdinIsTTY()
}

func (r *Runtime) IsStdoutTTY() bool {
	if r == nil {
		return false
	}
	if r.Hooks.StdoutIsTTY != nil {
		return r.Hooks.StdoutIsTTY()
	}
	return r.HostColor.Stdout.IsTTY
}

func (r *Runtime) IsStderrTTY() bool {
	return r != nil && r.Hooks.StderrIsTTY != nil && r.Hooks.StderrIsTTY()
}

func (r *Runtime) EffectiveColorMode() termstyle.Mode {
	if r == nil {
		return termstyle.ModeUnset
	}
	if m, ok := r.PreScannedColor.Get(); ok && m.IsValid() {
		return m
	}
	if m, ok := r.Global.Color.Get(); ok && m.IsValid() {
		return m
	}
	return termstyle.ModeUnset
}

func (r *Runtime) ColorPolicy(jsonOut bool) termstyle.Policy {
	if r == nil {
		return termstyle.Policy{JSONOut: true}
	}
	return termstyle.Policy{
		Mode:    r.EffectiveColorMode(),
		JSONOut: jsonOut,
		Host:    r.HostColor,
	}
}

func (r *Runtime) StdoutStyle(jsonOut bool) termstyle.Styler {
	return r.ColorPolicy(jsonOut).StdoutStyler()
}

func (r *Runtime) StderrStyle(jsonOut bool) termstyle.Styler {
	return r.ColorPolicy(jsonOut).StderrStyler()
}

func (r *Runtime) PromptPauseBinder() func(onStart, onEnd func()) (unregister func()) {
	if r == nil {
		return nil
	}
	if r.bindPromptPause != nil {
		return r.bindPromptPause
	}
	return r.Hooks.BindPromptPause
}

const maxLockedWriterUnwrapHops = 8

func (r *Runtime) StreamTTYCols(w io.Writer) (int, bool) {
	if r == nil || w == nil {
		return 0, false
	}
	for range maxLockedWriterUnwrapHops {
		lw, ok := w.(*lockedWriter)
		if !ok {
			break
		}
		if lw == nil || lw.w == nil {
			return 0, false
		}
		w = lw.w
	}
	if _, stillWrapped := w.(*lockedWriter); stillWrapped {
		return 0, false
	}
	if r.streamTTYCols != nil {
		return r.streamTTYCols(w)
	}
	if r.Hooks.StreamTTYCols != nil {
		return r.Hooks.StreamTTYCols(w)
	}
	return 0, false
}

func (r *Runtime) InteractiveRememberActive() bool {
	return r != nil && r.interactiveRememberActive
}

func (r *Runtime) WithCommandPath(cmdPath string) *Runtime {
	if r == nil {
		return nil
	}
	cp := *r
	cp.commandPath = strings.TrimSpace(cmdPath)
	return &cp
}
