package tuiview

import (
	"context"
	"errors"
	"io"
	"slices"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func WatchInitialOperationStreams(
	nursery *conc.Nursery,
	streams []*events.OperationStream,
	prog *tea.Program,
	errInvalidEvent error,
) error {
	for _, stream := range streams {
		st := stream
		if err := nursery.Go(func(wCtx context.Context) error {
			return WatchOperationStream(wCtx, st, prog, errInvalidEvent)
		}); err != nil {
			return err
		}
	}
	return nil
}

func WatchSystemBus(
	ctx context.Context,
	bus *events.SystemBus,
	prog *tea.Program,
	errInvalidEvent error,
	makeDroppedMsg func(delta, total uint64) tea.Msg,
) error {
	sub, err := bus.Subscribe()
	if err != nil {
		return nil
	}
	defer sub.Close()
	for {
		ev, ok, nextErr := sub.Next(ctx)
		if delta := sub.DrainDroppedDelta(); delta > 0 && makeDroppedMsg != nil {
			SendMsg(ctx, prog, makeDroppedMsg(delta, sub.Dropped()))
		}
		if nextErr != nil || !ok {
			return nil
		}
		if msg, pErr := ProjectEvent(ev, errInvalidEvent); pErr == nil {
			SendMsg(ctx, prog, msg)
		}
	}
}

func WatchOperationStream(ctx context.Context, stream *events.OperationStream, prog *tea.Program, errInvalidEvent error) error {
	for {
		ev, ok, err := stream.Next(ctx)
		if err != nil || !ok {
			return nil
		}
		if msg, pErr := ProjectEvent(ev, errInvalidEvent); pErr == nil {
			SendMsg(ctx, prog, msg)
		}
	}
}

func WatchExternalMsgs(ctx context.Context, ch <-chan tea.Msg, prog *tea.Program) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			SendMsg(ctx, prog, msg)
		}
	}
}

func CloseStreamIfNonNil(s *events.OperationStream) {
	if s != nil {
		s.Close()
	}
}

func SendMsg(ctx context.Context, prog *tea.Program, msg tea.Msg) {
	if prog == nil || msg == nil || ctx.Err() != nil {
		return
	}
	prog.Send(msg)
}

type ProgramOptions struct {
	Input                io.Reader
	Output               io.Writer
	Environment          []string
	ColorProfile         algebraic.Option[termstyle.Profile]
	DisableInput         bool
	DisableRenderer      bool
	DisableSignalHandler bool
	InitialWidth         int
	InitialHeight        int
}

func mapColorProfile(p termstyle.Profile) colorprofile.Profile {
	switch p {
	case termstyle.ProfileNone:
		return colorprofile.ASCII
	case termstyle.ProfileANSI16:
		return colorprofile.ANSI
	case termstyle.ProfileANSI256:
		return colorprofile.ANSI256
	case termstyle.ProfileTrueColor:
		return colorprofile.TrueColor
	default:
		return colorprofile.ASCII
	}
}

func BuildTeaProgram(scopeCtx context.Context, opts ProgramOptions, model tea.Model) *tea.Program {
	pOpts := []tea.ProgramOption{tea.WithContext(scopeCtx)}
	if opts.DisableInput {
		pOpts = append(pOpts, tea.WithInput(nil))
	} else if opts.Input != nil {
		pOpts = append(pOpts, tea.WithInput(opts.Input))
	}
	if opts.Output != nil {
		pOpts = append(pOpts, tea.WithOutput(opts.Output))
	}
	if len(opts.Environment) > 0 {
		pOpts = append(pOpts, tea.WithEnvironment(slices.Clone(opts.Environment)))
	}
	if p, ok := opts.ColorProfile.Get(); ok {
		pOpts = append(pOpts, tea.WithColorProfile(mapColorProfile(p)))
	}
	if opts.DisableRenderer {
		pOpts = append(pOpts, tea.WithoutRenderer())
	}
	if opts.DisableSignalHandler {
		pOpts = append(pOpts, tea.WithoutSignalHandler())
	}
	if opts.InitialWidth > 0 && opts.InitialHeight > 0 {
		pOpts = append(pOpts, tea.WithWindowSize(opts.InitialWidth, opts.InitialHeight))
	}
	return tea.NewProgram(model, pOpts...)
}

// ClassifyProgramExitError 统一归类 Bubble Tea 退出错误（父上下文取消返回 ctx.Err，正常中断返回 nil）。
func ClassifyProgramExitError(parentCtx context.Context, runErr error) error {
	if runErr == nil {
		return nil
	}
	if parentCtx.Err() != nil && errors.Is(runErr, tea.ErrProgramKilled) {
		return parentCtx.Err()
	}
	if errors.Is(runErr, tea.ErrInterrupted) && parentCtx.Err() == nil {
		return nil
	}
	return runErr
}

func ResolveCatalog(cat *i18n.Catalog) *i18n.Catalog {
	if cat.IsValid() {
		return cat
	}
	loaded, err := i18n.LoadCatalog()
	if err != nil {
		return nil
	}
	return loaded
}

func ResolveCatalogOrLoad(cat *i18n.Catalog) (*i18n.Catalog, error) {
	if cat.IsValid() {
		return cat, nil
	}
	return i18n.LoadCatalog()
}

func ResolveLocale(loc domi18n.Locale) domi18n.Locale {
	if loc.IsValid() {
		return loc
	}
	return domi18n.LocaleEn
}

func ResolveColorProfile(opt algebraic.Option[termstyle.Profile]) termstyle.Profile {
	p, ok := opt.Get()
	if !ok {
		return termstyle.ProfileTrueColor
	}
	if !p.IsValid() {
		return termstyle.ProfileNone
	}
	return p
}

func ResolveDefaultLogTarget(opt algebraic.Option[engine.LogTarget], defaultPath string) (engine.LogTarget, error) {
	if lt, ok := opt.Get(); ok {
		return lt, nil
	}
	rp, err := pathalg.ParseAbsRemotePath(defaultPath)
	if err != nil {
		var zero engine.LogTarget
		return zero, err
	}
	return engine.NewFileLogTarget(rp)
}

type ConfigValidationInput struct {
	HasSource           bool
	ViewRaw             int
	ViewInvalid         bool
	InitialWidth        int
	InitialHeight       int
	MaxLogLines         int
	MaxStreamBuffer     int
	MetricsMaxSamples   int
	MetricsBatchCap     int
	MetricsTopProcesses int
	LogTailLines        int
	CLIOptions          option.OptionLayer
	MetricsInterval     algebraic.Option[algebraic.Duration]
	DefaultLogTarget    algebraic.Option[engine.LogTarget]
	ColorProfile        algebraic.Option[termstyle.Profile]
	OperationStreams    []*events.OperationStream
	ErrInvalidConfig    error
}

func ValidateConfig(in ConfigValidationInput) error {
	if !in.HasSource {
		return i18n.EF(in.ErrInvalidConfig, i18n.KeyTUIConfigNoSource)
	}
	if in.ViewInvalid {
		return i18n.EF(in.ErrInvalidConfig, i18n.KeyTUIConfigInvalidView, i18n.Int("view", in.ViewRaw))
	}
	if in.InitialWidth < 0 || in.InitialHeight < 0 || in.MaxLogLines < 0 || in.MaxStreamBuffer < 0 ||
		in.MetricsMaxSamples < 0 || in.MetricsMaxSamples > in.MetricsBatchCap ||
		in.MetricsTopProcesses < 0 || in.LogTailLines < 0 {
		return i18n.EF(in.ErrInvalidConfig, i18n.KeyTUIConfigOutOfBounds)
	}
	if err := in.CLIOptions.Validate(); err != nil {
		return i18n.WrapS(in.ErrInvalidConfig, err, i18n.KeyTUIConfigInvalidCLIOpts)
	}
	if iv, ok := in.MetricsInterval.Get(); ok && !iv.IsPositive() {
		return i18n.EF(in.ErrInvalidConfig, i18n.KeyTUIConfigMetricsInterval)
	}
	if lt, ok := in.DefaultLogTarget.Get(); ok && !lt.IsValid() {
		return i18n.EF(in.ErrInvalidConfig, i18n.KeyTUIConfigInvalidLogTarget)
	}
	if cp, ok := in.ColorProfile.Get(); ok && !cp.IsValid() {
		return i18n.EF(in.ErrInvalidConfig, domi18n.KeyCommonFieldInvalid, i18n.Str("field", "color_profile"), i18n.Int("value", int(cp)))
	}
	for i, s := range in.OperationStreams {
		if s == nil {
			return i18n.EF(in.ErrInvalidConfig, i18n.KeyTUIConfigNilOpStream, i18n.Int("index", i))
		}
	}
	return nil
}
