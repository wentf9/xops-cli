package sys

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type StreamTerminalSpec struct {
	In           io.Reader
	Out          io.Writer
	Interactive  bool
	InputTTY     bool
	SizeFn       func() (ports.TerminalSize, error)
	ResizeCh     <-chan ports.TerminalSize
	UnblockInput func()
}

type rawModeController interface {
	restore() error
	suspend() error
}

//xops:opaque
//xops:failclosed
type Terminal struct {
	inFile      *os.File
	outFile     *os.File
	errFile     *os.File
	streamIn    io.Reader
	streamOut   io.Writer
	sizeFn      func() (ports.TerminalSize, error)
	extResizeCh <-chan ports.TerminalSize
	unblockFn   func()
	interactive bool
	inputTTY    bool
	isFileMode  bool
	valid       bool
}

var (
	_ ports.TerminalPort        = (*Terminal)(nil)
	_ ports.NativeTTYFDProvider = (*Terminal)(nil)
)

func NewSystemTerminal() *Terminal {
	inTTY := probeStreamFileTTYOS(os.Stdin).isTTY
	outTTY := probeStreamFileTTYOS(os.Stdout).isTTY
	enableConsoleVTOutputOS(os.Stderr)
	return &Terminal{
		inFile:      os.Stdin,
		outFile:     os.Stdout,
		errFile:     os.Stderr,
		interactive: inTTY && outTTY,
		inputTTY:    inTTY,
		isFileMode:  true,
		valid:       true,
	}
}

func NewFileTerminal(in, out *os.File) (*Terminal, error) {
	if in == nil || out == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "in/out"))
	}
	inTTY := probeStreamFileTTYOS(in).isTTY
	outTTY := probeStreamFileTTYOS(out).isTTY
	return &Terminal{
		inFile:      in,
		outFile:     out,
		interactive: inTTY && outTTY,
		inputTTY:    inTTY,
		isFileMode:  true,
		valid:       true,
	}, nil
}

func NewStreamTerminal(spec StreamTerminalSpec) (*Terminal, error) {
	if spec.Interactive && (spec.In == nil || spec.Out == nil || spec.SizeFn == nil) {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostSysTerminalStreamReq)
	}
	if spec.InputTTY && (spec.In == nil || spec.Out == nil) {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostSysTerminalStreamReq)
	}
	return &Terminal{
		streamIn:    spec.In,
		streamOut:   spec.Out,
		sizeFn:      spec.SizeFn,
		extResizeCh: spec.ResizeCh,
		unblockFn:   spec.UnblockInput,
		interactive: spec.Interactive,
		inputTTY:    spec.Interactive || spec.InputTTY,
		isFileMode:  false,
		valid:       true,
	}, nil
}

func (t *Terminal) IsInteractive() bool {
	return t != nil && t.valid && t.interactive
}

func (t *Terminal) IsInputTTY() bool {
	if t == nil || !t.valid {
		return false
	}
	if t.isFileMode {
		return probeStreamFileTTYOS(t.inFile).isTTY
	}
	return t.interactive || t.inputTTY
}

func (t *Terminal) Size() (ports.TerminalSize, error) {
	if t == nil || !t.valid {
		return algebraic.Zero[ports.TerminalSize](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "Terminal"))
	}
	if !t.interactive {
		return algebraic.Zero[ports.TerminalSize](), ports.ErrUnsupported
	}
	if t.isFileMode {
		return queryFileSize(t.inFile, t.outFile)
	}
	return t.sizeFn()
}

func (t *Terminal) InputSize() (ports.TerminalSize, error) {
	if t == nil || !t.valid {
		return algebraic.Zero[ports.TerminalSize](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "Terminal"))
	}
	if !t.interactive && !t.IsInputTTY() {
		return algebraic.Zero[ports.TerminalSize](), ports.ErrUnsupported
	}
	if t.isFileMode {
		return t.queryInputFileSize()
	}
	if t.sizeFn == nil {
		return algebraic.Zero[ports.TerminalSize](), ports.ErrUnsupported
	}
	return t.sizeFn()
}

func (t *Terminal) queryInputFileSize() (ports.TerminalSize, error) {
	sz, err := queryFileSize(t.inFile, t.outFile)
	if err == nil {
		return sz, nil
	}
	if t.errFile != nil && t.errFile != t.outFile && t.errFile != t.inFile {
		if errSz, eErr := queryFileSize(t.errFile, t.errFile); eErr == nil {
			return errSz, nil
		}
	}
	return algebraic.Zero[ports.TerminalSize](), err
}

func (t *Terminal) CanSuspendProcessGroup() (security.Verdict, error) {
	if t == nil || !t.valid {
		return security.VerdictDeny, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "Terminal"))
	}
	return checkSuspendProcessGroupOS()
}

//xops:syncclosure
//xops:borrowed
func (t *Terminal) WithNativeTTYFiles(ctx context.Context, fn func(stdin, stdout, stderr *ports.NativeTTYFile) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if t == nil || !t.valid {
		return ports.ErrUnsupported
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !t.isFileMode || !t.interactive || t.inFile == nil || t.outFile == nil {
		return ports.ErrUnsupported
	}
	ttyIn, ttyOut, ttyErr, err := resolveNativeTTYFilesOS(t.inFile, t.outFile, t.errFile)
	if err != nil {
		return err
	}
	err = fn(ttyIn, ttyOut, ttyErr)
	runtime.KeepAlive(ttyIn)
	runtime.KeepAlive(ttyOut)
	runtime.KeepAlive(ttyErr)
	return err
}

//xops:syncclosure
func (t *Terminal) WrapCancelableStdin(ctx context.Context, src io.Reader, fn func(stdin io.Reader) error) error {
	if err := t.checkCancelableStdinArgs(ctx, fn == nil); err != nil {
		return err
	}
	if src == nil {
		return fn(nil)
	}
	if t.shouldWrapCancelableFile(src) {
		return t.wrapCancelableFile(ctx, fn)
	}
	if t.shouldWrapCancelableStream(src) {
		return t.wrapCancelableStream(ctx, fn)
	}
	return fn(src)
}

func (t *Terminal) checkCancelableStdinArgs(ctx context.Context, fnNil bool) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fnNil {
		return ports.ErrNilCallback
	}
	if t == nil || !t.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "Terminal"))
	}
	return ctx.Err()
}

func (t *Terminal) shouldWrapCancelableFile(src io.Reader) bool {
	if !t.isFileMode || t.inFile == nil {
		return false
	}
	f, ok := src.(*os.File)
	return ok && f == t.inFile && isCancelableInputFileOS(t.inFile)
}

func (t *Terminal) shouldWrapCancelableStream(src io.Reader) bool {
	if t.isFileMode || (!t.interactive && !t.inputTTY) || t.streamIn == nil || t.unblockFn == nil {
		return false
	}
	return sameReaderIdentity(src, t.streamIn)
}

type cancelableInputProbe struct {
	cancelable bool
}

func isCancelableInputFileOS(f *os.File) bool {
	return probeCancelableInputFileOS(f).cancelable
}

//xops:syncclosure
func (t *Terminal) wrapCancelableFile(ctx context.Context, fn func(stdin io.Reader) error) error {
	localIn, unblock, closeReader, err := newCancelableFileReaderOS(t.inFile)
	if err != nil {
		return err
	}
	stopParent := watchAfterCancel(ctx, unblock)
	defer func() {
		unblock()
		stopParent()
		closeReader()
	}()
	return fn(localIn)
}

//xops:syncclosure
func (t *Terminal) wrapCancelableStream(ctx context.Context, fn func(stdin io.Reader) error) error {
	r := &streamCancelableReader{
		src:     t.streamIn,
		unblock: t.unblockFn,
	}
	stopParent := watchAfterCancel(ctx, r.stop)
	defer func() {
		r.stop()
		stopParent()
		r.close()
	}()
	return fn(r)
}

//xops:syncclosure
//xops:borrowed
func (t *Terminal) WithRawTerminal(ctx context.Context, fn func(term ports.TerminalHandle) error) error {
	if err := t.checkRawArgs(ctx, fn == nil, false); err != nil {
		return err
	}
	return t.runRawTerminalScope(ctx, false, func(term ports.TerminalHandle) error {
		return fn(term)
	})
}

//xops:syncclosure
//xops:borrowed
func (t *Terminal) WithInputRawTerminal(ctx context.Context, fn func(term ports.TerminalHandle) error) error {
	if err := t.checkRawArgs(ctx, fn == nil, true); err != nil {
		return err
	}
	if t.interactive {
		return t.WithRawTerminal(ctx, func(term ports.TerminalHandle) error {
			return fn(term)
		})
	}
	return t.runRawTerminalScope(ctx, true, func(term ports.TerminalHandle) error {
		return fn(term)
	})
}

//xops:syncclosure
//xops:borrowed
func (t *Terminal) runRawTerminalScope(ctx context.Context, inputOnly bool, fn func(term ports.TerminalHandle) error) (retErr error) {
	var ownedResizeCh chan ports.TerminalSize
	var handleResizeCh <-chan ports.TerminalSize
	if t.isFileMode {
		ownedResizeCh = make(chan ports.TerminalSize, 8)
		handleResizeCh = ownedResizeCh
	} else {
		handleResizeCh = t.extResizeCh
	}

	ctrl, err := t.enterRawMode(ownedResizeCh, inputOnly)
	if err != nil {
		if ownedResizeCh != nil {
			close(ownedResizeCh)
		}
		return err
	}
	defer func() {
		retErr = errors.Join(retErr, ctrl.restore())
	}()
	if ownedResizeCh != nil {
		defer close(ownedResizeCh)
	}

	return conc.RunScoped(ctx, func(_ context.Context, n *conc.Nursery) error {
		if ownedResizeCh != nil {
			resizeOut := t.outFile
			if inputOnly && t.errFile != nil {
				resizeOut = t.errFile
			}
			if err := n.Go(func(c context.Context) error {
				return watchResizeOS(c, t.inFile, resizeOut, ownedResizeCh)
			}); err != nil {
				return err
			}
		}
		h := t.newHandleWithController(handleResizeCh, ctrl)
		h.inputOnly = inputOnly
		defer h.expire()
		return fn(h)
	})
}

func (t *Terminal) checkRawArgs(ctx context.Context, fnNil, allowInputOnly bool) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fnNil {
		return ports.ErrNilCallback
	}
	if t == nil || !t.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "Terminal"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.interactive {
		return nil
	}
	if allowInputOnly && t.IsInputTTY() {
		return nil
	}
	return ports.ErrUnsupported
}

type noopRawModeController struct{}

func (noopRawModeController) restore() error { return nil }
func (noopRawModeController) suspend() error { return ports.ErrUnsupported }

func (t *Terminal) enterRawMode(resizeDst chan ports.TerminalSize, inputOnly bool) (rawModeController, error) {
	if !t.isFileMode {
		return noopRawModeController{}, nil
	}
	if inputOnly {
		return enterInputRawFileOS(t.inFile, t.outFile, resizeDst)
	}
	return enterRawFileOS(t.inFile, t.outFile, resizeDst)
}

func pushLatestResize(dst chan ports.TerminalSize, sz ports.TerminalSize) {
	select {
	case dst <- sz:
		return
	default:
	}
	select {
	case <-dst:
	default:
	}
	select {
	case dst <- sz:
	default:
	}
}
