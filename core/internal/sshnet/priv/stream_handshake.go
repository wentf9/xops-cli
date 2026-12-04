package priv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// maxSFTPPreReadyNoiseBytes 限制非 PTY 提权 SFTP 模式在 READY 定界帧抵达前允许吞噬的 stdout 前置噪音上限，
	// 防止恶意或异常远端进程无界刷屏导致握手期永不收敛。
	maxSFTPPreReadyNoiseBytes = 256 * 1024
	// sftpHandshakeReadChunkBytes 为 SFTP stdout 握手期单次读取分片大小（4 KiB），兼顾 MOTD 与首帧低拷贝。
	sftpHandshakeReadChunkBytes = 4096
)

var errStreamReadyNotFound = domi18n.Sentinel(domi18n.KeyPrivStreamReadyNotFound)

type streamHandshakeState struct {
	mode           ports.PrivilegeStreamMode
	method         ports.PrivilegeMethod
	tokens         streamTokens
	customPromptRE *regexp.Regexp

	readyFlag    atomic.Bool
	notFoundFlag atomic.Bool
	readyOnce    sync.Once
	readyCh      chan struct{}
	promptCh     chan struct{}

	tailMu     sync.Mutex
	stdoutTail []byte

	diagMu  sync.Mutex
	diagBuf bytes.Buffer
}

func newStreamHandshakeState(req ports.PrivilegeStreamRequest, tokens streamTokens, customPromptRE *regexp.Regexp) *streamHandshakeState {
	return &streamHandshakeState{
		mode:           req.Mode(),
		method:         req.Method(),
		tokens:         tokens,
		customPromptRE: customPromptRE,
		readyCh:        make(chan struct{}),
		promptCh:       make(chan struct{}, maxPromptSignals),
	}
}

func (s *streamHandshakeState) markReadyWithTail(tail []byte) {
	if len(tail) > 0 {
		copied := make([]byte, len(tail))
		copy(copied, tail)
		s.tailMu.Lock()
		s.stdoutTail = copied
		s.tailMu.Unlock()
	}
	s.readyFlag.Store(true)
	s.readyOnce.Do(func() { close(s.readyCh) })
}

func (s *streamHandshakeState) takeStdoutTail() []byte {
	s.tailMu.Lock()
	defer s.tailMu.Unlock()
	return s.stdoutTail
}

func (s *streamHandshakeState) recordDiag(data []byte) {
	if len(data) == 0 {
		return
	}
	s.diagMu.Lock()
	defer s.diagMu.Unlock()
	rem := maxDiagBufferBytes - s.diagBuf.Len()
	if rem <= 0 {
		return
	}
	if len(data) > rem {
		data = data[:rem]
	}
	_, _ = s.diagBuf.Write(data)
}

func (s *streamHandshakeState) diagText() string {
	s.diagMu.Lock()
	defer s.diagMu.Unlock()
	return s.diagBuf.String()
}

type promptScanCursor struct {
	state                 *streamHandshakeState
	pending               []byte
	feedback              sudoPromptFeedback
	authHeaderConsumed    int
	preReadyBytes         int
	customWindowExhausted bool
}

func (c *promptScanCursor) matchPendingPrompt() (start, end int, found, needMore bool) {
	if c.state.customPromptRE == nil {
		return matchPrivilegePrompt(c.state.method, c.state.tokens.prompt, c.pending)
	}
	if c.customWindowExhausted {
		return 0, 0, false, false
	}
	remaining := maxCustomPromptWindowBytes - c.authHeaderConsumed
	if remaining <= 0 {
		c.customWindowExhausted = true
		return 0, 0, false, false
	}
	start, end, found, needMore = matchCustomPrompt(c.state.customPromptRE, c.pending, remaining)
	if !found && !needMore {
		c.customWindowExhausted = true
	}
	return start, end, found, needMore
}

func (c *promptScanCursor) emitPrompt(pStart, pEnd int) error {
	c.state.recordDiag(c.pending[:pStart])
	isSudoRS := c.state.method == ports.PrivilegeMethodSudo &&
		bytes.HasPrefix(c.pending[pStart:pEnd], []byte(sudoRSPromptPrefix))
	c.feedback = sudoPromptFeedback(isSudoRS)
	c.authHeaderConsumed += pEnd
	c.pending = append(c.pending[:0], c.pending[pEnd:]...)
	select {
	case c.state.promptCh <- struct{}{}:
		return nil
	default:
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
}

func (c *promptScanCursor) trimSafeDiagPrefix() {
	keep := max(len(c.state.tokens.readyMarker), len(c.state.tokens.prompt), len(c.state.tokens.notFoundMarker)) + defaultKeepTailHoldBytes
	if len(c.pending) <= keep {
		return
	}
	cut := len(c.pending) - keep
	c.state.recordDiag(c.pending[:cut])
	c.authHeaderConsumed += cut
	c.pending = append(c.pending[:0], c.pending[cut:]...)
}

func (c *promptScanCursor) appendPreReady(data []byte) error {
	c.preReadyBytes += len(data)
	c.pending = append(c.pending, data...)
	if c.preReadyBytes > maxSFTPPreReadyNoiseBytes {
		return errStreamReadyNotFound
	}
	return nil
}

// runPTYHandshakeScanner 在 InteractiveShell 与 Command PTY 模式下读取合并 PTY 的 stdoutPipe：
// 128-bit readyMarker 因果支配前置 MOTD/Password: 伪造文本；命中 readyMarker 后立刻保存尾部残余并退出，
// 确保退出前绝不再对 stdoutPipe 发起任何 Read（零争抢）。
func runPTYHandshakeScanner(ctx context.Context, src io.Reader, state *streamHandshakeState) error {
	cur := promptScanCursor{state: state}
	readyBytes := []byte(state.tokens.readyMarker)
	buf := make([]byte, sftpHandshakeReadChunkBytes)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			if capErr := cur.appendPreReady(buf[:n]); capErr != nil {
				state.recordDiag(cur.pending)
				return capErr
			}
			done, sErr := scanPTYChunk(&cur, readyBytes)
			if sErr != nil {
				return sErr
			}
			if done {
				return nil
			}
		}
		if rErr != nil {
			state.recordDiag(cur.pending)
			return mapStreamHandshakeReadErr(ctx, rErr)
		}
	}
}

func scanPTYChunk(cur *promptScanCursor, readyBytes []byte) (bool, error) {
	for {
		prevLen := len(cur.pending)
		cur.pending = cur.feedback.consume(cur.pending)
		cur.authHeaderConsumed += prevLen - len(cur.pending)
		if readyIdx := bytes.Index(cur.pending, readyBytes); readyIdx >= 0 {
			cur.state.recordDiag(cur.pending[:readyIdx])
			cur.state.markReadyWithTail(cur.pending[readyIdx+len(readyBytes):])
			return true, nil
		}
		pStart, pEnd, found, needMore := cur.matchPendingPrompt()
		if found {
			if err := cur.emitPrompt(pStart, pEnd); err != nil {
				return false, err
			}
			continue
		}
		if cur.state.customPromptRE == nil || !needMore {
			cur.trimSafeDiagPrefix()
		}
		return false, nil
	}
}

// runSFTPStdoutHandshakeScanner 在非 PTY SFTP 模式下仅扫描 stdoutPipe 直至精确匹配
// XOPS_PRIV_SFTP_READY:<rand>\n（绝不解析口令提示且绝不混入 stderr diagBuf，防大体积 MOTD 挤占或伪造诊断）；
// 命中换行后无损保存后续二进制载荷（SSH_FXP_VERSION）并立刻退出。
func runSFTPStdoutHandshakeScanner(ctx context.Context, src io.Reader, state *streamHandshakeState) error {
	readyBytes := []byte(state.tokens.readyMarker)
	keepTail := max(len(readyBytes)-1, 0)
	buf := make([]byte, sftpHandshakeReadChunkBytes)
	var pending []byte
	discarded := 0
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			if idx := bytes.Index(pending, readyBytes); idx >= 0 {
				state.markReadyWithTail(pending[idx+len(readyBytes):])
				return nil
			}
			if len(pending) > keepTail {
				cut := len(pending) - keepTail
				discarded += cut
				pending = append(pending[:0], pending[cut:]...)
				if discarded > maxSFTPPreReadyNoiseBytes {
					return errStreamReadyNotFound
				}
			}
		}
		if rErr != nil {
			return mapStreamHandshakeReadErr(ctx, rErr)
		}
	}
}

// runSFTPSingleStderrPump 作为 SFTPServer 模式下原始 stderrPipe 的唯一全周期读者：
//   - 就绪前扫描口令提示与诊断信息入 diagBuf；
//   - 就绪后将远端 sftp-server 后续 stderr 无锁透传至 errPipeW 供上层排空；
//   - 退出时关闭 errPipeW 通知下游排空协程零泄漏收口。
func runSFTPSingleStderrPump(ctx context.Context, src io.Reader, errPipeW *io.PipeWriter, state *streamHandshakeState) error {
	defer func() { _ = errPipeW.Close() }()
	cur := promptScanCursor{state: state}
	buf := make([]byte, sftpHandshakeReadChunkBytes)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			if err := handleSFTPStderrChunk(&cur, errPipeW, buf[:n]); err != nil {
				return err
			}
		}
		if rErr != nil {
			if !state.readyFlag.Load() {
				state.recordDiag(cur.pending)
			}
			return mapStreamHandshakeReadErr(ctx, rErr)
		}
	}
}

func handleSFTPStderrChunk(cur *promptScanCursor, errPipeW *io.PipeWriter, data []byte) error {
	if cur.state.readyFlag.Load() {
		if len(cur.pending) > 0 {
			cur.state.recordDiag(cur.pending)
			cur.pending = nil
		}
		_, _ = errPipeW.Write(data)
		return nil
	}
	if capErr := cur.appendPreReady(data); capErr != nil {
		cur.state.recordDiag(cur.pending)
		return capErr
	}
	if cur.state.tokens.notFoundMarker != "" && bytes.Contains(cur.pending, []byte(cur.state.tokens.notFoundMarker)) {
		cur.state.notFoundFlag.Store(true)
	}
	for {
		prevLen := len(cur.pending)
		cur.pending = cur.feedback.consume(cur.pending)
		cur.authHeaderConsumed += prevLen - len(cur.pending)
		pStart, pEnd, found, needMore := cur.matchPendingPrompt()
		if found {
			if err := cur.emitPrompt(pStart, pEnd); err != nil {
				return err
			}
			continue
		}
		if cur.state.customPromptRE == nil || !needMore {
			cur.trimSafeDiagPrefix()
		}
		return nil
	}
}

func mapStreamHandshakeReadErr(ctx context.Context, rErr error) error {
	if errors.Is(rErr, io.EOF) || (ctx.Err() != nil && errors.Is(rErr, io.ErrClosedPipe)) {
		return nil
	}
	return rErr
}

// awaitStreamHandshakeOnCaller 在调用方同步协程内驱动提权流握手并按需同步写入口令（零跨协程 SecretBox 逃逸）。
//
//xops:syncclosure
func (e *Escalator) awaitStreamHandshakeOnCaller(
	ctx context.Context,
	req ports.PrivilegeStreamRequest,
	hasSecret bool,
	state *streamHandshakeState,
	stdoutDone <-chan struct{},
	stderrDone <-chan struct{},
	writeSecret func() error,
) (int, error) {
	timerCh, stopTimer := e.startHandshakeTimer()
	defer stopTimer()

	attempts := 0
	for {
		if state.readyFlag.Load() {
			<-stdoutDone
			return attempts, nil
		}
		select {
		case <-state.readyCh:
			<-stdoutDone
			return attempts, nil
		case <-stdoutDone:
			return finishStreamOnStdoutDone(ctx, state, stderrDone, timerCh, attempts)
		case <-state.promptCh:
			done, err := handleStreamPromptSignal(req, hasSecret, state, stdoutDone, &attempts, writeSecret)
			if done || err != nil {
				return attempts, err
			}
		case <-timerCh:
			return attempts, domi18n.EF(context.DeadlineExceeded, domi18n.KeyPrivHandshakeTimeout)
		case <-ctx.Done():
			return attempts, ctx.Err()
		}
	}
}

func finishStreamOnStdoutDone(
	ctx context.Context,
	state *streamHandshakeState,
	stderrDone <-chan struct{},
	timerCh <-chan time.Time,
	attempts int,
) (int, error) {
	if state.readyFlag.Load() {
		return attempts, nil
	}
	if stderrDone != nil {
		// 非 PTY SFTP 模式下 stdout 早退时等待 stderr 收敛，确保完整捕获 notFoundMarker / requiretty / 认证诊断。
		select {
		case <-stderrDone:
		case <-timerCh:
			return attempts, domi18n.EF(context.DeadlineExceeded, domi18n.KeyPrivHandshakeTimeout)
		case <-ctx.Done():
			return attempts, ctx.Err()
		}
	}
	return attempts, errStreamReadyNotFound
}

// handleStreamPromptSignal 在调用方同步协程内校验并向远端 StdinPipe 写入单次提权口令。
//
//xops:syncclosure
func handleStreamPromptSignal(
	req ports.PrivilegeStreamRequest,
	hasSecret bool,
	state *streamHandshakeState,
	stdoutDone <-chan struct{},
	attempts *int,
	writeSecret func() error,
) (bool, error) {
	if state.readyFlag.Load() {
		<-stdoutDone
		return true, nil
	}
	if req.NonInteractive() || !hasSecret {
		return false, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	if *attempts >= 1 {
		return false, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	if err := writeSecret(); err != nil {
		return false, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyPrivWritePasswordFailed)
	}
	*attempts++
	return false, nil
}

func classifyStreamHandshakeErr(
	ctx context.Context,
	req ports.PrivilegeStreamRequest,
	state *streamHandshakeState,
	sentAttempts int,
	err error,
) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, ports.ErrAuthFailed) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ports.ErrUnsupported) || errors.Is(err, ports.ErrNotFound) ||
		errors.Is(err, ports.ErrPermissionDenied) {
		return err
	}
	diag := state.diagText()
	isSFTP := req.Mode() == ports.PrivilegeStreamModeSFTPServer
	if isSFTP && (state.notFoundFlag.Load() || (state.tokens.notFoundMarker != "" && strings.Contains(diag, state.tokens.notFoundMarker))) {
		return domi18n.EF(ports.ErrNotFound, domi18n.KeyTransferSFTPServerNotFound)
	}
	if classified := classifyPreReadyDiagnostic(req.Method(), diag, isSFTP); classified != nil {
		return classified
	}
	if errors.Is(err, errStreamReadyNotFound) {
		if authErr := classifyPreReadyAuthEnded(diag, sentAttempts, req.NonInteractive()); authErr != nil {
			return authErr
		}
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivStreamReadyNotFound)
	}
	return err
}
