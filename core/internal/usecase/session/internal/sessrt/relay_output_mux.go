package sessrt

import (
	"bytes"
	"context"
	"io"
	"sync"
)

const (
	relayRemoteChCap = 8
	relayNoticeChCap = 16
)

// relayOutputMux 将远端标准输出/错误流与 EscapeFilter 本地提示合并为单一串行 io.Reader 喂给 term.Relay（ADR-019 v2.2 S3-Q4a）：
//   - 在 term.Relay 运行期间确保 term.Relay 是 term.Write 的唯一调用者，彻底消除并发写数据竞争与 ANSI 交错；
//   - noticeCh 采用有界非阻塞入队（EnqueueNotice）且在 Read 中优先消费，避免阻塞同步测试桩或本机按键泵；
//   - 零额外 goroutine，且严禁捕获 //xops:borrowed 终端句柄；Relay 退出后可同步调用 DrainNotices 刷出残留提示。
type relayOutputMux struct {
	remoteCh        chan []byte
	noticeCh        chan []byte
	abortCh         chan struct{}
	abortOnce       sync.Once
	closeRemoteOnce sync.Once
	pending         []byte
}

func newRelayOutputMux() *relayOutputMux {
	return &relayOutputMux{
		remoteCh: make(chan []byte, relayRemoteChCap),
		noticeCh: make(chan []byte, relayNoticeChCap),
		abortCh:  make(chan struct{}),
	}
}

// WriteRemote 复制并向有界 remoteCh 投递远端输出切片（保留远端背压，中止或取消时即时返回）。
func (m *relayOutputMux) WriteRemote(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	select {
	case <-m.abortCh:
		return 0, io.ErrClosedPipe
	case <-ctx.Done():
		return 0, ctx.Err()
	default:
	}
	buf := bytes.Clone(p)
	select {
	case m.remoteCh <- buf:
		return len(p), nil
	case <-m.abortCh:
		return 0, io.ErrClosedPipe
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// CloseRemote 在远端输出/错误泵全部退出后幂等关闭 remoteCh，驱动 Read 排空并收口至 io.EOF。
func (m *relayOutputMux) CloseRemote() {
	m.closeRemoteOnce.Do(func() { close(m.remoteCh) })
}

// EnqueueNotice 以有界非阻塞方式入队本地转义提示（~? / ~# / ~. / ~^Z 拒绝等），绝不阻塞按键输入泵。
func (m *relayOutputMux) EnqueueNotice(msg string) {
	if msg == "" {
		return
	}
	select {
	case m.noticeCh <- []byte(msg):
	default:
	}
}

// Abort 幂等广播中止信号，唤醒阻塞在 WriteRemote 与 Read 的双方并在排空已入队提示后收敛至 io.EOF。
func (m *relayOutputMux) Abort() {
	m.abortOnce.Do(func() { close(m.abortCh) })
}

// Read 供 term.Relay 单写者循环串行消费：优先输出上次残片与本地 noticeCh，其次读取 remoteCh，中止或远端 EOF 后排空 noticeCh 并返回 io.EOF。
func (m *relayOutputMux) Read(p []byte) (int, error) {
	if len(m.pending) > 0 {
		n := copy(p, m.pending)
		m.pending = m.pending[n:]
		return n, nil
	}
	select {
	case chunk := <-m.noticeCh:
		return m.serveChunk(p, chunk)
	default:
	}
	select {
	case <-m.abortCh:
		return m.readAfterStop(p)
	default:
	}
	select {
	case chunk := <-m.noticeCh:
		return m.serveChunk(p, chunk)
	case chunk, ok := <-m.remoteCh:
		if !ok {
			return m.readAfterStop(p)
		}
		return m.serveChunk(p, chunk)
	case <-m.abortCh:
		return m.readAfterStop(p)
	}
}

// DrainNotices 仅在 term.Relay 彻底返回后由主协程同步调用，排空尚未被 Relay 消费的本地提示字节以便补写终端。
func (m *relayOutputMux) DrainNotices() []byte {
	var out []byte
	if len(m.pending) > 0 {
		out = append(out, m.pending...)
		m.pending = nil
	}
	for {
		select {
		case chunk := <-m.noticeCh:
			out = append(out, chunk...)
		default:
			return out
		}
	}
}

func (m *relayOutputMux) readAfterStop(p []byte) (int, error) {
	select {
	case chunk := <-m.noticeCh:
		return m.serveChunk(p, chunk)
	default:
		return 0, io.EOF
	}
}

func (m *relayOutputMux) serveChunk(p, chunk []byte) (int, error) {
	if len(chunk) == 0 {
		return 0, nil
	}
	n := copy(p, chunk)
	if n < len(chunk) {
		m.pending = chunk[n:]
	}
	return n, nil
}

type relayRemoteWriter struct {
	ctx context.Context
	mux *relayOutputMux
}

func (w relayRemoteWriter) Write(p []byte) (int, error) {
	return w.mux.WriteRemote(w.ctx, p)
}
