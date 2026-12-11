package muxstream

import (
	"bytes"
	"io"
	"sync"

	"github.com/wentf9/xops-cli/core/ports"
)

const maxSessionPipeBufBytes = 16 << 20

type BufferedPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	eof    bool
	closed bool
	err    error
}

func NewBufferedPipe() *BufferedPipe {
	p := &BufferedPipe{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *BufferedPipe) WriteChunk(data []byte) {
	if len(data) == 0 {
		return
	}
	p.mu.Lock()
	if !p.eof && !p.closed {
		if p.buf.Len()+len(data) > maxSessionPipeBufBytes {
			p.closed = true
			if p.err == nil {
				p.err = ports.ErrLimitExceeded
			}
		} else {
			_, _ = p.buf.Write(data)
		}
		p.cond.Broadcast()
	}
	p.mu.Unlock()
}

func (p *BufferedPipe) CloseEOF() {
	p.mu.Lock()
	p.eof = true
	p.cond.Broadcast()
	p.mu.Unlock()
}

func (p *BufferedPipe) CloseAbort() {
	p.mu.Lock()
	p.closed = true
	p.cond.Broadcast()
	p.mu.Unlock()
}

func (p *BufferedPipe) Read(dst []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.buf.Len() == 0 && !p.eof && !p.closed {
		p.cond.Wait()
	}
	if p.buf.Len() > 0 {
		return p.buf.Read(dst)
	}
	if p.err != nil {
		return 0, p.err
	}
	return 0, io.EOF
}
