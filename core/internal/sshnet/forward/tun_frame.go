package forward

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"sync"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/internal/sshnet/tunframe"
)

const (
	ipv4MinHeaderBytes   = 20
	ipv6HeaderBytes      = 40
	maxLocalTUNReadBytes = 65536
)

func validateLocalIPPacket(pkt []byte) (af uint32, reason string, ok bool) {
	return tunframe.ValidateLocalIPPacket(pkt)
}

func encodeTUNFrame(dst, pkt []byte) ([]byte, string, bool) {
	return tunframe.EncodeWireFrame(dst, pkt)
}

func readNextTUNPacket(r io.Reader, frameBuf []byte) ([]byte, error) {
	frame, err := tunframe.ReadWireFrame(r, frameBuf)
	if err != nil {
		return nil, err
	}
	return frame[tunframe.MinWirePayloadBytes:], nil
}

func bridgeTUNFrames(
	ctx context.Context,
	localDev, remoteTUN io.ReadWriteCloser,
	onTXDrop func(ctx context.Context, reason string, pktLen int),
	onRXDesync func(ctx context.Context, err error),
) error {
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = localDev.Close()
			_ = remoteTUN.Close()
		})
	}
	shutdown := func() {
		tunframe.CancelThenClose(cancelBridge, closeBoth)
	}
	defer shutdown()

	return conc.RunScoped(bridgeCtx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			<-c.Done()
			closeBoth()
			return nil
		}); err != nil {
			return err
		}
		return runBidirectionalTUN(wCtx, localDev, remoteTUN, shutdown, onTXDrop, onRXDesync)
	})
}

func runBidirectionalTUN(
	ctx context.Context,
	localDev, remoteTUN io.ReadWriteCloser,
	shutdown func(),
	onTXDrop func(ctx context.Context, reason string, pktLen int),
	onRXDesync func(ctx context.Context, err error),
) error {
	var errMu sync.Mutex
	var firstErr error
	record := func(e error) {
		if e != nil && !isBenignCloseErr(e) {
			errMu.Lock()
			if firstErr == nil {
				firstErr = e
			}
			errMu.Unlock()
		}
		shutdown()
	}
	runErr := conc.RunWait(ctx, func(wCtx context.Context, cn *conc.Nursery) error {
		if err := cn.Go(func(tCtx context.Context) error {
			record(pumpLocalToRemoteTUN(tCtx, remoteTUN, localDev, onTXDrop))
			return nil
		}); err != nil {
			return err
		}
		record(pumpRemoteToLocalTUN(wCtx, localDev, remoteTUN, onRXDesync))
		return nil
	})
	if firstErr != nil {
		return firstErr
	}
	return runErr
}

func pumpLocalToRemoteTUN(
	ctx context.Context,
	remoteTUN io.Writer,
	localDev io.Reader,
	onTXDrop func(ctx context.Context, reason string, pktLen int),
) error {
	frameBuf := make([]byte, tunframe.MinWirePayloadBytes+maxLocalTUNReadBytes)
	for {
		n, err := localDev.Read(frameBuf[tunframe.MinWirePayloadBytes:])
		if n > 0 {
			if wErr := forwardLocalTUNPacket(ctx, remoteTUN, frameBuf, n, onTXDrop); wErr != nil {
				return normalizeTUNIOErr(ctx, wErr)
			}
		}
		if err != nil {
			return normalizeTUNIOErr(ctx, err)
		}
	}
}

func forwardLocalTUNPacket(
	ctx context.Context,
	remoteTUN io.Writer,
	frameBuf []byte,
	pktLen int,
	onTXDrop func(ctx context.Context, reason string, pktLen int),
) error {
	pkt := frameBuf[tunframe.MinWirePayloadBytes : tunframe.MinWirePayloadBytes+pktLen]
	af, reason, ok := tunframe.ValidateLocalIPPacket(pkt)
	if !ok {
		if onTXDrop != nil {
			onTXDrop(ctx, reason, len(pkt))
		}
		return nil
	}
	binary.BigEndian.PutUint32(frameBuf[:tunframe.MinWirePayloadBytes], af)
	return tunframe.WriteFull(remoteTUN, frameBuf[:tunframe.MinWirePayloadBytes+pktLen])
}

func pumpRemoteToLocalTUN(
	ctx context.Context,
	localDev io.Writer,
	remoteTUN io.Reader,
	onRXDesync func(ctx context.Context, err error),
) error {
	br := bufio.NewReaderSize(remoteTUN, tunframe.MaxWirePayloadBytes)
	frameBuf := make([]byte, tunframe.MaxWirePayloadBytes)
	for {
		pkt, err := readNextTUNPacket(br, frameBuf)
		if err != nil {
			norm := normalizeTUNIOErr(ctx, err)
			if norm != nil && onRXDesync != nil {
				onRXDesync(ctx, norm)
			}
			return norm
		}
		if wErr := writeLocalTUNPacket(ctx, localDev, pkt); wErr != nil {
			return wErr
		}
	}
}

func writeLocalTUNPacket(ctx context.Context, localDev io.Writer, pkt []byte) error {
	n, err := localDev.Write(pkt)
	if err != nil {
		return normalizeTUNIOErr(ctx, err)
	}
	if n != len(pkt) {
		return io.ErrShortWrite
	}
	return nil
}

func normalizeTUNIOErr(ctx context.Context, err error) error {
	if err == nil || ctx.Err() != nil || isBenignCloseErr(err) {
		return nil
	}
	return err
}
