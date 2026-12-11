package priv

import (
	"bytes"
	"context"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/ports"
)

func TestSecondaryReadyFlusher_SimultaneousReadyAndCancelFlushesPrefix(t *testing.T) {
	defer goleak.VerifyNone(t)
	bg := context.Background()
	for i := range 200 {
		state := newSharedHandshakeState(ports.PrivilegeMethodSudo, handshakeTokens{
			prompt: "[xops-priv-prompt-test]",
			ready:  "[xops-priv-ready-test]",
		}, 0, nil)
		var dst bytes.Buffer
		sec := newStreamScanner(state, &dst, false)
		if err := sec.feed(bg, []byte("chunk-1\n")); err != nil {
			t.Fatalf("iter %d: feed(chunk-1): %v", i, err)
		}
		if dst.Len() != 0 {
			t.Fatalf("iter %d: 就绪前不应写入 dst，实际=%q", i, dst.String())
		}
		ctx, cancel := context.WithCancel(bg)
		state.markReady()
		cancel()

		runSecondaryReadyFlusher(ctx, state, sec)
		if sec.preDiscarded {
			t.Fatalf("iter %d: 已就绪状态下严禁将暂存前缀标记为丢弃", i)
		}
		if dst.String() != "chunk-1\n" {
			t.Fatalf("iter %d: readyCh 与 ctx.Done 同时就绪时必须刷出 chunk-1，实际=%q", i, dst.String())
		}
		if err := sec.feed(bg, []byte("chunk-2\n")); err != nil {
			t.Fatalf("iter %d: feed(chunk-2): %v", i, err)
		}
		if dst.String() != "chunk-1\nchunk-2\n" {
			t.Fatalf("iter %d: 后续字节必须严格 FIFO 衔接，实际=%q", i, dst.String())
		}
	}
}

func TestSecondaryReadyFlusher_PostDiscardNeverProducesFIFOGap(t *testing.T) {
	defer goleak.VerifyNone(t)
	bg := context.Background()
	state := newSharedHandshakeState(ports.PrivilegeMethodSudo, handshakeTokens{
		prompt: "[xops-priv-prompt-test]",
		ready:  "[xops-priv-ready-test]",
	}, 0, nil)
	var dst bytes.Buffer
	sec := newStreamScanner(state, &dst, false)
	if err := sec.feed(bg, []byte("chunk-1\n")); err != nil {
		t.Fatalf("feed(chunk-1): %v", err)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()

	runSecondaryReadyFlusher(ctx, state, sec)
	if !sec.preDiscarded || dst.Len() != 0 {
		t.Fatalf("未就绪取消必须丢弃 chunk-1 且不写 dst: preDiscarded=%v dst=%q", sec.preDiscarded, dst.String())
	}

	state.markReady()
	if err := sec.feed(bg, []byte("chunk-2\n")); err != nil {
		t.Fatalf("feed(chunk-2): %v", err)
	}
	if err := sec.feed(bg, []byte("chunk-3\n")); err != nil {
		t.Fatalf("feed(chunk-3): %v", err)
	}
	if err := sec.flushTailOnEOF(bg); err != nil {
		t.Fatalf("flushTailOnEOF: %v", err)
	}
	if dst.Len() != 0 {
		t.Fatalf("chunk-1 已丢弃后严禁向 dst 写入后续分片产生 FIFO 断层，实际 dst=%q", dst.String())
	}
	if got := state.diagText(); got != "chunk-1\nchunk-2\nchunk-3\n" {
		t.Fatalf("已丢弃路径全部字节应有序记入诊断缓冲，实际=%q", got)
	}
}

func TestControlScanner_ReadyTokenDominatesPrecedingPasswordBanner(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, tc := range []struct {
		name   string
		method ports.PrivilegeMethod
		banner string
	}{
		{"SuDefaultPasswordBanner", ports.PrivilegeMethodSu, "PAM notice: your password: expires in 3 days\n"},
		{"DoasDefaultPasswordBanner", ports.PrivilegeMethodDoas, "MOTD reminder: do not share password: anywhere\n"},
	} {
		t.Run(tc.name, func(t *testing.T) { verifyControlReadyDominatesBanner(t, tc.method, tc.banner) })
	}
}

func verifyControlReadyDominatesBanner(t *testing.T, method ports.PrivilegeMethod, banner string) {
	t.Helper()
	const readyTok = "[xops-priv-ready-0123456789abcdef]"
	state := newSharedHandshakeState(method, handshakeTokens{
		prompt: "[xops-priv-prompt-0123456789abcdef]",
		ready:  readyTok,
	}, 0, nil)
	var dst bytes.Buffer
	ctrl := newStreamScanner(state, &dst, true)
	if err := ctrl.feed(context.Background(), []byte(banner+readyTok+"real-stderr-line\n")); err != nil {
		t.Fatalf("feed: %v", err)
	}
	if !state.readyFlag.Load() || len(state.promptCh) != 0 {
		t.Fatalf("readyToken 必须无条件支配 prompt: ready=%v promptChLen=%d", state.readyFlag.Load(), len(state.promptCh))
	}
	if dst.String() != "real-stderr-line\n" || state.diagText() != banner {
		t.Fatalf("就绪前后分流异常: dst=%q diag=%q", dst.String(), state.diagText())
	}
}

func TestPreSendDiagFrozenGuard_HoldsEvenWhenSentAttemptsZero(t *testing.T) {
	defer goleak.VerifyNone(t)
	sh := newSharedHandshakeState(ports.PrivilegeMethodSudo, handshakeTokens{prompt: "p", ready: "r"}, 0, nil)
	sh.recordDiag([]byte("before-send\n"))
	sh.freezePreSendDiag()
	sh.recordDiag([]byte("SECRET_AFTER_FREEZE\n"))
	if got := sh.safePreSendDiagText(0); got != "before-send\n" {
		t.Fatalf("sharedHandshakeState 冻结后即使 sentAttempts==0 也必须仅返回发密前快照，实际=%q", got)
	}

	req, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeInteractiveShell,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}
	st := newStreamHandshakeState(req, streamTokens{prompt: "p", readyMarker: "r"}, nil)
	st.recordDiag([]byte("stream-before\n"))
	st.freezePreSendDiag()
	st.recordDiag([]byte("STREAM_SECRET_AFTER_FREEZE\n"))
	if got := st.safePreSendDiagText(0); got != "stream-before\n" {
		t.Fatalf("streamHandshakeState 冻结后即使 sentAttempts==0 也必须仅返回发密前快照，实际=%q", got)
	}
}
