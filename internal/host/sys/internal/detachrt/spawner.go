package detachrt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// SpawnerSpec 是构造跨进程后台守护派生器（Spawner）的显式入参规格。
type SpawnerSpec struct {
	// RunDir 指定一次性 0600 Owner-Only AF_UNIX 握手套接字所在运行目录（通常为 <stateDir>/run，必填且须为绝对目录）。
	RunDir pathalg.LocalDir
	// Entropy 可选提供用于生成不可预测握手套接字文件名的密码学熵源；为 nil 时默认使用 crypto/rand.Reader。
	Entropy ports.Entropy
	// Executable 可选指定派生子进程的规范绝对可执行路径；留空时按需解析当前进程 os.Executable()。
	Executable string
}

// SpawnRequest 描述单次跨进程后台化派生的非机密参数（严禁在 Payload 或 Env 中传递明文凭据）。
type SpawnRequest struct {
	// Args 指定子进程固定参数；当 BuildArgs 为 nil 时，派生器自动在末尾追加 [HandshakeFlag, socketPath]。
	Args []string
	// HandshakeFlag 可选覆盖握手路径标志名（留空默认 "--detached-handshake"）。
	HandshakeFlag string
	// BuildArgs 可选按一次性握手套接字路径构造完整子进程参数列表（非 nil 时优先于 Args/HandshakeFlag）。
	BuildArgs func(socketPath string) []string
	// Env 可选覆盖或追加的子进程环境变量（与当前进程环境合并）。
	Env map[string]string
	// WorkDir 可选子进程工作目录。
	WorkDir algebraic.Option[pathalg.LocalDir]
	// Interactive 指示是否以交互脱离模式派生：
	//   - false：父进程直接脱离会话/控制台并将子进程 stdio 绑定至 core/osfs.OpenNullDevice()；
	//   - true：继承真实 stdio（Unix 暂不 Setsid，Windows 附加 CREATE_BREAKAWAY_FROM_JOB），由子进程认证就绪后调用 CompleteDetach。
	Interactive bool
	// Stdin / Stdout / Stderr 仅在 Interactive==true 时生效（为 nil 时回退至 os.Stdin/os.Stdout/os.Stderr）。
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Payload 为待通过一次性握手套接字发往子进程的非机密 JSON 启动规格（必填，合法 JSON 且 <= 256 KiB）。
	Payload []byte
}

// SpawnResult 描述后台守护子进程完成握手并返回 JSON 回执后的只读结果。
type SpawnResult struct {
	// PID 为已派生后台子进程的操作系统进程号。
	PID int
	// Receipt 为子进程通过一次性握手套接字回传的原始 JSON 回执副本。
	Receipt []byte
	// PeerCred 为经内核核验通过的子进程对端凭据快照。
	PeerCred osfs.PeerCred
}

// Spawner 管理跨进程后台守护派生、一次性 Owner-Only AF_UNIX 握手与防僵尸子进程回收；零值恒无效。
//
//xops:opaque
//xops:failclosed
type Spawner struct {
	runDir     pathalg.LocalDir
	entropy    io.Reader
	executable string
	reaper     detachedChildReaper
	closed     atomic.Bool
	closeOnce  sync.Once
	closeErr   error
	valid      bool
}

// NewSpawner 校验运行目录与可选参数并构造跨进程后台守护派生器。
func NewSpawner(spec SpawnerSpec) (*Spawner, error) {
	if !spec.RunDir.IsValid() || !spec.RunDir.IsAbs() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "RunDir"))
	}
	ent := rand.Reader
	if spec.Entropy != nil {
		ent = spec.Entropy
	}
	execPath := strings.TrimSpace(spec.Executable)
	if execPath != "" {
		verified, err := verifyAbsExecutable(execPath)
		if err != nil {
			return nil, err
		}
		execPath = verified
	}
	return &Spawner{
		runDir:     spec.RunDir,
		entropy:    ent,
		executable: execPath,
		valid:      true,
	}, nil
}

// Spawn 在 RunDir 下经 core/osfs.WithSocketSlot 创建一次性 0600 Owner-Only AF_UNIX 握手套接字，
// 派生子进程、发送非机密 JSON 载荷、在 ctx 约束下等待子进程回传 JSON 回执，并在退出时无条件清理握手套接字。
// 握手成功后子进程由受管防僵尸回收器跟踪；握手失败、超时或子进程提前退出时终止并回收子进程后返回错误。
func (s *Spawner) Spawn(ctx context.Context, req SpawnRequest) (SpawnResult, error) {
	if err := s.checkSpawnArgs(ctx, req); err != nil {
		return SpawnResult{}, err
	}
	execPath, err := s.resolveExecutable()
	if err != nil {
		return SpawnResult{}, err
	}
	if err := osfs.EnsureOwnerOnlyDir(s.runDir); err != nil {
		return SpawnResult{}, err
	}
	sockPath, err := s.allocateHandshakeSocketPath()
	if err != nil {
		return SpawnResult{}, err
	}
	if err := s.reaper.ensureStarted(); err != nil {
		return SpawnResult{}, err
	}

	var result SpawnResult
	err = osfs.WithSocketSlot(ctx, sockPath, osfs.DefaultSocketSlotOptions(), func(slot *osfs.SocketSlot) error {
		res, hErr := s.spawnAndHandshake(ctx, slot, execPath, req)
		if hErr != nil {
			return hErr
		}
		result = res
		return nil
	})
	if err != nil {
		return SpawnResult{}, err
	}
	return result, nil
}

// Close 幂等停止后台防僵尸回收器并释放内部监控资源（不会终止已成功脱离的后台守护进程）。
func (s *Spawner) Close() error {
	if s == nil || !s.valid {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.closeErr = s.reaper.close()
	})
	return s.closeErr
}

func (s *Spawner) checkSpawnArgs(ctx context.Context, req SpawnRequest) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "DetachedMuxSpawner"))
	}
	if s.closed.Load() {
		return ports.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if wd, ok := req.WorkDir.Get(); ok && !wd.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "WorkDir"))
	}
	return validateHandshakeJSONPayload(req.Payload, "Payload")
}

func (s *Spawner) resolveExecutable() (string, error) {
	if s.executable != "" {
		return s.executable, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return verifyAbsExecutable(exe)
}

func (s *Spawner) allocateHandshakeSocketPath() (osfs.ControlSocketPath, error) {
	var rnd [8]byte
	if _, err := io.ReadFull(s.entropy, rnd[:]); err != nil {
		return zeroVal[osfs.ControlSocketPath](), err
	}
	name := "h-" + hex.EncodeToString(rnd[:]) + ".sock"
	joined, err := s.runDir.JoinComponent(name)
	if err != nil {
		return zeroVal[osfs.ControlSocketPath](), err
	}
	src, err := pathalg.ParseLocalSourcePath(joined.String())
	if err != nil {
		return zeroVal[osfs.ControlSocketPath](), err
	}
	return osfs.ControlSocketPathFromSource(src)
}

func buildDetachedChildArgs(req SpawnRequest, nativeSocketPath string) []string {
	if req.BuildArgs != nil {
		return slices.Clone(req.BuildArgs(nativeSocketPath))
	}
	flagName := strings.TrimSpace(req.HandshakeFlag)
	if flagName == "" {
		flagName = defaultDetachedHandshakeFlag
	}
	out := make([]string, 0, len(req.Args)+2)
	out = append(out, req.Args...)
	out = append(out, flagName, nativeSocketPath)
	return out
}

func (s *Spawner) spawnAndHandshake(
	ctx context.Context,
	//xops:borrowed
	slot *osfs.SocketSlot,
	execPath string,
	req SpawnRequest,
) (SpawnResult, error) {
	args := buildDetachedChildArgs(req, slot.Path().NativePath())
	cmd, err := startDetachedCmdOS(execPath, args, req)
	if err != nil {
		return SpawnResult{}, err
	}
	pid := cmd.Process.Pid
	tracked, err := s.reaper.track(cmd.Process)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return SpawnResult{}, err
	}

	waitCtx, cancelWait := context.WithCancel(ctx)
	defer cancelWait()

	var (
		conn *net.UnixConn
		cred osfs.PeerCred
	)
	handshakeErr := runDetachedHandshakeScope(ctx, waitCtx, cancelWait, tracked.exitedCh, func() { _ = slot.Listener().Close() }, func() error {
		var aErr error
		conn, cred, aErr = slot.AcceptVerified()
		if aErr != nil {
			return aErr
		}
		defer func() { _ = conn.Close() }()
		// AcceptVerified 成功后，对端若崩溃内核会立即关闭套接字触发 EOF；
		// 使用父 ctx 读写可避免子进程写完回执立即退出时被 exitedCh 的 cancelWait 误杀在途回执。
		if wErr := writeHandshakeJSONFrame(ctx, conn, req.Payload); wErr != nil {
			return wErr
		}
		receipt, rErr := readHandshakeJSONFrame(ctx, conn)
		if rErr != nil {
			return rErr
		}
		s.reaper.markDetached(tracked)
		tracked.receipt = receipt
		return nil
	})
	if handshakeErr != nil {
		s.reaper.abortAndReap(tracked)
		return SpawnResult{}, mapDetachedSpawnErr(ctx, tracked, handshakeErr)
	}
	return SpawnResult{
		PID:      pid,
		Receipt:  tracked.receipt,
		PeerCred: cred,
	}, nil
}

// runDetachedHandshakeScope 在 conc.RunScoped 监督下同步运行握手闭包，
// 一旦父 ctx 取消或子进程提前退出（exitedCh 关闭）立即触发 onAbort 唤醒阻塞 AcceptVerified/I/O，零协程泄漏。
//
//xops:syncclosure
func runDetachedHandshakeScope(
	parentCtx context.Context,
	waitCtx context.Context,
	cancelWait context.CancelFunc,
	exitedCh <-chan struct{},
	onAbort func(),
	op func() error,
) error {
	var completed atomic.Bool
	doneCh := make(chan struct{})
	var opErr error
	triggerAbort := func() {
		if !completed.Load() && onAbort != nil {
			onAbort()
		}
	}
	scopeErr := conc.RunScoped(waitCtx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(wCtx context.Context) error {
			return watchDetachedHandshakeAbort(wCtx, doneCh, exitedCh, cancelWait, triggerAbort)
		}); gErr != nil {
			return gErr
		}
		opErr = op()
		completed.Store(true)
		close(doneCh)
		return nil
	})
	if opErr != nil {
		return opErr
	}
	if completed.Load() && parentCtx.Err() == nil {
		return nil
	}
	return scopeErr
}

func watchDetachedHandshakeAbort(
	wCtx context.Context,
	doneCh, exitedCh <-chan struct{},
	cancelWait context.CancelFunc,
	triggerAbort func(),
) error {
	select {
	case <-doneCh:
	case <-exitedCh:
		cancelWait()
		triggerAbort()
	case <-wCtx.Done():
		triggerAbort()
	}
	return nil
}

func mapDetachedSpawnErr(ctx context.Context, tracked *trackedDetachedChild, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if tracked != nil && isClosedChan(tracked.exitedCh) {
		return domi18n.WrapSentinel(ports.ErrClosed, err)
	}
	if errors.Is(err, net.ErrClosed) {
		return domi18n.WrapSentinel(ports.ErrClosed, err)
	}
	return err
}
