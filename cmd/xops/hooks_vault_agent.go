package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	sysvaultagent "github.com/wentf9/xops-cli/internal/host/sys/vaultagent"
	vaultagent "github.com/wentf9/xops-cli/internal/host/vault/agent"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	vaultAgentHandshakeTimeout = 10 * time.Second
	vaultAgentReceiptTimeout   = 2 * time.Second
	vaultAgentClientIOTimeout  = 5 * time.Second
	vaultAgentStartupGrace     = 5 * time.Second
)

func runVaultAgentSubEntry(
	ctx context.Context,
	sockPath string,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
	stderr io.Writer,
) int {
	detachCtrl := sys.NewDetachController()
	if err := executeVaultAgentSubEntry(ctx, sockPath, catalog, defaultLocale, detachCtrl.CompleteDetach); err != nil {
		if stderr != nil {
			loc := resolveLocalizer(catalog, domi18n.LocaleInvalid, defaultLocale)
			_, _ = fmt.Fprintf(stderr, "xops: %s\n", renderVaultAgentErr(loc, err))
		}
		return 1
	}
	return 0
}

func executeVaultAgentSubEntry(
	ctx context.Context,
	sockPath string,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
	completeDetach func() error,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	// 受限容器可能禁用 prctl/setrlimit，内存防转储加固按尽力而为执行，不阻断代理服务启动。
	_ = sysvaultagent.HardenProcessMemory()
	loc := resolveLocalizer(catalog, domi18n.LocaleInvalid, defaultLocale)

	hCtx, hCancel := context.WithTimeout(ctx, vaultAgentHandshakeTimeout)
	defer hCancel()
	hConn, spec, err := sysvaultagent.ConnectAndReadHandshake(hCtx, sockPath)
	if err != nil {
		return err
	}
	var hConnClosed atomic.Bool
	closeHandshake := func() {
		if hConnClosed.CompareAndSwap(false, true) {
			_ = hConn.Close()
			hCancel()
		}
	}
	defer closeHandshake()

	var readySent atomic.Bool
	failWithReceipt := func(cause error) error {
		if !readySent.Load() && cause != nil {
			writeVaultAgentErrReceipt(ctx, hConn, loc, cause)
			closeHandshake()
		}
		return cause
	}

	targetSock, err := osfs.ValidateControlSocketPath(spec.SocketPath)
	if err != nil {
		return failWithReceipt(err)
	}
	onReady := func() error {
		if wErr := sysvaultagent.WriteHandshakeReceipt(hCtx, hConn, sysvaultagent.HandshakeReceipt{
			Ready: true,
			PID:   uint32(os.Getpid()),
		}); wErr != nil {
			return wErr
		}
		readySent.Store(true)
		closeHandshake()
		if completeDetach != nil {
			return completeDetach()
		}
		return nil
	}
	if err := runVaultAgentServeLoop(ctx, targetSock, spec, onReady); err != nil {
		return failWithReceipt(err)
	}
	return nil
}

func runVaultAgentServeLoop(
	ctx context.Context,
	targetSock osfs.ControlSocketPath,
	spec sysvaultagent.HandshakeSpec,
	onReady func() error,
) error {
	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()

	srv, err := vaultagent.NewServer(vaultagent.ServerSpec{
		Clock:         sys.NewSystemClock(),
		SweepInterval: time.Duration(spec.IdleSweepMs) * time.Millisecond,
		StartupGrace:  vaultAgentStartupGrace,
		OnEmpty:       cancelServe,
	})
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	return conc.RunScoped(serveCtx, func(sCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(wCtx context.Context) error {
			if sErr := srv.RunSweeper(wCtx); sErr != nil && !errors.Is(sErr, context.Canceled) {
				return sErr
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		return sysvaultagent.Serve(sCtx, targetSock, onReady, srv.HandleConn)
	})
}

func writeVaultAgentErrReceipt(
	ctx context.Context,
	hConn *sys.DetachedHandshakeConn,
	loc *i18n.Localizer,
	cause error,
) {
	rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), vaultAgentReceiptTimeout)
	defer rCancel()
	_ = sysvaultagent.WriteHandshakeReceipt(rCtx, hConn, sysvaultagent.HandshakeReceipt{
		Ready:     false,
		ErrorCode: sysvaultagent.ReceiptErrorCode(cause),
		Error:     renderVaultAgentErr(loc, cause),
	})
}

func renderVaultAgentErr(loc *i18n.Localizer, err error) string {
	if err == nil {
		return ""
	}
	if loc != nil && loc.IsValid() {
		return loc.RenderError(err)
	}
	return err.Error()
}

// buildCLIVaultSessionCache 在 go test 测试二进制（*.test）未提供覆写时返回 nil，避免测试二进制自重入拉起代理。
func buildCLIVaultSessionCache(
	mode runtimeMode,
	stateDir pathalg.LocalDir,
	entropy ports.Entropy,
	selfExecutableOverride string,
) (offline.DEKSessionCache, func() error, error) {
	if mode != runtimeModeCLI {
		return nil, nil, nil
	}
	exe := strings.TrimSpace(selfExecutableOverride)
	if exe == "" {
		resolved, err := sys.ResolveSelfExecutable()
		if err != nil || sys.IsGoTestExecutable(resolved) {
			return nil, nil, nil
		}
		exe = resolved
	}
	runDir, err := stateDir.JoinComponent("run")
	if err != nil {
		return nil, nil, err
	}
	tr, err := sysvaultagent.NewTransport(sysvaultagent.Spec{
		RunDir:     runDir,
		Entropy:    entropy,
		Executable: exe,
	})
	if err != nil {
		return nil, nil, err
	}
	client, err := vaultagent.NewClient(tr, vaultAgentClientIOTimeout)
	if err != nil {
		_ = tr.Close()
		return nil, nil, err
	}
	return client, tr.Close, nil
}
