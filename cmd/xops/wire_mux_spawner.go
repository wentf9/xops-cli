package main

import (
	"context"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type processSpawnerManager struct {
	RunDir        pathalg.LocalDir
	IsVaultLocked func(ctx context.Context) (bool, error)
	spawner       *sys.DetachedMuxSpawner
	err           error
	once          sync.Once
}

func newDetachedProcessSpawnerManager(runDir pathalg.LocalDir, isVaultLocked func(ctx context.Context) (bool, error)) *processSpawnerManager {
	return &processSpawnerManager{
		RunDir:        runDir,
		IsVaultLocked: isVaultLocked,
	}
}

func (m *processSpawnerManager) get() (*sys.DetachedMuxSpawner, error) {
	m.once.Do(func() {
		m.spawner, m.err = sys.NewDetachedMuxSpawner(sys.DetachedMuxSpawnerSpec{
			RunDir: m.RunDir,
		})
	})
	return m.spawner, m.err
}

func (m *processSpawnerManager) Close() {
	if m.spawner != nil {
		_ = m.spawner.Close()
	}
}

func (m *processSpawnerManager) Spawn(ctx context.Context, req cli.DetachedMuxSpawnRequest) (cli.DetachedMuxSpawnResult, error) {
	spawner, err := m.get()
	if err != nil {
		return cli.DetachedMuxSpawnResult{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompDetachedMuxSpawner)))
	}
	if ctx == nil {
		return cli.DetachedMuxSpawnResult{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return cli.DetachedMuxSpawnResult{}, err
	}
	var vaultLocked bool
	if m.IsVaultLocked != nil {
		vaultLocked, _ = m.IsVaultLocked(ctx)
	}
	payload, interactive, err := buildDetachedMuxPayload(req, vaultLocked)
	if err != nil {
		return cli.DetachedMuxSpawnResult{}, err
	}

	spawnReq := sys.DetachedSpawnRequest{Payload: payload}
	if interactive {
		spawnReq.InteractiveIO = algebraic.Some(sys.DetachedInteractiveStdio{
			Stdin:  req.Stdin,
			Stdout: req.Stdout,
			Stderr: req.Stderr,
		})
	}
	spawnRes, err := spawner.Spawn(ctx, spawnReq)
	if err != nil {
		return cli.DetachedMuxSpawnResult{}, i18n.Wrap(err, i18n.KeyCmdDetachedMuxSpawnFailed)
	}

	return decodeDetachedMuxReceipt(spawnRes.Receipt)
}

func decodeDetachedMuxReceipt(raw []byte) (cli.DetachedMuxSpawnResult, error) {
	receipt, err := muxdaemon.UnmarshalHandshakeReceipt(raw)
	if err != nil {
		return cli.DetachedMuxSpawnResult{}, i18n.Wrap(err, i18n.KeyCmdDetachedMuxHandshakeFailed)
	}
	if !receipt.Ready {
		if receipt.Error != "" {
			if receipt.ErrorCode == "invalid_request" {
				return cli.DetachedMuxSpawnResult{}, i18n.Wrap(engine.ErrInvalidRequest, i18n.KeyCmdDetachedMuxRemoteError, i18n.BoundStr("msg", receipt.Error))
			}
			return cli.DetachedMuxSpawnResult{}, i18n.E(i18n.KeyCmdDetachedMuxRemoteError, i18n.BoundStr("msg", receipt.Error))
		}
		return cli.DetachedMuxSpawnResult{}, i18n.E(i18n.KeyCmdDetachedMuxHandshakeFailed)
	}
	return toDetachedMuxSpawnResult(receipt), nil
}

func isAnyOfflineVaultLocked(ctx context.Context, ctrl ports.VaultControlPort, router ports.VaultControlRouter) (bool, error) {
	checkLocked := func(c ports.VaultControlPort) (bool, error) {
		if c == nil {
			return false, nil
		}
		st, sErr := c.Status(ctx)
		if sErr != nil {
			return false, sErr
		}
		return st.State() == ports.VaultStateLocked && st.EffectiveUnlockMode() != ports.VaultUnlockModeKeyFile && !st.NonInteractive(), nil
	}
	if locked, err := checkLocked(ctrl); err != nil {
		return false, err
	} else if locked {
		return true, nil
	}
	if router != nil {
		for _, name := range router.ControlledStores() {
			c, _ := router.ControlFor(name)
			if locked, err := checkLocked(c); err != nil {
				return false, err
			} else if locked {
				return true, nil
			}
		}
	}
	return false, nil
}
