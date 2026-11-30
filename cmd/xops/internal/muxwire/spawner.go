package muxwire

import (
	"context"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ProcessSpawnerManager 管理进程生命周期单例的 DetachedMuxSpawner（ADR-019 D1）。
type ProcessSpawnerManager struct {
	RunDir        pathalg.LocalDir
	IsVaultLocked func(ctx context.Context) (bool, error)
	spawner       *sys.DetachedMuxSpawner
	err           error
	once          sync.Once
}

// NewProcessSpawnerManager 创建进程级别脱离多路复用生成器管理器。
func NewProcessSpawnerManager(runDir pathalg.LocalDir, isVaultLocked func(ctx context.Context) (bool, error)) *ProcessSpawnerManager {
	return &ProcessSpawnerManager{
		RunDir:        runDir,
		IsVaultLocked: isVaultLocked,
	}
}

func (m *ProcessSpawnerManager) get() (*sys.DetachedMuxSpawner, error) {
	m.once.Do(func() {
		m.spawner, m.err = sys.NewDetachedMuxSpawner(sys.DetachedMuxSpawnerSpec{
			RunDir: m.RunDir,
		})
	})
	return m.spawner, m.err
}

// Close 关闭脱离多路复用生成器并释放资源。
func (m *ProcessSpawnerManager) Close() {
	if m.spawner != nil {
		_ = m.spawner.Close()
	}
}

// Spawn 发起跨进程脱离后台 muxdaemon 并等待初始就绪回执。
func (m *ProcessSpawnerManager) Spawn(ctx context.Context, req cli.DetachedMuxSpawnRequest) (cli.DetachedMuxSpawnResult, error) {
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
	payload, interactive, err := BuildDetachedMuxPayload(req, vaultLocked)
	if err != nil {
		return cli.DetachedMuxSpawnResult{}, err
	}

	spawnRes, err := spawner.Spawn(ctx, sys.DetachedSpawnRequest{
		Payload:     payload,
		Interactive: interactive,
		Stdin:       req.Stdin,
		Stdout:      req.Stdout,
		Stderr:      req.Stderr,
	})
	if err != nil {
		return cli.DetachedMuxSpawnResult{}, i18n.Wrap(err, i18n.KeyCmdDetachedMuxSpawnFailed)
	}

	return DecodeDetachedMuxReceipt(spawnRes.Receipt)
}

// DecodeDetachedMuxReceipt 解码并校验脱离后台守护进程返回的一次性握手回执；
// 当 Ready==false 且 ErrorCode=="invalid_request" 时包装 engine.ErrInvalidRequest，供 CLI 边界映射为用法错误码。
func DecodeDetachedMuxReceipt(raw []byte) (cli.DetachedMuxSpawnResult, error) {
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
	return ToDetachedMuxSpawnResult(receipt), nil
}

// IsAnyOfflineVaultLocked 检查给定的主控控制端口或路由下是否存在未就绪且需交互口令的离线凭据库。
func IsAnyOfflineVaultLocked(ctx context.Context, ctrl ports.VaultControlPort, router ports.VaultControlRouter) (bool, error) {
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
