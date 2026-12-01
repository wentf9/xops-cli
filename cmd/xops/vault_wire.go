package main

import (
	"github.com/wentf9/xops-cli/cmd/xops/internal/cmdwire"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/vault"
)

const defaultMCPKeyFileIdleTTL = cmdwire.DefaultMCPKeyFileIdleTTL

type wiredVault struct {
	router               *vault.RouterVault
	control              ports.VaultControlPort
	controlRouter        ports.VaultControlRouter
	requireExplicitStore bool
	defaultStore         string
	knownStores          []string
	keyFilePaths         []string
	vaultDirs            []engine.VaultDirSpec
}

type vaultWireDeps struct {
	scopedFS          ports.ScopedRootFS
	stateDir          pathalg.LocalDir
	homeDir           pathalg.LocalDir
	clock             ports.Clock
	env               ports.EnvPort
	entropy           ports.Entropy
	proc              ports.ProcessPort
	mode              runtimeMode
	kdfSelfExecutable string
	newOSKeychain     func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error)
}

func (d vaultWireDeps) toCmdWire() cmdwire.VaultWireDeps {
	return cmdwire.VaultWireDeps{
		ScopedFS:          d.scopedFS,
		StateDir:          d.stateDir,
		HomeDir:           d.homeDir,
		Clock:             d.clock,
		Env:               d.env,
		Entropy:           d.entropy,
		Proc:              d.proc,
		Mode:              d.mode,
		KDFSelfExecutable: d.kdfSelfExecutable,
		NewOSKeychain:     d.newOSKeychain,
	}
}

func fromCmdWireVault(v cmdwire.WiredVault) wiredVault {
	return wiredVault{
		router:               v.Router,
		control:              v.Control,
		controlRouter:        v.ControlRouter,
		requireExplicitStore: v.RequireExplicitStore,
		defaultStore:         v.DefaultStore,
		knownStores:          v.KnownStores,
		keyFilePaths:         v.KeyFilePaths,
		vaultDirs:            v.VaultDirs,
	}
}

// buildVaultAdapters 委托 cmdwire.BuildVaultAdapters 装配多后端 RouterVault 与控制路由。
func buildVaultAdapters(
	cfg *store.VaultConfigDTO,
	invKnownStores []string,
	deps vaultWireDeps,
) (wiredVault, error) {
	v, err := cmdwire.BuildVaultAdapters(cfg, invKnownStores, deps.toCmdWire())
	if err != nil {
		return wiredVault{}, err
	}
	return fromCmdWireVault(v), nil
}

func buildDefaultVaultAdapters(defaultName string, invKnownStores []string, deps vaultWireDeps) (wiredVault, error) {
	v, err := cmdwire.BuildDefaultVaultAdapters(defaultName, invKnownStores, deps.toCmdWire())
	if err != nil {
		return wiredVault{}, err
	}
	return fromCmdWireVault(v), nil
}

func instantiateVaultStore(name string, dto store.VaultStoreDTO, deps vaultWireDeps) (ports.SecretVault, ports.VaultControlPort, string, error) {
	return cmdwire.InstantiateVaultStore(name, dto, deps.toCmdWire())
}
