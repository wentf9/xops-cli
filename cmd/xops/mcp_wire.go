package main

import (
	"context"

	"github.com/wentf9/xops-cli/cmd/xops/internal/cmdwire"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
)

type preparedMCPLaunch struct {
	serverCfg   engine.MCPConfig
	transport   mcpcmd.TransportKind
	listenAddr  string
	shutTimeout algebraic.Option[algebraic.Duration]
	verifier    *secret.Verifier
}

type resolvedTokenFile struct {
	raw      string
	rootDir  pathalg.LocalDir
	fileName pathalg.LocalRootedDest
	fullPath string
}

// prepareMCPLaunch 委托 cmdwire.PrepareMCPLaunch 完成 MCP 启动期配置合并、沙箱互斥与令牌核验器装配。
func prepareMCPLaunch(
	rt *wiredRuntime,
	req cli.MCPStartRequest,
	buildInfo cli.BuildInfo,
) (preparedMCPLaunch, error) {
	res, err := cmdwire.PrepareMCPLaunch(cmdwire.MCPLaunchRuntime{
		Env:           rt.env,
		Entropy:       rt.entropy,
		ScopedFS:      rt.scopedFS,
		VaultRouter:   rt.vaultRouter,
		VaultKeyFiles: rt.vaultKeyFiles,
		MCPDoc:        rt.mcpDoc,
		HomeDir:       rt.homeDir,
		StateDir:      rt.stateDir,
	}, req, buildInfo)
	if err != nil {
		return preparedMCPLaunch{}, err
	}
	return preparedMCPLaunch{
		serverCfg:   res.ServerCfg,
		transport:   res.Transport,
		listenAddr:  res.ListenAddr,
		shutTimeout: res.ShutTimeout,
		verifier:    res.Verifier,
	}, nil
}

func buildTokenFileVerifier(
	scopedFS ports.ScopedRootFS,
	entropy ports.Entropy,
	tf resolvedTokenFile,
) (func(ctx context.Context, token []byte) (bool, error), *secret.Verifier, error) {
	return cmdwire.BuildTokenFileVerifier(scopedFS, entropy, cmdwire.ResolvedTokenFile{
		Raw:      tf.raw,
		RootDir:  tf.rootDir,
		FileName: tf.fileName,
		FullPath: tf.fullPath,
	})
}

func buildTokenEnvVerifier(
	env ports.EnvPort,
	entropy ports.Entropy,
	envName string,
) (func(ctx context.Context, token []byte) (bool, error), *secret.Verifier, error) {
	return cmdwire.BuildTokenEnvVerifier(env, entropy, envName)
}

func validateMCPSandboxExclusion(
	vaultKeyFiles []string,
	tokenFilePath string,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) error {
	return cmdwire.ValidateMCPSandboxExclusion(vaultKeyFiles, tokenFilePath, transferRoot, artifactRoot)
}
