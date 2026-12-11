package main

import (
	"errors"
	"path/filepath"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
)

func TestPrepareMCPLaunch_CLIRootTildeAndRelativeParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	root := t.TempDir()
	homePath := filepath.Join(root, "home")
	statePath := filepath.Join(root, "state")
	workPath := filepath.Join(root, "workspace", "project")

	homeDir := mustParseDir(t, homePath)
	stateDir := mustParseDir(t, statePath)
	workDir := mustParseDir(t, workPath)

	rt := mcpLaunchRuntime{
		HomeDir:  homeDir,
		StateDir: stateDir,
		WorkDir:  algebraic.Some(workDir),
	}

	res, err := prepareMCPLaunchWithRuntime(rt, cli.MCPStartRequest{
		TransferRootRaw: algebraic.Some("~/mcp-xfer"),
		ArtifactRootRaw: algebraic.Some("../shared-art"),
	}, cli.BuildInfo{Version: "test"})
	if err != nil {
		t.Fatalf("prepareMCPLaunchWithRuntime(tilde+parent-rel): %v", err)
	}
	wantTransfer := mustParseDir(t, filepath.Join(homePath, "mcp-xfer"))
	wantArtifact := mustParseDir(t, filepath.Join(root, "workspace", "shared-art"))
	if got, ok := res.ServerCfg.TransferRoot.Get(); !ok || !got.Equal(wantTransfer) {
		t.Fatalf("TransferRoot = (%v, %v), 期望 %s", got, ok, wantTransfer)
	}
	if got, ok := res.ServerCfg.ArtifactRoot.Get(); !ok || !got.Equal(wantArtifact) {
		t.Fatalf("ArtifactRoot = (%v, %v), 期望 %s", got, ok, wantArtifact)
	}

	relDir, err := pathalg.ParseLocalDir("rel-art")
	if err != nil {
		t.Fatalf("ParseLocalDir(rel-art): %v", err)
	}
	resRel, err := prepareMCPLaunchWithRuntime(rt, cli.MCPStartRequest{
		TransferRootRaw: algebraic.Some("./out/xfer"),
		Overrides:       mcpcmd.LaunchOptions{ArtifactRoot: algebraic.Some(relDir)},
	}, cli.BuildInfo{Version: "test"})
	if err != nil {
		t.Fatalf("prepareMCPLaunchWithRuntime(sub-rel): %v", err)
	}
	wantSubTransfer := mustParseDir(t, filepath.Join(workPath, "out", "xfer"))
	wantRelArtifact := mustParseDir(t, filepath.Join(workPath, "rel-art"))
	if got, ok := resRel.ServerCfg.TransferRoot.Get(); !ok || !got.Equal(wantSubTransfer) {
		t.Fatalf("相对 TransferRoot = (%v, %v), 期望 %s", got, ok, wantSubTransfer)
	}
	if got, ok := resRel.ServerCfg.ArtifactRoot.Get(); !ok || !got.Equal(wantRelArtifact) {
		t.Fatalf("相对 LocalDir ArtifactRoot = (%v, %v), 期望 %s", got, ok, wantRelArtifact)
	}

	rtConflict := rt
	rtConflict.VaultKeyFiles = []string{filepath.Join(homePath, "mcp-xfer", "vault.key")}
	if _, err := prepareMCPLaunchWithRuntime(rtConflict, cli.MCPStartRequest{
		TransferRootRaw: algebraic.Some("~/mcp-xfer"),
	}, cli.BuildInfo{Version: "test"}); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("vault.key 落入展开后的 ~/mcp-xfer 期望 ErrInvalidConfig，实际=%v", err)
	}
}

func mustParseDir(t *testing.T, raw string) pathalg.LocalDir {
	t.Helper()
	d, err := pathalg.ParseLocalDir(raw)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q): %v", raw, err)
	}
	return d
}
