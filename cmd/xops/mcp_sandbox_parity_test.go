package main

import (
	"errors"
	"go/ast"
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
)

func TestMCPSandboxParity_ExplicitAndDefaultRootsAcrossCmdwireAndPathwire(t *testing.T) {
	defer goleak.VerifyNone(t)

	base := t.TempDir()
	stateDir, err := pathalg.ParseLocalDir(base)
	if err != nil {
		t.Fatalf("ParseLocalDir(base): %v", err)
	}
	explicitTRRaw := filepath.Join(base, "custom-transfers")
	explicitARRaw := filepath.Join(base, "custom-artifacts")
	outsideRaw := filepath.Join(base, "safe-outside")
	for _, d := range []string{
		explicitTRRaw,
		explicitARRaw,
		outsideRaw,
		filepath.Join(base, pathwire.DefaultMCPTransferDirName),
		filepath.Join(base, pathwire.DefaultMCPArtifactDirName),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}
	explicitTR, _ := pathalg.ParseLocalDir(explicitTRRaw)
	explicitAR, _ := pathalg.ParseLocalDir(explicitARRaw)

	cases := []struct {
		name        string
		trOpt       algebraic.Option[pathalg.LocalDir]
		arOpt       algebraic.Option[pathalg.LocalDir]
		keyFiles    []string
		sshKeyFiles []string
		tokenFile   string
		wantBlocked bool
	}{
		{
			name:        "default_roots_key_in_transfers",
			keyFiles:    []string{filepath.Join(base, "transfers", "vault.key")},
			wantBlocked: true,
		},
		{
			name:        "default_roots_ssh_key_in_transfers",
			sshKeyFiles: []string{filepath.Join(base, "transfers", "id_ed25519")},
			wantBlocked: true,
		},
		{
			name:        "default_roots_ssh_key_in_artifacts",
			sshKeyFiles: []string{filepath.Join(base, "artifacts", "nested", "id_ed25519")},
			wantBlocked: true,
		},
		{
			name:        "default_roots_key_in_artifacts",
			keyFiles:    []string{filepath.Join(base, "artifacts", "nested", "vault.key")},
			wantBlocked: true,
		},
		{
			name:        "default_roots_token_in_transfers",
			tokenFile:   filepath.Join(base, "transfers", "mcp.token"),
			wantBlocked: true,
		},
		{
			name:        "default_roots_token_in_artifacts",
			tokenFile:   filepath.Join(base, "artifacts", "mcp.token"),
			wantBlocked: true,
		},
		{
			name:        "default_roots_outside_allowed",
			keyFiles:    []string{filepath.Join(outsideRaw, "vault.key")},
			tokenFile:   filepath.Join(outsideRaw, "mcp.token"),
			wantBlocked: false,
		},
		{
			name:        "explicit_transfer_with_default_artifact_blocks_artifact",
			trOpt:       algebraic.Some(explicitTR),
			keyFiles:    []string{filepath.Join(base, "artifacts", "vault.key")},
			wantBlocked: true,
		},
		{
			name:        "default_transfer_with_explicit_artifact_blocks_transfer",
			arOpt:       algebraic.Some(explicitAR),
			tokenFile:   filepath.Join(base, "transfers", "mcp.token"),
			wantBlocked: true,
		},
		{
			name:        "explicit_both_blocks_custom_transfer",
			trOpt:       algebraic.Some(explicitTR),
			arOpt:       algebraic.Some(explicitAR),
			keyFiles:    []string{filepath.Join(explicitTRRaw, "vault.key")},
			wantBlocked: true,
		},
		{
			name:        "explicit_both_blocks_custom_artifact",
			trOpt:       algebraic.Some(explicitTR),
			arOpt:       algebraic.Some(explicitAR),
			tokenFile:   filepath.Join(explicitARRaw, "mcp.token"),
			wantBlocked: true,
		},
		{
			name:        "explicit_both_allows_old_default_transfers",
			trOpt:       algebraic.Some(explicitTR),
			arOpt:       algebraic.Some(explicitAR),
			keyFiles:    []string{filepath.Join(base, "transfers", "vault.key")},
			tokenFile:   filepath.Join(base, "artifacts", "mcp.token"),
			wantBlocked: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertMCPSandboxParityCase(t, stateDir, tc.trOpt, tc.arOpt, tc.keyFiles, tc.sshKeyFiles, tc.tokenFile, tc.wantBlocked)
		})
	}
}

func assertMCPSandboxParityCase(
	t *testing.T,
	stateDir pathalg.LocalDir,
	trOpt, arOpt algebraic.Option[pathalg.LocalDir],
	keyFiles, sshKeyFiles []string,
	tokenFile string,
	wantBlocked bool,
) {
	t.Helper()
	pwErr := pathwire.ValidateMCPSandboxExclusion(pathwire.MCPSandboxExclusionInput{
		BaseDir:       stateDir,
		TransferRoot:  trOpt,
		ArtifactRoot:  arOpt,
		VaultKeyFiles: keyFiles,
		SSHKeyFiles:   sshKeyFiles,
		TokenFilePath: tokenFile,
		Sentinel:      engine.ErrInvalidConfig,
	})
	req := cli.MCPStartRequest{
		Overrides: mcpcmd.LaunchOptions{
			TransferRoot: trOpt,
			ArtifactRoot: arOpt,
		},
	}
	if tokenFile != "" {
		req.Overrides.Auth = mcpcmd.AuthSource{TokenFile: algebraic.Some(tokenFile)}
	}
	_, cwErr := prepareMCPLaunchWithRuntime(mcpLaunchRuntime{
		VaultKeyFiles: keyFiles,
		SSHKeyFiles:   sshKeyFiles,
		HomeDir:       stateDir,
		StateDir:      stateDir,
		WorkDir:       algebraic.Some(stateDir),
	}, req, cli.BuildInfo{Version: "test"})

	if (pwErr != nil) != wantBlocked || (cwErr != nil) != wantBlocked {
		t.Fatalf("沙箱裁决失配 (wantBlocked=%v): pathwire=%v cmdwire=%v", wantBlocked, pwErr, cwErr)
	}
	if wantBlocked && (!errors.Is(pwErr, engine.ErrInvalidConfig) || !errors.Is(cwErr, engine.ErrInvalidConfig)) {
		t.Fatalf("阻断错误哨兵失配: pathwire=%v cmdwire=%v", pwErr, cwErr)
	}
}

func TestMCPSandboxParity_MigrateApplyAndTransformDelegateToPathwire(t *testing.T) {
	applyFile := parseRepoGoFile(t, "internal", "migrate", "apply", "dryload_checks.go")
	if !fileCallsQualifiedSymbol(applyFile, "pathwire", "ValidateMCPSandboxExclusion") {
		t.Fatal("internal/migrate/apply/dryload_checks.go 未委托 pathwire.ValidateMCPSandboxExclusion")
	}

	transformPolicy := parseRepoGoFile(t, "internal", "migrate", "transform", "policy_mcp_transform.go")
	transformPaths := parseRepoGoFile(t, "internal", "migrate", "transform", "internal", "xformutil", "paths.go")
	usesPathwireSandbox := fileCallsQualifiedSymbol(transformPolicy, "pathwire", "ValidateMCPSandboxExclusion") ||
		fileCallsQualifiedSymbol(transformPaths, "pathwire", "ValidateMCPSandboxExclusion") ||
		fileCallsQualifiedSymbol(transformPaths, "pathwire", "ResolveDefaultMCPSandboxRoots")
	if !usesPathwireSandbox {
		t.Fatal("internal/migrate/transform 未委托 pathwire.ValidateMCPSandboxExclusion / ResolveDefaultMCPSandboxRoots（仍遗留仅检查显式 transfer_root、漏检默认 transfers/artifacts 的平行实现 #8 H5）")
	}
}

func fileCallsQualifiedSymbol(file *ast.File, pkgIdent, sym string) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if ok && id.Name == pkgIdent && sel.Sel.Name == sym {
			found = true
			return false
		}
		return true
	})
	return found
}
