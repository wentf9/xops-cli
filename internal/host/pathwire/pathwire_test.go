package pathwire_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
)

func TestResolvePathAndSplitParent(t *testing.T) {
	base, err := pathalg.ParseLocalDir("/home/ops/.xops")
	if err != nil {
		t.Fatalf("ParseLocalDir(base): %v", err)
	}
	home, err := pathalg.ParseLocalDir("/home/ops")
	if err != nil {
		t.Fatalf("ParseLocalDir(home): %v", err)
	}

	gotTilde, err := pathwire.ResolveDirUnderBase("~/custom-xops", "", base, home)
	if err != nil || gotTilde.String() != "/home/ops/custom-xops" {
		t.Fatalf("ResolveDirUnderBase(~/custom-xops) = (%q, %v)", gotTilde.String(), err)
	}
	gotRel, err := pathwire.ResolveDirUnderBase("../sibling", "", base, home)
	if err != nil || gotRel.String() != "/home/ops/sibling" {
		t.Fatalf("ResolveDirUnderBase(../sibling) = (%q, %v)", gotRel.String(), err)
	}

	pDir, fDest, err := pathwire.SplitScopedFilePath("vault/master.key", base, home)
	if err != nil || pDir.String() != "/home/ops/.xops/vault" || fDest.String() != "master.key" {
		t.Fatalf("SplitScopedFilePath(vault/master.key) = (%q, %q, %v)", pDir.String(), fDest.String(), err)
	}

	winChild, err := pathalg.ParseLocalDirFor("C:/vault", pathalg.LocalPathFlavorWindows)
	if err != nil {
		t.Fatalf("ParseLocalDirFor(C:/vault): %v", err)
	}
	winParent, winLeaf, ok, err := pathwire.SplitDirParent(winChild)
	if err != nil || !ok || winParent.String() != "C:/" || winLeaf.String() != "vault" {
		t.Fatalf("SplitDirParent(C:/vault) = (%q, %q, %v, %v)", winParent.String(), winLeaf.String(), ok, err)
	}
}

func TestValidateMCPSandboxExclusion_ChecksDefaultAndExplicitRoots(t *testing.T) {
	sentinel := errors.New("sandbox_violation")
	tmp := t.TempDir()
	baseDir, err := pathalg.ParseLocalDir(tmp)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}

	defaultTransferKey := filepath.Join(tmp, "transfers", "master.key")
	if err := pathwire.ValidateMCPSandboxExclusion(pathwire.MCPSandboxExclusionInput{
		BaseDir:       baseDir,
		VaultKeyFiles: []string{defaultTransferKey},
		Sentinel:      sentinel,
	}); !errors.Is(err, sentinel) {
		t.Fatalf("默认 transfers 沙箱内 key_file 必须拦截，实际=%v", err)
	}

	defaultArtifactToken := filepath.Join(tmp, "artifacts", "mcp.token")
	if err := pathwire.ValidateMCPSandboxExclusion(pathwire.MCPSandboxExclusionInput{
		BaseDir:       baseDir,
		TokenFilePath: defaultArtifactToken,
		Sentinel:      sentinel,
	}); !errors.Is(err, sentinel) {
		t.Fatalf("默认 artifacts 沙箱内 token_file 必须拦截，实际=%v", err)
	}

	safeKey := filepath.Join(tmp, "vault", "master.key")
	if err := pathwire.ValidateMCPSandboxExclusion(pathwire.MCPSandboxExclusionInput{
		BaseDir:       baseDir,
		VaultKeyFiles: []string{safeKey},
		Sentinel:      sentinel,
	}); err != nil {
		t.Fatalf("沙箱外合法 key_file 不应被拦截: %v", err)
	}

	customRoot, err := pathalg.ParseLocalDir(filepath.Join(tmp, "custom-xfer"))
	if err != nil {
		t.Fatalf("ParseLocalDir(custom): %v", err)
	}
	if err := pathwire.ValidateMCPSandboxExclusion(pathwire.MCPSandboxExclusionInput{
		BaseDir:       baseDir,
		TransferRoot:  algebraic.Some(customRoot),
		VaultKeyFiles: []string{filepath.Join(tmp, "custom-xfer", "sub", "k.key")},
		Sentinel:      sentinel,
	}); !errors.Is(err, sentinel) {
		t.Fatalf("显式 TransferRoot 内 key_file 必须拦截，实际=%v", err)
	}
}

func TestLexicalHelpers_CleanAndWithinRoot(t *testing.T) {
	if got := pathwire.CleanLexicalPath(`C:\work\sub\..\ok`); got != "C:/work/ok" {
		t.Fatalf("CleanLexicalPath Windows = %q", got)
	}
	if !pathwire.IsPathLexicallyWithinRoot("/opt/xops/transfers/a.key", "/opt/xops/transfers") {
		t.Fatal("IsPathLexicallyWithinRoot 应命中子路径")
	}
	if pathwire.IsPathLexicallyWithinRoot("/opt/xops/transfers-other/a.key", "/opt/xops/transfers") {
		t.Fatal("IsPathLexicallyWithinRoot 不得误伤同前缀兄弟目录")
	}
}
