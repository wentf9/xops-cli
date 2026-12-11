package pathwire

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type MCPSandboxExclusionInput struct {
	BaseDir       pathalg.LocalDir
	TransferRoot  algebraic.Option[pathalg.LocalDir]
	ArtifactRoot  algebraic.Option[pathalg.LocalDir]
	VaultKeyFiles []string
	SSHKeyFiles   []string
	TokenFilePath string
	Sentinel      error
}

type sandboxRoot struct {
	name string
	raw  string
}

func ResolveDefaultMCPSandboxRoots(
	baseDir pathalg.LocalDir,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) (effTransfer, effArtifact algebraic.Option[pathalg.LocalDir], err error) {
	effTransfer, effArtifact = transferRoot, artifactRoot
	if !baseDir.IsValid() {
		return effTransfer, effArtifact, nil
	}
	if effTransfer.IsNone() {
		dir, jErr := baseDir.JoinComponent(DefaultMCPTransferDirName)
		if jErr != nil {
			return effTransfer, effArtifact, i18n.Wrap(jErr, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTransferRoot)))
		}
		effTransfer = algebraic.Some(dir)
	}
	if effArtifact.IsNone() {
		dir, jErr := baseDir.JoinComponent(DefaultMCPArtifactDirName)
		if jErr != nil {
			return effTransfer, effArtifact, i18n.Wrap(jErr, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPArtifactRoot)))
		}
		effArtifact = algebraic.Some(dir)
	}
	return effTransfer, effArtifact, nil
}

func ValidateMCPSandboxExclusion(in MCPSandboxExclusionInput) error {
	sentinel := in.Sentinel
	if sentinel == nil {
		sentinel = ports.ErrInvalidArgument
	}
	effTransfer, effArtifact, err := ResolveDefaultMCPSandboxRoots(in.BaseDir, in.TransferRoot, in.ArtifactRoot)
	if err != nil {
		return wrapWithSentinel(sentinel, err)
	}
	roots := collectSandboxRoots(effTransfer, effArtifact)
	if len(roots) == 0 {
		return nil
	}
	for _, kf := range in.VaultKeyFiles {
		trimmed := strings.TrimSpace(kf)
		if trimmed == "" {
			continue
		}
		if err := ensureOutsideSandboxRoots(sentinel, "vault_key_file", trimmed, roots); err != nil {
			return err
		}
	}
	for _, sk := range in.SSHKeyFiles {
		trimmed := strings.TrimSpace(sk)
		if trimmed == "" {
			continue
		}
		if err := ensureOutsideSandboxRoots(sentinel, "ssh_key_file", trimmed, roots); err != nil {
			return err
		}
	}
	if tf := strings.TrimSpace(in.TokenFilePath); tf != "" {
		return ensureOutsideSandboxRoots(sentinel, "mcp_token_file", tf, roots)
	}
	return nil
}

func collectSandboxRoots(transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir]) []sandboxRoot {
	var roots []sandboxRoot
	if dir, ok := transferRoot.Get(); ok {
		roots = append(roots, sandboxRoot{name: "transfer_root", raw: dir.String()})
	}
	if dir, ok := artifactRoot.Get(); ok {
		roots = append(roots, sandboxRoot{name: "artifact_root", raw: dir.String()})
	}
	return roots
}

func ensureOutsideSandboxRoots(sentinel error, kind, targetPath string, roots []sandboxRoot) error {
	for _, r := range roots {
		inside, err := osfs.IsPathWithinRoot(targetPath, r.raw)
		if err != nil {
			return i18n.WrapS(sentinel, err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", kind), i18n.BoundStr("path", targetPath))
		}
		if inside {
			return i18n.EF(
				sentinel,
				i18n.KeyCmdMCPSecretInSandbox,
				i18n.Str("kind", kind),
				i18n.BoundStr("path", targetPath),
				i18n.Str("sandbox", r.name),
				i18n.BoundStr("root", r.raw),
			)
		}
	}
	return nil
}

func wrapWithSentinel(sentinel, err error) error {
	return i18n.WrapS(sentinel, err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTransferRoot)))
}
