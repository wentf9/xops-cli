package xformutil

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
)

func IsAbsoluteLocalPath(raw string) bool { return pathwire.IsAbsoluteLocalPath(raw) }

func IsRelativeLocalPath(raw string) bool {
	p := strings.TrimSpace(raw)
	return p != "" && !strings.HasPrefix(p, "~") && !IsAbsoluteLocalPath(p)
}

func IsRelativeKeyPath(raw string) bool {
	p := strings.TrimSpace(raw)
	if p == "" || strings.EqualFold(p, "none") || strings.ContainsRune(p, '%') {
		return false
	}
	return !strings.HasPrefix(p, "~") && !IsAbsoluteLocalPath(p)
}

func NormalizeRelativeToBase(raw, baseDir string) string {
	return pathwire.NormalizeRelativeToBase(raw, baseDir)
}

func CleanLexicalPath(raw string) string { return pathwire.CleanLexicalPath(raw) }

func IsPathLexicallyWithinRoot(targetPath, rootDir string) bool {
	return pathwire.IsPathLexicallyWithinRoot(targetPath, rootDir)
}

type MCPSandboxViolation struct {
	Kind    string
	Path    string
	Sandbox string
	Root    string
}

type effectiveSandboxRoot struct {
	sandbox string
	dir     pathalg.LocalDir
	raw     string
}

func FindMCPSandboxViolations(transferRoot, artifactRoot, targetDir string, offlineKeyFiles []string, tokenFile string) []MCPSandboxViolation {
	roots := resolveEffectiveMCPSandboxRoots(transferRoot, artifactRoot, targetDir)
	if len(roots) == 0 {
		return nil
	}
	var out []MCPSandboxViolation
	for _, kf := range offlineKeyFiles {
		out = appendSandboxViolations(out, "vault_key_file", kf, targetDir, roots)
	}
	return appendSandboxViolations(out, "mcp_token_file", tokenFile, targetDir, roots)
}

func resolveEffectiveMCPSandboxRoots(transferRoot, artifactRoot, targetDir string) []effectiveSandboxRoot {
	var baseDir pathalg.LocalDir
	if trimmedBase := strings.TrimSpace(targetDir); trimmedBase != "" {
		if d, err := pathalg.ParseLocalDir(CleanLexicalPath(trimmedBase)); err == nil && d.IsValid() {
			baseDir = d
		}
	}
	trOpt, trFallback := parseSandboxRootOpt(transferRoot, targetDir)
	arOpt, arFallback := parseSandboxRootOpt(artifactRoot, targetDir)
	effTR, effAR, err := pathwire.ResolveDefaultMCPSandboxRoots(baseDir, trOpt, arOpt)
	if err != nil {
		effTR, effAR = trOpt, arOpt
	}
	var roots []effectiveSandboxRoot
	roots = appendEffectiveSandboxRoot(roots, "transfer_root", effTR, trFallback)
	roots = appendEffectiveSandboxRoot(roots, "artifact_root", effAR, arFallback)
	return roots
}

func parseSandboxRootOpt(raw, targetDir string) (algebraic.Option[pathalg.LocalDir], string) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[pathalg.LocalDir](), ""
	}
	norm := NormalizeRelativeToBase(raw, targetDir)
	if d, err := pathalg.ParseLocalDir(norm); err == nil && d.IsValid() {
		return algebraic.Some(d), d.String()
	}
	return algebraic.None[pathalg.LocalDir](), norm
}

func appendEffectiveSandboxRoot(
	dst []effectiveSandboxRoot,
	sandbox string,
	dirOpt algebraic.Option[pathalg.LocalDir],
	fallbackRaw string,
) []effectiveSandboxRoot {
	if d, ok := dirOpt.Get(); ok && d.IsValid() {
		return append(dst, effectiveSandboxRoot{sandbox: sandbox, dir: d, raw: d.String()})
	}
	if fallbackRaw != "" {
		return append(dst, effectiveSandboxRoot{sandbox: sandbox, raw: fallbackRaw})
	}
	return dst
}

func appendSandboxViolations(
	dst []MCPSandboxViolation,
	kind, rawPath, targetDir string,
	roots []effectiveSandboxRoot,
) []MCPSandboxViolation {
	if strings.TrimSpace(rawPath) == "" {
		return dst
	}
	norm := NormalizeRelativeToBase(rawPath, targetDir)
	for _, r := range roots {
		if !r.dir.IsValid() {
			if IsPathLexicallyWithinRoot(norm, r.raw) {
				dst = append(dst, MCPSandboxViolation{Kind: kind, Path: norm, Sandbox: r.sandbox, Root: r.raw})
			}
			continue
		}
		if validateCandidateAgainstSandboxRoot(kind, norm, r) != nil {
			dst = append(dst, MCPSandboxViolation{Kind: kind, Path: norm, Sandbox: r.sandbox, Root: r.raw})
		}
	}
	return dst
}

func validateCandidateAgainstSandboxRoot(kind, normPath string, root effectiveSandboxRoot) error {
	in := pathwire.MCPSandboxExclusionInput{}
	if root.sandbox == "artifact_root" {
		in.ArtifactRoot = algebraic.Some(root.dir)
	} else {
		in.TransferRoot = algebraic.Some(root.dir)
	}
	if kind == "mcp_token_file" {
		in.TokenFilePath = normPath
	} else {
		in.VaultKeyFiles = []string{normPath}
	}
	return pathwire.ValidateMCPSandboxExclusion(in)
}

func StricterRiskThreshold(a, b string) string {
	if riskThresholdRank(a) <= riskThresholdRank(b) {
		return a
	}
	return b
}

func riskThresholdRank(v string) int {
	switch v {
	case "safe":
		return 0
	case "moderate":
		return 1
	case "dangerous":
		return 2
	default:
		return 3
	}
}
