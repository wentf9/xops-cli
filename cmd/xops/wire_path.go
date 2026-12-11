package main

import (
	"errors"
	"path"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func resolveAuditLocation(
	stateDir, homeDir pathalg.LocalDir,
	pol *store.PolicyConfigDTO,
) (pathalg.LocalDir, algebraic.Option[pathalg.LocalRootedDest], error) {
	if pol == nil || pol.Guardrail == nil || strings.TrimSpace(pol.Guardrail.AuditLog) == "" {
		return stateDir, algebraic.None[pathalg.LocalRootedDest](), nil
	}
	raw := pathwire.ExpandTildePrefix(strings.TrimSpace(pol.Guardrail.AuditLog), homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(raw); err == nil {
		return stateDir, algebraic.Some(rel), nil
	}
	if relUnderState, inside := stripAuditStatePrefix(raw, stateDir); inside {
		relDest, err := pathalg.ParseLocalRootedDest(relUnderState)
		if err != nil {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.Wrap(
				err,
				i18n.KeyCmdInvalidDirPath,
				i18n.Str("target", "policy.guardrail.audit_log"),
				i18n.BoundStr("path", raw),
			)
		}
		return stateDir, algebraic.Some(relDest), nil
	}
	rootDir, fileDest, err := pathwire.SplitAbsoluteFilePath(raw)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), wrapAuditSplitErr(err, raw)
	}
	if rootDir.Equal(homeDir) {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.E(i18n.KeyCmdAuditLogInHomeDir, i18n.BoundStr("path", pol.Guardrail.AuditLog))
	}
	return rootDir, algebraic.Some(fileDest), nil
}

func wrapAuditSplitErr(err error, raw string) error {
	switch {
	case errors.Is(err, pathalg.ErrInvalidLocalDir):
		return i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetAuditLogDir)), i18n.BoundStr("path", raw))
	case errors.Is(err, pathalg.ErrInvalidLocalDest), errors.Is(err, pathalg.ErrInvalidComponent):
		return i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetAuditLogFile)), i18n.BoundStr("path", raw))
	default:
		return i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", "policy.guardrail.audit_log"), i18n.BoundStr("path", raw))
	}
}

func stripAuditStatePrefix(raw string, stateDir pathalg.LocalDir) (string, bool) {
	normRaw := path.Clean(strings.ReplaceAll(raw, `\`, "/"))
	normState := strings.TrimRight(path.Clean(strings.ReplaceAll(stateDir.String(), `\`, "/")), "/")
	if normState == "" {
		return "", false
	}
	cmpRaw, cmpState := foldWindowsDrivePrefix(normRaw), foldWindowsDrivePrefix(normState)
	if !strings.HasPrefix(cmpRaw, cmpState+"/") {
		return "", false
	}
	rel := normRaw[len(normState)+1:]
	if rel == "" {
		return "", false
	}
	return rel, true
}

func foldWindowsDrivePrefix(p string) string {
	if len(p) >= 2 && p[1] == ':' && p[0] >= 'A' && p[0] <= 'Z' {
		return strings.ToLower(p[:1]) + p[1:]
	}
	return p
}

func resolveLocalDirPath(raw string, stateDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	if stateDir.IsValid() && stateDir.IsAbs() {
		return pathwire.ResolveDirUnderBase(raw, "", stateDir, homeDir)
	}
	expanded := pathwire.ExpandTildePrefix(strings.TrimSpace(raw), homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(expanded); err == nil {
		return pathwire.JoinRootedDestDir(stateDir, rel)
	}
	return pathalg.ParseLocalDir(expanded)
}
