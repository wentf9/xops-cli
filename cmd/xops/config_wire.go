package main

import (
	"github.com/wentf9/xops-cli/cmd/xops/internal/cmdwire"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/host/store"
)

type runtimeMode = cmdwire.RuntimeMode

const (
	runtimeModeCLI = cmdwire.RuntimeModeCLI
	runtimeModeMCP = cmdwire.RuntimeModeMCP
)

type resolvedPolicyConfig = cmdwire.ResolvedPolicyConfig

func resolveDocumentConfig(
	doc store.ConfigDocument,
	cliOverride engine.PolicyProfile,
	mode runtimeMode,
	stateDir, homeDir pathalg.LocalDir,
) (resolvedPolicyConfig, error) {
	return cmdwire.ResolveDocumentConfig(doc, cliOverride, mode, stateDir, homeDir)
}

func resolveAuditLocation(
	stateDir, homeDir pathalg.LocalDir,
	pol *store.PolicyConfigDTO,
) (pathalg.LocalDir, algebraic.Option[pathalg.LocalRootedDest], error) {
	return cmdwire.ResolveAuditLocation(stateDir, homeDir, pol)
}

func splitAbsoluteAuditLocation(raw string) (pathalg.LocalDir, algebraic.Option[pathalg.LocalRootedDest], error) {
	return cmdwire.SplitAbsoluteAuditLocation(raw)
}

func expandTildePrefix(raw string, homeDir pathalg.LocalDir) string {
	return cmdwire.ExpandTildePrefix(raw, homeDir)
}

func joinLocalDirDestString(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	return cmdwire.JoinLocalDirDestString(dir, dest)
}
