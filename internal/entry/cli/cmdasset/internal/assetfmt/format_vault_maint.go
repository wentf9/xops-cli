package assetfmt

import (
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RenderVaultInspect 输出 `creds inspect` 只读离线凭据库元数据与完整性体检报告。
func RenderVaultInspect(rt *clikit.Runtime, store string, rep engine.VaultInspectReport, jsonOut bool) int {
	type view struct {
		OK     bool                      `json:"ok"`
		Action string                    `json:"action"`
		Store  string                    `json:"store,omitzero"`
		Report engine.VaultInspectReport `json:"report"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Action: "vault_inspect", Store: store, Report: rep}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultInspectSummary,
			i18n.Uint64("version", uint64(rep.FormatVersion())),
			i18n.Str("mode", rep.UnlockMode().String()),
			i18n.Uint64("generation", rep.Generation()),
			i18n.Uint64("items", rep.ItemCount()),
			i18n.Uint64("corrupt", rep.CorruptItems()),
			i18n.Uint64("orphans", rep.OrphanTempFiles()),
			i18n.Uint64("stale_dirs", rep.StaleReencryptDirs()),
		))
		if rep.KDF() != "" || rep.KDFIsolation() != "" {
			iso := rep.KDFIsolation()
			if iso == "" {
				iso = "in_process"
			}
			kdfName := rep.KDF()
			if kdfName == "" {
				kdfName = "-"
			}
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLIVaultInspectKDF,
				i18n.Str("kdf", kdfName),
				i18n.Uint64("time", uint64(rep.KDFTime())),
				i18n.Uint64("memory", uint64(rep.KDFMemoryKiB())),
				i18n.Uint64("threads", uint64(rep.KDFThreads())),
				i18n.Str("isolation", iso),
			))
		}
	})
}

// RenderVaultRewrap 输出 `creds rewrap` 包装密钥重写与配置同步结果。
func RenderVaultRewrap(rt *clikit.Runtime, res engine.VaultRewrapCallResult, jsonOut bool) int {
	type view struct {
		OK           bool                     `json:"ok"`
		Action       string                   `json:"action"`
		Store        string                   `json:"store,omitzero"`
		ConfigSynced bool                     `json:"config_synced"`
		Report       engine.VaultRewrapReport `json:"report"`
	}
	loc := rt.Loc()
	rep := res.Report
	return rt.WriteResult(jsonOut, view{
		OK: true, Action: "vault_rewrap", Store: res.Store, ConfigSynced: res.ConfigSynced, Report: rep,
	}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultRewrapOK,
			i18n.Str("from", rep.PreviousUnlockMode().String()),
			i18n.Str("to", rep.UnlockMode().String()),
			i18n.Uint64("generation", rep.Generation()),
			i18n.Bool("config_synced", res.ConfigSynced),
		))
	})
}

// RenderVaultReencrypt 输出 `creds reencrypt` 全量 DEK 轮换结果。
func RenderVaultReencrypt(rt *clikit.Runtime, store string, rep engine.VaultReencryptReport, jsonOut bool) int {
	type view struct {
		OK     bool                        `json:"ok"`
		Action string                      `json:"action"`
		Store  string                      `json:"store,omitzero"`
		Report engine.VaultReencryptReport `json:"report"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Action: "vault_reencrypt", Store: store, Report: rep}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultReencryptOK,
			i18n.Uint64("from", rep.PreviousGeneration()),
			i18n.Uint64("to", rep.NewGeneration()),
			i18n.Uint64("items", rep.ReencryptedItems()),
			i18n.Bool("dry_run", rep.DryRun()),
		))
	})
}

// RenderVaultClone 输出 `creds clone` 快照克隆结果。
func RenderVaultClone(rt *clikit.Runtime, store string, rep engine.VaultCloneReport, jsonOut bool) int {
	type view struct {
		OK     bool                    `json:"ok"`
		Action string                  `json:"action"`
		Store  string                  `json:"store,omitzero"`
		Report engine.VaultCloneReport `json:"report"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Action: "vault_clone", Store: store, Report: rep}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultCloneOK,
			i18n.BoundStr("dest", rep.DestDir().String()),
			i18n.Uint64("generation", rep.Generation()),
			i18n.Uint64("items", rep.CopiedItems()),
			i18n.Uint64("verified", rep.VerifiedFiles()),
		))
	})
}

// RenderVaultRestore 输出 `creds restore` 备份恢复结果。
func RenderVaultRestore(rt *clikit.Runtime, store string, rep engine.VaultRestoreReport, jsonOut bool) int {
	type view struct {
		OK     bool                      `json:"ok"`
		Action string                    `json:"action"`
		Store  string                    `json:"store,omitzero"`
		Report engine.VaultRestoreReport `json:"report"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Action: "vault_restore", Store: store, Report: rep}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultRestoreOK,
			i18n.BoundStr("src", rep.SourceDir().String()),
			i18n.Uint64("generation", rep.Generation()),
			i18n.Uint64("items", rep.RestoredItems()),
			i18n.Uint64("verified", rep.VerifiedFiles()),
		))
	})
}

// RenderVaultPrune 输出 `creds prune` 孤儿暂存清理结果。
func RenderVaultPrune(rt *clikit.Runtime, store string, rep engine.VaultPruneReport, jsonOut bool) int {
	type view struct {
		OK     bool                    `json:"ok"`
		Action string                  `json:"action"`
		Store  string                  `json:"store,omitzero"`
		Report engine.VaultPruneReport `json:"report"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Action: "vault_prune", Store: store, Report: rep}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultPruneOK,
			i18n.Bool("dry_run", rep.DryRun()),
			i18n.Uint64("temp_files", rep.RemovedTempFiles()),
			i18n.Uint64("reencrypt_dirs", rep.RemovedReencryptDirs()),
			i18n.Uint64("active_locks", rep.SkippedActiveLocks()),
			i18n.Uint64("bytes", rep.ReclaimedBytes()),
		))
	})
}

// RenderEnrollTOTP 输出 `creds enroll-totp` 原子入库与 RuleTOTP 挂载结果。
func RenderEnrollTOTP(rt *clikit.Runtime, res engine.EnrollTOTPResult, jsonOut bool) int {
	type view struct {
		OK            bool                              `json:"ok"`
		Action        string                            `json:"action"`
		IdentityID    string                            `json:"identity_id"`
		SecretRef     string                            `json:"secret_ref"`
		RuleName      string                            `json:"rule_name,omitzero"`
		PromptPattern string                            `json:"prompt_pattern,omitzero"`
		Revision      algebraic.Option[engine.Revision] `json:"revision,omitzero"`
	}
	ruleName, pattern := "", ""
	if r := res.Rule(); r != nil {
		ruleName = r.Name()
		pattern = r.PromptPattern()
	}
	var revOpt algebraic.Option[engine.Revision]
	revStr := ""
	if rev := res.Revision(); rev.IsValid() {
		revOpt = algebraic.Some(rev)
		revStr = rev.String()
	}
	v := view{
		OK:            true,
		Action:        "enroll_totp",
		IdentityID:    res.Identity().ID().String(),
		SecretRef:     res.SecretRef().String(),
		RuleName:      ruleName,
		PromptPattern: pattern,
		Revision:      revOpt,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultEnrollTOTPOK,
			i18n.BoundStr("identity", v.IdentityID),
			i18n.BoundStr("ref", v.SecretRef),
			i18n.BoundStr("rev", revStr),
		))
	})
}

// RenderEnrollChallenge 输出 `creds enroll-challenge` 单次 CAS 质询规则挂载结果。
func RenderEnrollChallenge(rt *clikit.Runtime, res engine.EnrollChallengeResult, jsonOut bool) int {
	type view struct {
		OK            bool                              `json:"ok"`
		Action        string                            `json:"action"`
		IdentityID    string                            `json:"identity_id"`
		RuleKind      string                            `json:"rule_kind"`
		RuleName      string                            `json:"rule_name,omitzero"`
		PromptPattern string                            `json:"prompt_pattern,omitzero"`
		Revision      algebraic.Option[engine.Revision] `json:"revision,omitzero"`
	}
	ruleKind, ruleName, pattern := "", "", ""
	if r := res.Rule(); r != nil {
		ruleKind = r.Kind().String()
		ruleName = r.Name()
		pattern = r.PromptPattern()
	}
	var revOpt algebraic.Option[engine.Revision]
	revStr := ""
	if rev := res.Mutation().Revision(); rev.IsValid() {
		revOpt = algebraic.Some(rev)
		revStr = rev.String()
	}
	v := view{
		OK:            true,
		Action:        "enroll_challenge",
		IdentityID:    res.Identity().ID().String(),
		RuleKind:      ruleKind,
		RuleName:      ruleName,
		PromptPattern: pattern,
		Revision:      revOpt,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultEnrollChallengeOK,
			i18n.BoundStr("identity", v.IdentityID),
			i18n.Str("kind", v.RuleKind),
			i18n.BoundStr("rev", revStr),
		))
	})
}
