package assetfmt

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// SagaResultView 描述 VaultSagaFSM 终态结果（录入密码、绑定提权、机密轮换）的规范 JSON 输出视图。
type SagaResultView struct {
	OK                  bool                              `json:"ok"`
	Action              string                            `json:"action"`
	State               string                            `json:"state,omitzero"`
	NewRef              string                            `json:"new_ref,omitzero"`
	OldRef              string                            `json:"old_ref,omitzero"`
	Revision            algebraic.Option[engine.Revision] `json:"revision,omitzero"`
	OldDeleted          bool                              `json:"old_deleted,omitzero"`
	Compensated         bool                              `json:"compensated,omitzero"`
	UncertainDurability bool                              `json:"uncertain_durability,omitzero"`
	DoNotRetry          bool                              `json:"do_not_retry,omitzero"`
	Error               string                            `json:"error,omitzero"`
	ErrorCode           string                            `json:"error_code,omitzero"`
}

// RenderVaultStatus 输出 `vault status [--store <name>]` 状态摘要（含可选解锁模式 unlock_mode）。
func RenderVaultStatus(rt *clikit.Runtime, store string, st engine.VaultStatus, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, st, func(w io.Writer) {
		stores := strings.Join(st.KnownStores(), ",")
		modeSuffix := formatUnlockModeSuffix(st)
		if store != "" {
			writeScopedVaultStatus(loc, w, store, st, stores, modeSuffix)
			return
		}
		if st.Detail() != "" {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLIVaultStatusDetail,
				i18n.Str("state", st.State().String()),
				i18n.BoundStr("stores", stores),
				i18n.BoundStr("detail", st.Detail()),
			)+modeSuffix)
			return
		}
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIVaultStatus, i18n.Str("state", st.State().String()), i18n.BoundStr("stores", stores))+modeSuffix)
	})
}

func writeScopedVaultStatus(loc *i18n.Localizer, w io.Writer, store string, st engine.VaultStatus, stores, modeSuffix string) {
	if st.Detail() != "" {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultStoreStatusDetail,
			i18n.BoundStr("store", store),
			i18n.Str("state", st.State().String()),
			i18n.BoundStr("stores", stores),
			i18n.BoundStr("detail", st.Detail()),
		)+modeSuffix)
		return
	}
	_, _ = fmt.Fprintln(w, loc.T(
		i18n.KeyCLIVaultStoreStatus,
		i18n.BoundStr("store", store),
		i18n.Str("state", st.State().String()),
		i18n.BoundStr("stores", stores),
	)+modeSuffix)
}

func formatUnlockModeSuffix(st engine.VaultStatus) string {
	if mode, ok := st.UnlockMode().Get(); ok && mode.IsValid() {
		return " unlock_mode=" + mode.String()
	}
	return ""
}

// RenderVaultActionOK 输出 `vault init` / `vault unlock`（含可选 `--store`）成功结果。
func RenderVaultActionOK(rt *clikit.Runtime, sub, store string, jsonOut bool) int {
	type view struct {
		OK     bool   `json:"ok"`
		Action string `json:"action"`
		Store  string `json:"store,omitzero"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Action: "vault_" + sub, Store: store}, func(w io.Writer) {
		if store != "" {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIVaultActionStoreOK, i18n.Str("action", sub), i18n.BoundStr("store", store)))
			return
		}
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIVaultActionOK, i18n.Str("action", sub)))
	})
}

// RenderVaultLocked 输出 `vault lock`（含可选 `--store`）成功结果。
func RenderVaultLocked(rt *clikit.Runtime, store string, jsonOut bool) int {
	type view struct {
		OK     bool   `json:"ok"`
		Action string `json:"action"`
		Store  string `json:"store,omitzero"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Action: "vault_lock", Store: store}, func(w io.Writer) {
		if store != "" {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIVaultLockedStore, i18n.BoundStr("store", store)))
			return
		}
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIVaultLocked))
	})
}

// RenderVaultDoctor 输出 `vault doctor` 巡检报告（含多凭据库 StoreStatuses 逐库状态与双轨本地化发现），并在不健康时返回 ExitGeneral。
func RenderVaultDoctor(rt *clikit.Runtime, rep engine.CredentialDoctorRep, jsonOut bool) int {
	code := clikit.ExitOK
	if !rep.Healthy {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	if rt.WriteResult(jsonOut, rep, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultDoctorSummary,
			i18n.Bool("healthy", rep.Healthy),
			i18n.Int("refs", rep.ReferencedCount),
			i18n.Int("findings", len(rep.Findings)),
		))
		writeStoreStatuses(loc, w, rep.StoreStatuses)
		for _, f := range rep.Findings {
			writeVaultDoctorFinding(loc, w, f)
		}
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func writeStoreStatuses(loc *i18n.Localizer, w io.Writer, statuses map[string]engine.VaultStatus) {
	for _, name := range slices.Sorted(maps.Keys(statuses)) {
		st := statuses[name]
		modeSuffix := formatUnlockModeSuffix(st)
		if detail := strings.TrimSpace(st.Detail()); detail != "" {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLIDoctorStoreLineDetail,
				i18n.BoundStr("store", name),
				i18n.Str("state", st.State().String()),
				i18n.BoundStr("detail", security.SanitizePromptText(detail)),
			)+modeSuffix)
			continue
		}
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIDoctorStoreLine,
			i18n.BoundStr("store", name),
			i18n.Str("state", st.State().String()),
		)+modeSuffix)
	}
}

func writeVaultDoctorFinding(loc *i18n.Localizer, w io.Writer, f engine.DoctorFinding) {
	msgText := security.SanitizePromptText(f.Message)
	if msg, ok := f.Localized.Get(); ok && msg.IsValid() {
		head := loc.Render(msg)
		if f.Cause != nil {
			if tail := loc.RenderError(f.Cause); tail != "" {
				head = loc.T(domi18n.KeyCommonErrorJoin, i18n.BoundStr("head", head), i18n.BoundStr("tail", tail))
			}
		}
		msgText = security.SanitizePromptText(head)
	}
	if f.Subject != "" {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIDoctorFindingLineSubj,
			i18n.BoundStr("severity", vaultDoctorSeverityLabel(loc, f.Severity)),
			i18n.BoundStr("code", f.Code),
			i18n.BoundStr("subject", f.Subject),
			i18n.BoundStr("message", msgText),
		))
		return
	}
	_, _ = fmt.Fprintln(w, loc.T(
		i18n.KeyCLIDoctorFindingLine,
		i18n.BoundStr("severity", vaultDoctorSeverityLabel(loc, f.Severity)),
		i18n.BoundStr("code", f.Code),
		i18n.BoundStr("message", msgText),
	))
}

func vaultDoctorSeverityLabel(loc *i18n.Localizer, sev engine.DoctorSeverity) string {
	switch sev {
	case engine.DoctorSeverityInfo:
		return loc.T(i18n.KeyCLIDoctorSevInfo)
	case engine.DoctorSeverityWarn:
		return loc.T(i18n.KeyCLIDoctorSevWarn)
	case engine.DoctorSeverityError:
		return loc.T(i18n.KeyCLIDoctorSevError)
	default:
		return sev.String()
	}
}

// RenderVaultRefs 输出 `vault refs` 凭据反向引用清单。
func RenderVaultRefs(rt *clikit.Runtime, ref secret.Ref, refs []inventory.SecretReference, jsonOut bool) int {
	type view struct {
		OK         bool                        `json:"ok"`
		Ref        secret.Ref                  `json:"ref"`
		References []inventory.SecretReference `json:"references"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Ref: ref, References: refs}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIVaultRefsSummary, i18n.BoundStr("ref", ref.String()), i18n.Int("count", len(refs))))
		for _, r := range refs {
			_, _ = fmt.Fprintf(w, "  %s owner=%s\n", r.Location, r.OwnerID)
		}
	})
}

// RenderVaultDeleted 输出 `vault delete` 删除确认结果。
func RenderVaultDeleted(rt *clikit.Runtime, ref secret.Ref, jsonOut bool) int {
	type view struct {
		OK      bool       `json:"ok"`
		Deleted secret.Ref `json:"deleted"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Deleted: ref}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIVaultDeleted, i18n.BoundStr("ref", ref.String())))
	})
}

// RenderVaultGC 输出 `vault gc` 孤儿凭据回收结果。
func RenderVaultGC(rt *clikit.Runtime, res engine.GCUnreferencedResult, jsonOut bool) int {
	type view struct {
		OK       bool                    `json:"ok"`
		Deleted  []secret.Ref            `json:"deleted,omitzero"`
		Retained []engine.RetainedSecret `json:"retained,omitzero"`
		Missing  []secret.Ref            `json:"missing,omitzero"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Deleted: res.Deleted, Retained: res.Retained, Missing: res.Missing}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultGCComplete,
			i18n.Int("deleted", len(res.Deleted)),
			i18n.Int("retained", len(res.Retained)),
			i18n.Int("missing", len(res.Missing)),
		))
	})
}

// RenderVaultEnrolled 输出 `vault enroll-key` 加密私钥注册结果。
func RenderVaultEnrolled(rt *clikit.Runtime, res engine.EnrollEncryptedPrivateKeyResult, jsonOut bool) int {
	type view struct {
		OK            bool                     `json:"ok"`
		IdentityID    inventory.IdentityID     `json:"identity_id"`
		Fingerprint   inventory.KeyFingerprint `json:"fingerprint"`
		PassphraseRef secret.Ref               `json:"passphrase_ref"`
		Revision      engine.Revision          `json:"revision"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{
		OK: true, IdentityID: res.Identity().ID(), Fingerprint: res.Fingerprint(),
		PassphraseRef: res.PassphraseRef(), Revision: res.Revision(),
	}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultEnrolled,
			i18n.BoundStr("identity", res.Identity().ID().String()),
			i18n.BoundStr("fingerprint", res.Fingerprint().String()),
			i18n.BoundStr("ref", res.PassphraseRef().String()),
			i18n.BoundStr("revision", res.Revision().String()),
		))
	})
}

// RenderSagaResult 渲染 VaultSagaFSM 终态结果；对回滚、不确定持久性（Applied && !Durable）与未知结果严格失败关闭并提示禁重试。
func RenderSagaResult(rt *clikit.Runtime, action string, res engine.SagaResult, runErr error, jsonOut bool) int {
	uncertainDur := res.IsUncertainDurability() || errors.Is(runErr, engine.ErrUncertainDurability)
	uncertainFail := res.IsFailedUncertain() || errors.Is(runErr, engine.ErrOutcomeUnknown)
	if runErr != nil && !res.IsValid() && !uncertainDur && !uncertainFail {
		return rt.Fail(clikit.ExitGeneral, jsonOut, runErr)
	}
	completed := !res.IsValid() || res.StateKind() == fsm.VaultSagaKindCompleted
	ok := runErr == nil && completed && !uncertainDur && !uncertainFail
	code := clikit.ExitOK
	if !ok {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	v := buildSagaResultView(loc, action, res, runErr, ok, uncertainDur, uncertainFail)
	if rt.WriteResult(jsonOut, v, func(w io.Writer) {
		writeSagaResultText(rt, loc, w, v, runErr)
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func buildSagaResultView(loc *i18n.Localizer, action string, res engine.SagaResult, runErr error, ok, uncertainDur, uncertainFail bool) SagaResultView {
	v := SagaResultView{
		OK:                  ok,
		Action:              action,
		Revision:            res.Revision(),
		OldDeleted:          res.OldDeleted(),
		Compensated:         res.Compensated(),
		UncertainDurability: uncertainDur,
		DoNotRetry:          uncertainDur || uncertainFail,
	}
	if res.IsValid() {
		v.State = res.StateKind().String()
	}
	if res.NewRef().IsValid() {
		v.NewRef = res.NewRef().String()
	}
	if oldRef, hasOld := res.OldRef().Get(); hasOld && oldRef.IsValid() {
		v.OldRef = oldRef.String()
	}
	if runErr != nil {
		v.Error = loc.RenderError(runErr)
		v.ErrorCode = clikit.ClassifyErrorCode(runErr)
	}
	return v
}

func writeSagaResultText(rt *clikit.Runtime, loc *i18n.Localizer, w io.Writer, v SagaResultView, runErr error) {
	_, _ = fmt.Fprintln(w, loc.T(
		i18n.KeyCLIVaultSagaResult,
		i18n.Str("action", v.Action),
		i18n.Str("state", v.State),
		i18n.BoundStr("new_ref", v.NewRef),
		i18n.Bool("old_deleted", v.OldDeleted),
		i18n.Bool("compensated", v.Compensated),
	))
	if v.DoNotRetry {
		rt.WriteErr(loc.T(i18n.KeyCLIVaultSagaUncertain, i18n.Str("action", v.Action)))
	}
	if runErr != nil {
		rt.WriteErr(loc.RenderError(runErr))
	}
}
