package creddoctor

import (
	"context"
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// TightenSpec 封装第 1 类白名单权限收敛所需的沙箱文件系统、权限收敛端口与受管路径。
type TightenSpec struct {
	ScopedFS   ports.ScopedRootFS
	Tightener  ports.PermissionTightener
	HomeDir    algebraic.Option[pathalg.LocalDir]
	ConfigFile algebraic.Option[pathalg.LocalRootedDest]
	VaultDirs  []VaultDirSpec
	DryRun     bool
}

// PruneTarget 封装第 3 类白名单孤儿清理的单个目标凭据存储维护端口。
type PruneTarget struct {
	StoreName string
	Maint     ports.VaultMaintenancePort
}

// ExecutePermissionTighten 执行第 1 类白名单：收敛 ~/.xops、config.yaml 与离线凭据库目录/文件的仅所有者权限。
// DryRun 模式下严格零写副作用（绝不调用 TightenOwnerOnly），枚举目录时严禁跟随符号链接。
func ExecutePermissionTighten(spec TightenSpec, rep *DoctorFixReport) {
	if spec.Tightener == nil {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, DoctorFixStatusSkipped, "permissions",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "permissions"), domi18n.BoundStr("subject", "tightener")), nil))
		return
	}
	anyTarget := false
	if homeDir, ok := spec.HomeDir.Get(); ok {
		anyTarget = true
		applyTightenOne(spec.Tightener, homeDir, algebraic.None[pathalg.LocalRootedDest](), homeDir.String(), spec.DryRun, rep)
		if cfgFile, hasCfg := spec.ConfigFile.Get(); hasCfg {
			applyTightenOne(spec.Tightener, homeDir, algebraic.Some(cfgFile), homeDir.String()+"/"+cfgFile.String(), spec.DryRun, rep)
		}
	}
	for _, vd := range spec.VaultDirs {
		anyTarget = true
		applyTightenOne(spec.Tightener, vd.Dir, algebraic.None[pathalg.LocalRootedDest](), vd.Dir.String(), spec.DryRun, rep)
		tightenVaultDirEntries(spec.ScopedFS, spec.Tightener, vd.Dir, spec.DryRun, rep)
	}
	if !anyTarget {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, DoctorFixStatusNoOp, "permissions",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixTighten, domi18n.BoundStr("path", "none")), nil))
	}
}

func applyTightenOne(
	tightener ports.PermissionTightener,
	rootDir pathalg.LocalDir,
	dest algebraic.Option[pathalg.LocalRootedDest],
	label string,
	dryRun bool,
	rep *DoctorFixReport,
) {
	msg := domi18n.NewMessage(domi18n.KeyUCCredDoctorFixTighten, domi18n.BoundStr("path", label))
	if dryRun {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, DoctorFixStatusPlanned, label, msg, nil))
		return
	}
	err := tightener.TightenOwnerOnly(rootDir, dest)
	switch {
	case err == nil:
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, DoctorFixStatusApplied, label, msg, nil))
	case errors.Is(err, ports.ErrNotFound):
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, DoctorFixStatusSkipped, label,
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "permissions"), domi18n.BoundStr("subject", label)), err))
	default:
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, DoctorFixStatusFailed, label,
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFailed, domi18n.Str("kind", "permissions"), domi18n.BoundStr("subject", label)), err))
	}
}

func tightenVaultDirEntries(
	scopedFS ports.ScopedRootFS,
	tightener ports.PermissionTightener,
	vaultDir pathalg.LocalDir,
	dryRun bool,
	rep *DoctorFixReport,
) {
	if scopedFS == nil {
		return
	}
	var targets []pathalg.LocalRootedDest
	_ = scopedFS.WithRoot(vaultDir, func(root ports.RootHandle) error {
		targets = collectSafeVaultEntries(root, algebraic.None[pathalg.LocalRootedDest](), "", 0)
		return nil
	})
	for _, rel := range targets {
		applyTightenOne(tightener, vaultDir, algebraic.Some(rel), vaultDir.String()+"/"+rel.String(), dryRun, rep)
	}
}

func collectSafeVaultEntries(
	//xops:borrowed
	root ports.RootHandle,
	sub algebraic.Option[pathalg.LocalRootedDest],
	prefix string,
	depth int,
) []pathalg.LocalRootedDest {
	if depth > 2 {
		return nil
	}
	entries, err := root.ReadDir(sub)
	if err != nil {
		return nil
	}
	var out []pathalg.LocalRootedDest
	for _, e := range entries {
		if e.IsSymlink() {
			continue
		}
		relPath := e.Name()
		if prefix != "" {
			relPath = prefix + "/" + relPath
		}
		dest, pErr := pathalg.ParseLocalRootedDest(relPath)
		if pErr != nil {
			continue
		}
		info, lErr := root.Lstat(dest)
		if lErr != nil || info.IsSymlink() {
			continue
		}
		out = append(out, dest)
		if info.IsDir() {
			out = append(out, collectSafeVaultEntries(root, algebraic.Some(dest), relPath, depth+1)...)
		}
	}
	return out
}

// ExecuteAuditReconcile 执行第 2 类白名单：经显式注入的 AuditReconcile 回调对账死亡进程审计旁路锁。
func ExecuteAuditReconcile(
	ctx context.Context,
	reconcileFn func(ctx context.Context) (ports.CrashReconcileReport, error),
	runDirLabel string,
	dryRun bool,
	rep *DoctorFixReport,
) {
	subject := runDirLabel
	if subject == "" {
		subject = "audit_run_dir"
	}
	msg := domi18n.NewMessage(domi18n.KeyUCCredDoctorFixReconcile)
	if reconcileFn == nil {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassAuditReconcile, DoctorFixStatusSkipped, subject,
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "audit_reconcile"), domi18n.BoundStr("subject", subject)), nil))
		return
	}
	if dryRun {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassAuditReconcile, DoctorFixStatusPlanned, subject, msg, nil))
		return
	}
	cr, err := reconcileFn(ctx)
	if err != nil {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassAuditReconcile, DoctorFixStatusFailed, subject,
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFailed, domi18n.Str("kind", "audit_reconcile"), domi18n.BoundStr("subject", subject)), err))
		return
	}
	rep.ReconcileReport = algebraic.Some(cr)
	status := DoctorFixStatusNoOp
	if cr.DeadLocksClaimed() > 0 || len(cr.AbortedOperations()) > 0 {
		status = DoctorFixStatusApplied
	}
	rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassAuditReconcile, status, subject, msg, nil))
}

// ExecuteVaultPrune 执行第 3 类白名单：调用各受管 VaultMaintenancePort.Prune 清理孤儿暂存与残余目录（严禁删活跃 .lock）。
func ExecuteVaultPrune(ctx context.Context, targets []PruneTarget, dryRun bool, rep *DoctorFixReport) {
	if len(targets) == 0 {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassVaultPrune, DoctorFixStatusSkipped, "vault",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "vault_prune"), domi18n.BoundStr("subject", "vault")), nil))
		return
	}
	pruneReq, err := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: dryRun})
	if err != nil {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassVaultPrune, DoctorFixStatusFailed, "vault",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFailed, domi18n.Str("kind", "vault_prune"), domi18n.BoundStr("subject", "vault")), err))
		return
	}
	for _, tgt := range targets {
		label := tgt.StoreName
		if label == "" {
			label = "default"
		}
		pruneOneVaultTarget(ctx, label, tgt.Maint, pruneReq, dryRun, rep)
	}
}

func pruneOneVaultTarget(
	ctx context.Context,
	label string,
	maint ports.VaultMaintenancePort,
	req ports.VaultPruneRequest,
	dryRun bool,
	rep *DoctorFixReport,
) {
	pRep, err := maint.Prune(ctx, req)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) || errors.Is(err, ports.ErrUnsupported) {
			rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassVaultPrune, DoctorFixStatusSkipped, label,
				domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "vault_prune"), domi18n.BoundStr("subject", label)), err))
			return
		}
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassVaultPrune, DoctorFixStatusFailed, label,
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFailed, domi18n.Str("kind", "vault_prune"), domi18n.BoundStr("subject", label)), err))
		return
	}
	if rep.PruneReports == nil {
		rep.PruneReports = make(map[string]ports.VaultPruneReport)
	}
	rep.PruneReports[label] = pRep
	status := DoctorFixStatusNoOp
	if pRep.RemovedTempFiles() > 0 || pRep.RemovedReencryptDirs() > 0 {
		if dryRun {
			status = DoctorFixStatusPlanned
		} else {
			status = DoctorFixStatusApplied
		}
	}
	rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassVaultPrune, status, label,
		domi18n.NewMessage(domi18n.KeyUCCredDoctorFixPrune, domi18n.BoundStr("store", label)), nil))
}

// PlanKeyFingerprintBackfills 执行第 4 类白名单只读预检：扫描资产图全部加密私钥身份（及显式回填目标），
// 经 KeySignerPort.InspectPrivateKeyFingerprint 补算已解锁加密私钥的 INV-F1 公钥指纹并返回待单次 CAS 提交的新身份切片。
func PlanKeyFingerprintBackfills(
	ctx context.Context,
	g inventory.Graph,
	keySigner ports.KeySignerPort,
	explicitTargets map[inventory.IdentityID]secret.Ref,
	rep *DoctorFixReport,
) ([]inventory.Identity, []inventory.IdentityID) {
	idents := g.Identities()
	var updatedIDs []inventory.IdentityID
	for i, ident := range idents {
		explicitRef, hasExplicit := explicitTargets[ident.ID()]
		nextAuth, changed, err := planAuthFingerprintBackfill(ctx, ident.ID().String(), ident.Auth(), keySigner, explicitRef, hasExplicit, rep)
		if err != nil {
			rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassKeyFingerprint, DoctorFixStatusFailed, ident.ID().String(),
				domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFailed, domi18n.Str("kind", "key_fingerprint"), domi18n.BoundStr("subject", ident.ID().String())), err))
			continue
		}
		if !changed {
			continue
		}
		rebuilt, rErr := inventory.NewIdentity(inventory.IdentitySpec{
			ID:          ident.ID(),
			User:        ident.User(),
			Auth:        nextAuth,
			Description: ident.Description(),
			Tags:        ident.Tags(),
			SyncSource:  ident.SyncSource(),
		})
		if rErr != nil {
			rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassKeyFingerprint, DoctorFixStatusFailed, ident.ID().String(),
				domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFailed, domi18n.Str("kind", "key_fingerprint"), domi18n.BoundStr("subject", ident.ID().String())), rErr))
			continue
		}
		idents[i] = rebuilt
		updatedIDs = append(updatedIDs, ident.ID())
	}
	return idents, updatedIDs
}

func planAuthFingerprintBackfill(
	ctx context.Context,
	ownerID string,
	auth inventory.AuthMethod,
	keySigner ports.KeySignerPort,
	explicitRef secret.Ref,
	hasExplicit bool,
	rep *DoctorFixReport,
) (inventory.AuthMethod, bool, error) {
	switch v := auth.(type) {
	case *inventory.AuthPrivateKey:
		return planPrivateKeyBackfill(ctx, ownerID, v, keySigner, explicitRef, hasExplicit, rep)
	case *inventory.AuthComposite:
		methods := v.Methods()
		anyChanged := false
		for i, sub := range methods {
			nextSub, ch, err := planAuthFingerprintBackfill(ctx, ownerID, sub, keySigner, explicitRef, hasExplicit, rep)
			if err != nil {
				return nil, false, err
			}
			if ch {
				methods[i] = nextSub
				anyChanged = true
			}
		}
		if !anyChanged {
			return v, false, nil
		}
		ne, err := algebraic.NonEmptyFromSlice(methods)
		if err != nil {
			return nil, false, err
		}
		comp, err := inventory.NewAuthComposite(ne)
		return comp, err == nil, err
	case *inventory.AuthPassword, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		return auth, false, nil
	default:
		return nil, false, inventory.ErrInvalidAuthMethod
	}
}

func planPrivateKeyBackfill(
	ctx context.Context,
	ownerID string,
	pk *inventory.AuthPrivateKey,
	keySigner ports.KeySignerPort,
	explicitRef secret.Ref,
	hasExplicit bool,
	rep *DoctorFixReport,
) (*inventory.AuthPrivateKey, bool, error) {
	pb, hasPB := pk.Passphrase().Get()
	if !hasPB && !hasExplicit {
		return pk, false, nil
	}
	passRef := explicitRef
	if hasPB {
		passRef = pb.PassphraseRef()
	}
	fps, locked, inspectErr := inspectPrivateKeySet(ctx, pk.KeyPaths().Slice(), passRef, keySigner)
	if locked {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassKeyFingerprint, DoctorFixStatusSkipped, ownerID,
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "key_fingerprint"), domi18n.BoundStr("subject", ownerID)), ports.ErrVaultLocked))
		return pk, false, nil
	}
	if len(fps) == 0 {
		if inspectErr != nil {
			return nil, false, inspectErr
		}
		return pk, false, nil
	}
	if hasPB && slices.ContainsFunc(fps, pb.KeyFingerprint().Equal) {
		return pk, false, nil
	}
	if len(fps) > 1 {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassKeyFingerprint, DoctorFixStatusSkipped, ownerID,
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixAmbiguousKey, domi18n.BoundStr("identity", ownerID)), nil))
		return pk, false, nil
	}
	binding, err := inventory.NewKeyPassphraseBinding(passRef, fps[0])
	if err != nil {
		return nil, false, err
	}
	rebuilt, err := inventory.NewAuthPrivateKey(pk.KeyPaths(), algebraic.Some(binding), pk.CertPaths())
	return rebuilt, err == nil, err
}

func inspectPrivateKeySet(
	ctx context.Context,
	paths []inventory.KeyPathSpec,
	passRef secret.Ref,
	keySigner ports.KeySignerPort,
) (distinct []inventory.KeyFingerprint, locked bool, firstErr error) {
	for _, kp := range paths {
		fp, err := keySigner.InspectPrivateKeyFingerprint(ctx, kp, algebraic.Some(passRef))
		if err != nil {
			if errors.Is(err, ports.ErrVaultLocked) {
				locked = true
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if fp.IsValid() && !slices.ContainsFunc(distinct, fp.Equal) {
			distinct = append(distinct, fp)
		}
	}
	return distinct, locked, firstErr
}
