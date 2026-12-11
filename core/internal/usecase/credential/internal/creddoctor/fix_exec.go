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

type TightenSpec struct {
	ScopedFS   ports.ScopedRootFS
	Tightener  ports.PermissionTightener
	HomeDir    algebraic.Option[pathalg.LocalDir]
	ConfigFile algebraic.Option[pathalg.LocalRootedDest]
	VaultDirs  []VaultDirSpec
	DryRun     bool
}

type PruneTarget struct {
	StoreName string
	Maint     ports.VaultMaintenancePort
}

func ExecutePermissionTighten(spec TightenSpec, rep *DoctorFixReport) {
	if spec.Tightener == nil {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, DoctorFixStatusSkipped, "permissions",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "permissions"), domi18n.BoundStr("subject", "tightener")), nil))
		return
	}
	anyTarget := false
	if homeDir, ok := spec.HomeDir.Get(); ok {
		anyTarget = true
		applyTightenOne(spec.ScopedFS, spec.Tightener, homeDir, algebraic.None[pathalg.LocalRootedDest](), homeDir.String(), spec.DryRun, rep)
		if cfgFile, hasCfg := spec.ConfigFile.Get(); hasCfg {
			applyTightenOne(spec.ScopedFS, spec.Tightener, homeDir, algebraic.Some(cfgFile), homeDir.String()+"/"+cfgFile.String(), spec.DryRun, rep)
		}
	}
	for _, vd := range spec.VaultDirs {
		anyTarget = true
		applyTightenOne(spec.ScopedFS, spec.Tightener, vd.Dir, algebraic.None[pathalg.LocalRootedDest](), vd.Dir.String(), spec.DryRun, rep)
		tightenVaultDirEntries(spec.ScopedFS, spec.Tightener, vd.Dir, spec.DryRun, rep)
	}
	if !anyTarget {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, DoctorFixStatusNoOp, "",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixTighten, domi18n.BoundStr("path", "none")), nil))
	}
}

func applyTightenOne(
	scopedFS ports.ScopedRootFS,
	tightener ports.PermissionTightener,
	rootDir pathalg.LocalDir,
	dest algebraic.Option[pathalg.LocalRootedDest],
	label string,
	dryRun bool,
	rep *DoctorFixReport,
) {
	msg := domi18n.NewMessage(domi18n.KeyUCCredDoctorFixTighten, domi18n.BoundStr("path", label))
	if dryRun {
		status := inspectDryRunPermissionStatus(scopedFS, rootDir, dest)
		if status == DoctorFixStatusSkipped {
			rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, DoctorFixStatusSkipped, label,
				domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "permissions"), domi18n.BoundStr("subject", label)), ports.ErrNotFound))
			return
		}
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassPermissions, status, label, msg, nil))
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

func inspectDryRunPermissionStatus(
	scopedFS ports.ScopedRootFS,
	rootDir pathalg.LocalDir,
	dest algebraic.Option[pathalg.LocalRootedDest],
) DoctorFixStatus {
	if scopedFS == nil {
		return DoctorFixStatusPlanned
	}
	if rel, ok := dest.Get(); ok {
		var info ports.LocalFileInfo
		err := scopedFS.WithRoot(rootDir, func(root ports.RootHandle) error {
			var stErr error
			info, stErr = root.Lstat(rel)
			return stErr
		})
		if errors.Is(err, ports.ErrNotFound) {
			return DoctorFixStatusSkipped
		}
		if err != nil {
			return DoctorFixStatusPlanned
		}
		if isOwnerOnlyPerm(info) {
			return DoctorFixStatusNoOp
		}
		return DoctorFixStatusPlanned
	}
	parentDir, baseDest, ok := rootDir.SplitParent()
	if !ok {
		return DoctorFixStatusPlanned
	}
	var info ports.LocalFileInfo
	err := scopedFS.WithRoot(parentDir, func(root ports.RootHandle) error {
		var stErr error
		info, stErr = root.Lstat(baseDest)
		return stErr
	})
	if err != nil {
		return DoctorFixStatusPlanned
	}
	if isOwnerOnlyPerm(info) {
		return DoctorFixStatusNoOp
	}
	return DoctorFixStatusPlanned
}

func isOwnerOnlyPerm(info ports.LocalFileInfo) bool {
	if !info.IsValid() || info.IsSymlink() {
		return false
	}
	if info.IsDir() {
		return info.Perm() == 0o700
	}
	if info.IsRegular() {
		return info.Perm() == 0o600
	}
	return false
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
		applyTightenOne(scopedFS, tightener, vaultDir, algebraic.Some(rel), vaultDir.String()+"/"+rel.String(), dryRun, rep)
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
