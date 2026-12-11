package ports_test

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestPrivilegeStreamModeCodec(t *testing.T) {
	var zeroMode ports.PrivilegeStreamMode
	if zeroMode.IsValid() || !zeroMode.IsZero() || zeroMode.String() != "invalid" {
		t.Fatalf("零值 PrivilegeStreamMode 非法: %v", zeroMode)
	}
	if _, err := zeroMode.MarshalText(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 MarshalText = %v", err)
	}
	for _, raw := range []string{"interactive_shell", "sftp_server", "command"} {
		m, err := ports.ParsePrivilegeStreamMode(raw)
		if err != nil || !m.IsValid() || m.String() != raw {
			t.Fatalf("ParsePrivilegeStreamMode(%q) = (%v, %v)", raw, m, err)
		}
		b, err := m.MarshalText()
		if err != nil || string(b) != raw {
			t.Fatalf("MarshalText(%v) = (%q, %v)", m, b, err)
		}
		var dec ports.PrivilegeStreamMode
		if err := dec.UnmarshalText(b); err != nil || dec != m {
			t.Fatalf("UnmarshalText(%q) = (%v, %v)", b, dec, err)
		}
	}
}

func TestPrivilegePromptModeCodecAndEffective(t *testing.T) {
	var zeroMode ports.PrivilegePromptMode
	if zeroMode.IsValid() || !zeroMode.IsZero() || zeroMode.String() != "unset" ||
		zeroMode.Effective() != ports.PrivilegePromptOnDemand || zeroMode.BindingString() != "auto" {
		t.Fatalf("零值 PrivilegePromptMode 语义异常: %v", zeroMode)
	}
	if _, err := zeroMode.MarshalText(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 MarshalText = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := zeroMode.AppendText(nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 AppendText = %v, 期望 ErrInvalidArgument", err)
	}
	var nilMode *ports.PrivilegePromptMode
	if err := nilMode.UnmarshalText([]byte("auto")); !errors.Is(err, ports.ErrNilReceiver) {
		t.Fatalf("nil UnmarshalText = %v, 期望 ErrNilReceiver", err)
	}
	assertPrivilegePromptModeValidRoundTrip(t)
	assertPrivilegePromptModeRejections(t)
}

func assertPrivilegePromptModeValidRoundTrip(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		raw  string
		want ports.PrivilegePromptMode
	}{
		{"auto", ports.PrivilegePromptOnDemand},
		{"force", ports.PrivilegePromptForce},
		{"deny", ports.PrivilegePromptDeny},
	} {
		m, err := ports.ParsePrivilegePromptMode(tc.raw)
		if err != nil || m != tc.want || !m.IsValid() || m.IsZero() || m.Effective() != tc.want || m.String() != tc.raw || m.BindingString() != tc.raw {
			t.Fatalf("ParsePrivilegePromptMode(%q) = (%v, %v)", tc.raw, m, err)
		}
		b, err := m.MarshalText()
		if err != nil || string(b) != tc.raw {
			t.Fatalf("MarshalText(%v) = (%q, %v)", m, b, err)
		}
		var dec ports.PrivilegePromptMode
		if err := dec.UnmarshalText(b); err != nil || dec != m {
			t.Fatalf("UnmarshalText(%q) = (%v, %v)", b, dec, err)
		}
	}
}

func assertPrivilegePromptModeRejections(t *testing.T) {
	t.Helper()
	for _, bad := range []string{"", "unset", "invalid", "yes", "true", "on_demand"} {
		if _, err := ports.ParsePrivilegePromptMode(bad); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("ParsePrivilegePromptMode(%q) = %v, 期望 ErrInvalidArgument", bad, err)
		}
		dst := ports.PrivilegePromptForce
		if err := dst.UnmarshalText([]byte(bad)); !errors.Is(err, ports.ErrInvalidArgument) || !dst.IsZero() {
			t.Fatalf("UnmarshalText(%q) 须失败并重置零值: dst=%v err=%v", bad, dst, err)
		}
	}
}

func TestResolveEffectivePrivilegePasswordRef(t *testing.T) {
	reqRef, err := secret.ParseRef("vault/req-pass")
	if err != nil {
		t.Fatalf("ParseRef(req): %v", err)
	}
	nodeRef, err := secret.ParseRef("vault/node-pass")
	if err != nil {
		t.Fatalf("ParseRef(node): %v", err)
	}
	none := algebraic.None[secret.Ref]()
	cases := []struct {
		name string
		req  algebraic.Option[secret.Ref]
		mode ports.PrivilegePromptMode
		node algebraic.Option[secret.Ref]
		want algebraic.Option[secret.Ref]
	}{
		{"RequestWinsOverForceAndNode", algebraic.Some(reqRef), ports.PrivilegePromptForce, algebraic.Some(nodeRef), algebraic.Some(reqRef)},
		{"RequestWinsOverDeny", algebraic.Some(reqRef), ports.PrivilegePromptDeny, algebraic.Some(nodeRef), algebraic.Some(reqRef)},
		{"ForceSuppressesNodeRef", none, ports.PrivilegePromptForce, algebraic.Some(nodeRef), none},
		{"UnsetFallsBackToNodeRef", none, ports.PrivilegePromptUnset, algebraic.Some(nodeRef), algebraic.Some(nodeRef)},
		{"OnDemandFallsBackToNodeRef", none, ports.PrivilegePromptOnDemand, algebraic.Some(nodeRef), algebraic.Some(nodeRef)},
		{"DenyStillUsesNodeRef", none, ports.PrivilegePromptDeny, algebraic.Some(nodeRef), algebraic.Some(nodeRef)},
		{"AllNoneReturnsNone", none, ports.PrivilegePromptOnDemand, none, none},
	}
	for _, tc := range cases {
		got := ports.ResolveEffectivePrivilegePasswordRef(tc.req, tc.mode, tc.node)
		gotV, gotOK := got.Get()
		wantV, wantOK := tc.want.Get()
		if gotOK != wantOK || (gotOK && !gotV.Equal(wantV)) {
			t.Fatalf("%s: got=(%v,%v), want=(%v,%v)", tc.name, gotV, gotOK, wantV, wantOK)
		}
	}
}

func TestPrivilegeStreamRequestValidationAndJSON(t *testing.T) {
	var zeroReq ports.PrivilegeStreamRequest
	if zeroReq.IsValid() || !zeroReq.IsZero() || zeroReq.Method() != ports.PrivilegeMethodInvalid || zeroReq.Mode() != ports.PrivilegeStreamModeInvalid {
		t.Fatal("零值 PrivilegeStreamRequest 须失败关闭")
	}
	user, err := option.ParseUsername("root")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	sftpBin, err := pathalg.ParseRemotePath("/usr/libexec/sftp-server")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	req, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		TargetUser:     algebraic.Some(user),
		NonInteractive: true,
		Timeout:        algebraic.Some(algebraic.FromStdDuration(5 * time.Second)),
		SFTPServerPath: algebraic.Some(sftpBin),
		OuterDialect:   execution.DialectPOSIX,
	})
	if err != nil || !req.IsValid() || req.IsZero() || !req.NonInteractive() {
		t.Fatalf("NewPrivilegeStreamRequest 失败: %v", err)
	}
	assertP1JSONRoundTrip(t, req, ports.PrivilegeStreamRequest.Equal)
	assertPrivStreamCommandMode(t, user, sftpBin)
	assertPrivStreamRequestRejections(t, sftpBin)
}

func assertPrivStreamCommandMode(t *testing.T, user option.Username, sftpBin pathalg.RemotePath) {
	t.Helper()
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: "vim /etc/hosts",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(command): %v", err)
	}
	shProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: execution.InterpreterSH,
		Login:       execution.LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile: %v", err)
	}
	scriptPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: shProf,
		Command: "echo hi",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	cmdReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:     ports.PrivilegeMethodSudo,
		Mode:       ports.PrivilegeStreamModeCommand,
		TargetUser: algebraic.Some(user),
		Command:    algebraic.Some(cmdPlan),
	})
	if err != nil || !cmdReq.IsValid() || cmdReq.Mode() != ports.PrivilegeStreamModeCommand || cmdReq.Command().IsNone() {
		t.Fatalf("NewPrivilegeStreamRequest(command) 失败: req=%+v err=%v", cmdReq, err)
	}
	assertP1JSONRoundTrip(t, cmdReq, ports.PrivilegeStreamRequest.Equal)
	var zeroCmd execution.CommandPlan
	for _, badSpec := range []ports.PrivilegeStreamRequestSpec{
		{Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeCommand},
		{Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeCommand, Command: algebraic.Some(zeroCmd)},
		{Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeCommand, Command: algebraic.Some(scriptPlan)},
		{Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeCommand, Command: algebraic.Some(cmdPlan), SFTPServerPath: algebraic.Some(sftpBin)},
		{Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeInteractiveShell, Command: algebraic.Some(cmdPlan)},
		{Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeSFTPServer, Command: algebraic.Some(cmdPlan)},
	} {
		if _, err := ports.NewPrivilegeStreamRequest(badSpec); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法 Command 模式规格 %+v 应返回 ErrInvalidArgument, 实际=%v", badSpec, err)
		}
	}
}

func assertPrivStreamRequestRejections(t *testing.T, sftpBin pathalg.RemotePath) {
	t.Helper()
	if _, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:        ports.PrivilegeMethodSudo,
		Mode:          ports.PrivilegeStreamModeInteractiveShell,
		PromptPattern: algebraic.Some("Password:"),
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("sudo PromptPattern = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeInteractiveShell,
		SFTPServerPath: algebraic.Some(sftpBin),
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("InteractiveShell SFTPServerPath = %v, 期望 ErrInvalidArgument", err)
	}
	for _, bad := range []string{"/usr/bin/sftp server", "/usr/bin/sftp;id", "/usr/bin/sftp|cat", "/usr/bin/$sftp", "relative/sftp-server"} {
		rp, pErr := pathalg.ParseRemotePath(bad)
		if pErr != nil {
			continue
		}
		if _, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
			Method:         ports.PrivilegeMethodSudo,
			Mode:           ports.PrivilegeStreamModeSFTPServer,
			SFTPServerPath: algebraic.Some(rp),
		}); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("SFTPServerPath(%q) = %v, 期望 ErrInvalidArgument", bad, err)
		}
	}
	suReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:        ports.PrivilegeMethodSu,
		Mode:          ports.PrivilegeStreamModeInteractiveShell,
		PromptPattern: algebraic.Some(`(?i)password:`),
	})
	if err != nil || !suReq.IsValid() || suReq.PromptPattern().IsNone() {
		t.Fatalf("su PromptPattern 应成功: %v", err)
	}
}

func TestVaultInspectAndRewrapValueObjects(t *testing.T) {
	kdf, err := ports.NewVaultKDFParams(ports.VaultKDFParamsSpec{Time: 3, MemoryKiB: 65536, Threads: 4})
	if err != nil || !kdf.IsValid() || kdf.Time() != 3 || kdf.MemoryKiB() != 65536 || kdf.Threads() != 4 {
		t.Fatalf("NewVaultKDFParams: %v", err)
	}
	if _, err := ports.NewVaultKDFParams(ports.VaultKDFParamsSpec{Time: 0, MemoryKiB: 64, Threads: 1}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零 Time KDF = %v", err)
	}
	inspectRep, err := ports.NewVaultInspectReport(ports.VaultInspectReportSpec{
		FormatVersion: 1, UnlockMode: ports.VaultUnlockModePassphrase, KDF: "argon2id",
		KDFParams: algebraic.Some(kdf), KDFIsolation: "subprocess", Generation: 2,
		DEKKeyID: "dek-0002", ItemCount: 5, OrphanTempFiles: 1, StaleReencryptDirs: 1,
		KnownStores: []string{"b", "a", "a"},
	})
	if err != nil || !inspectRep.IsValid() || inspectRep.KDFTime() != 3 || len(inspectRep.KnownStores()) != 2 {
		t.Fatalf("NewVaultInspectReport: %v", err)
	}
	assertP1JSONRoundTrip(t, inspectRep, ports.VaultInspectReport.Equal)

	keyDir, err := pathalg.ParseLocalDir("/tmp/xops")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	rootDir, err := pathalg.ParseLocalDir("/")
	if err != nil {
		t.Fatalf("ParseLocalDir(/): %v", err)
	}
	keyDest, err := pathalg.ParseLocalRootedDest("vault.key")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	rewrapReq, err := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
		TargetUnlockMode: ports.VaultUnlockModeKeyFile,
		NewKeyFileDir:    algebraic.Some(keyDir),
		NewKeyFileDest:   algebraic.Some(keyDest),
	})
	if err != nil || !rewrapReq.IsValid() || rewrapReq.NewKeyFileDir().IsNone() {
		t.Fatalf("NewVaultRewrapRequest(key_file): %v", err)
	}
	assertP1JSONRoundTrip(t, rewrapReq, ports.VaultRewrapRequest.Equal)
	for _, badSpec := range []ports.VaultRewrapRequestSpec{
		{TargetUnlockMode: ports.VaultUnlockModeKeyFile, KDFParams: algebraic.Some(kdf)},
		{TargetUnlockMode: ports.VaultUnlockModeKeyFile, NewKeyFileDest: algebraic.Some(keyDest)},
		{TargetUnlockMode: ports.VaultUnlockModeKeyFile, NewKeyFileDir: algebraic.Some(keyDir)},
		{TargetUnlockMode: ports.VaultUnlockModeKeyFile, NewKeyFileDir: algebraic.Some(rootDir), NewKeyFileDest: algebraic.Some(keyDest)},
		{TargetUnlockMode: ports.VaultUnlockModePassphrase, NewKeyFileDir: algebraic.Some(keyDir), NewKeyFileDest: algebraic.Some(keyDest)},
	} {
		if _, err := ports.NewVaultRewrapRequest(badSpec); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法 VaultRewrapRequestSpec(%+v) = %v, 期望 ErrInvalidArgument", badSpec, err)
		}
	}
	rewrapRep, err := ports.NewVaultRewrapReport(ports.VaultRewrapReportSpec{
		PreviousUnlockMode: ports.VaultUnlockModePassphrase, UnlockMode: ports.VaultUnlockModeKeyFile,
		Generation: 2, KeyFilePath: "/tmp/vault.key",
	})
	if err != nil || !rewrapRep.IsValid() {
		t.Fatalf("NewVaultRewrapReport: %v", err)
	}
	assertP1JSONRoundTrip(t, rewrapRep, ports.VaultRewrapReport.Equal)
}

func TestVaultReencryptCloneRestorePruneValueObjects(t *testing.T) {
	reencReq, err := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{
		ExpectedGeneration: algebraic.Some(uint64(2)),
	})
	if err != nil || !reencReq.IsValid() {
		t.Fatalf("NewVaultReencryptRequest: %v", err)
	}
	assertP1JSONRoundTrip(t, reencReq, ports.VaultReencryptRequest.Equal)

	reencRep, err := ports.NewVaultReencryptReport(ports.VaultReencryptReportSpec{
		PreviousGeneration: 2, NewGeneration: 3, DEKKeyID: "dek-0003", ReencryptedItems: 5,
	})
	if err != nil || !reencRep.IsValid() {
		t.Fatalf("NewVaultReencryptReport: %v", err)
	}
	assertP1JSONRoundTrip(t, reencRep, ports.VaultReencryptReport.Equal)
	if _, err := ports.NewVaultReencryptReport(ports.VaultReencryptReportSpec{
		PreviousGeneration: 2, NewGeneration: 2, DryRun: false,
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("非 DryRun 代际未递增须失败: %v", err)
	}

	dir, err := pathalg.ParseLocalDir("/tmp/xops-vault-backup")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	cloneReq, _ := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: dir, Overwrite: true})
	cloneRep, _ := ports.NewVaultCloneReport(ports.VaultCloneReportSpec{DestDir: dir, Generation: 3, CopiedItems: 5, VerifiedFiles: 6})
	restoreReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: dir, Force: true})
	restoreRep, _ := ports.NewVaultRestoreReport(ports.VaultRestoreReportSpec{SourceDir: dir, Generation: 3, RestoredItems: 5, VerifiedFiles: 6})
	pruneReq, _ := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: true})
	pruneRep, _ := ports.NewVaultPruneReport(ports.VaultPruneReportSpec{
		DryRun: true, RemovedTempFiles: 2, RemovedReencryptDirs: 1, SkippedActiveLocks: 1, ReclaimedBytes: 4096,
	})
	assertP1JSONRoundTrip(t, cloneReq, ports.VaultCloneRequest.Equal)
	assertP1JSONRoundTrip(t, cloneRep, ports.VaultCloneReport.Equal)
	assertP1JSONRoundTrip(t, restoreReq, ports.VaultRestoreRequest.Equal)
	assertP1JSONRoundTrip(t, restoreRep, ports.VaultRestoreReport.Equal)
	assertP1JSONRoundTrip(t, pruneReq, ports.VaultPruneRequest.Equal)
	assertP1JSONRoundTrip(t, pruneRep, ports.VaultPruneReport.Equal)

	if rootDir, rErr := pathalg.ParseLocalDir("/"); rErr == nil {
		if _, err := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: rootDir}); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("根目录 Clone 须失败: %v", err)
		}
		if _, err := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: rootDir}); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("根目录 Restore 须失败: %v", err)
		}
	}
}

func assertP1JSONRoundTrip[T any](t *testing.T, v T, eq func(T, T) bool) {
	t.Helper()
	b, err := jsonv2.Marshal(v)
	if err != nil {
		t.Fatalf("Marshal %T 失败: %v", v, err)
	}
	var dst T
	if err := jsonv2.Unmarshal(b, &dst); err != nil {
		t.Fatalf("Unmarshal %T 失败 (%s): %v", v, b, err)
	}
	if !eq(v, dst) {
		t.Fatalf("JSON 往返 %T 不相等: %s", v, b)
	}
}
