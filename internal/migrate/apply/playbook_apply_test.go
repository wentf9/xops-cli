package apply_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func TestApplyPlaybook_AtomicWriteVerifyAndOverwriteGuards(t *testing.T) {
	const pbYAML = `
name: "Rolling Upgrade"
targets:
  tags: [prod]
settings:
  concurrency: 2
  on_error: stop
  timeout: 1m
steps:
  - name: "Check Service"
    shell: "systemctl is-active app"
    retries: 2
    retry_delay: 2s
  - name: "Ensure Running"
    ensure:
      check: "pgrep app"
      action: "systemctl start app"
    retries: 3
`
	legacyPB, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(pbYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML: %v", err)
	}
	plan, err := transform.TransformPlaybook(legacyPB, transform.PlaybookTransformOptions{
		SourceName: "deploy.yaml",
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformPlaybook: err=%v findings=%+v", err, plan.Report.Findings)
	}

	scopedFS := osfs.NewScopedRootFS()
	outDir := filepath.Join(t.TempDir(), "playbooks")
	outFile := mustLocalDest(t, "nested/deploy-v2.yaml")

	// 1. 首次写入嵌套子目录 -> 自动建目录、0o600 原子写盘并通过 playbook.Playbook 复验。
	res, err := apply.ApplyPlaybook(context.Background(), apply.PlaybookApplyRequest{
		Plan:       plan,
		OutputDir:  mustLocalDir(t, outDir),
		OutputFile: outFile,
		ScopedFS:   scopedFS,
	})
	if err != nil || !res.Verified || res.StepCount != 2 || res.PlaybookID == "" {
		t.Fatalf("ApplyPlaybook 失败或结果异常: err=%v res=%+v", err, res)
	}
	writtenPath := filepath.Join(outDir, "nested", "deploy-v2.yaml")
	assertPlaybookFileWritten(t, writtenPath)
	assertPlaybookOverwriteBehavior(t, plan, scopedFS, outDir, outFile, writtenPath)
	assertBlockedPlaybookRejected(t, scopedFS, outDir)
}

func assertPlaybookFileWritten(t *testing.T, writtenPath string) {
	t.Helper()
	firstBytes, err := os.ReadFile(writtenPath)
	if err != nil || !bytes.Contains(firstBytes, []byte("version: 2")) {
		t.Fatalf("写出内容异常: err=%v raw=%s", err, firstBytes)
	}
	if runtime.GOOS != "windows" {
		if st, sErr := os.Stat(writtenPath); sErr != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("写出 Playbook 权限应为 0600: err=%v mode=%v", sErr, st.Mode().Perm())
		}
	}
}

func assertPlaybookOverwriteBehavior(t *testing.T, plan transform.PlaybookMigrationPlan, scopedFS *osfs.ScopedFS, outDir string, outFile pathalg.LocalRootedDest, writtenPath string) {
	t.Helper()
	sentinel := []byte("# existing-playbook\n")
	mustWriteFile(t, writtenPath, sentinel, 0o600)
	if _, err := apply.ApplyPlaybook(context.Background(), apply.PlaybookApplyRequest{
		Plan: plan, OutputDir: mustLocalDir(t, outDir), OutputFile: outFile, ScopedFS: scopedFS,
	}); !errors.Is(err, apply.ErrTargetExists) {
		t.Fatalf("已有 Playbook 且 Overwrite=false 应返回 ErrTargetExists: got=%v", err)
	}
	if got, _ := os.ReadFile(writtenPath); !bytes.Equal(got, sentinel) {
		t.Fatalf("防覆盖失败，原文件被篡改: %q", got)
	}
	resOver, err := apply.ApplyPlaybook(context.Background(), apply.PlaybookApplyRequest{
		Plan: plan, OutputDir: mustLocalDir(t, outDir), OutputFile: outFile, ScopedFS: scopedFS, Overwrite: true,
	})
	if err != nil || !resOver.Verified || resOver.StepCount != 2 {
		t.Fatalf("Overwrite=true 失败: err=%v res=%+v", err, resOver)
	}
}

func assertBlockedPlaybookRejected(t *testing.T, scopedFS *osfs.ScopedFS, outDir string) {
	t.Helper()
	blockedPB, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(`
name: bad
targets: { nodes: [web1] }
steps:
  - name: cp
    copy: { src: a.txt, dest: /etc/a.txt }
    sudo: true
`))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML: %v", err)
	}
	blockedPlan, err := transform.TransformPlaybook(blockedPB, transform.PlaybookTransformOptions{})
	if err != nil || !blockedPlan.Report.HasBlocking() {
		t.Fatalf("期望 copy+sudo 阻断: err=%v findings=%+v", err, blockedPlan.Report.Findings)
	}
	if _, err := apply.ApplyPlaybook(context.Background(), apply.PlaybookApplyRequest{
		Plan: blockedPlan, OutputDir: mustLocalDir(t, outDir), OutputFile: mustLocalDest(t, "blocked.yaml"), ScopedFS: scopedFS,
	}); !errors.Is(err, transform.ErrTransformFailed) {
		t.Fatalf("阻断 Playbook 必须返回 BlockingError: got=%v", err)
	}
	assertFileAbsent(t, filepath.Join(outDir, "blocked.yaml"))
}

func TestApply_AllExportedSentinelsDistinctAndBilingual(t *testing.T) {
	sentinels := []error{
		apply.ErrApplyFailed,
		apply.ErrTargetExists,
		apply.ErrPhase1Failed,
		apply.ErrVerifyMismatch,
		apply.ErrPhase2Failed,
		apply.ErrDryLoadFailed,
	}
	for i := range sentinels {
		for j := range sentinels {
			if (i == j) != errors.Is(sentinels[i], sentinels[j]) {
				t.Fatalf("哨兵隔离失败: i=%d j=%d", i, j)
			}
		}
	}
	samples := []error{
		i18n.EF(apply.ErrTargetExists, i18n.KeyMigrateApplyTargetExists, i18n.BoundStr("path", "/tmp/xops/config.yaml")),
		i18n.EF(apply.ErrPhase1Failed, i18n.KeyMigrateApplyPhase1Failed, i18n.BoundStr("store", "offline"), i18n.BoundStr("item", "pw1")),
		i18n.EF(apply.ErrVerifyMismatch, i18n.KeyMigrateApplyVerifyMismatch, i18n.BoundStr("store", "offline"), i18n.BoundStr("item", "pw1")),
		i18n.EF(apply.ErrPhase2Failed, i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", "/tmp/xops/config.yaml")),
		i18n.EF(apply.ErrDryLoadFailed, i18n.KeyMigrateApplyDryLoadFailed),
	}
	for _, sample := range samples {
		assertBilingualError(t, sample)
	}
}
