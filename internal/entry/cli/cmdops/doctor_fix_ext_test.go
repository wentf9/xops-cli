package cmdops_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type doctorFixStub struct {
	opsStub
	invDoctorCalled bool
	fixCalled       bool
	lastFixReq      engine.DoctorFixRequest
	fixRep          engine.DoctorFixReport
	fixErr          error
}

func (s *doctorFixStub) InventoryDoctor(_ context.Context, _ engine.InventoryDoctorRequest) (engine.InventoryDoctorRep, error) {
	s.invDoctorCalled = true
	return engine.InventoryDoctorRep{Healthy: true}, nil
}

func (s *doctorFixStub) VaultDoctor(_ context.Context, _ engine.VaultDoctorRequest) (engine.CredentialDoctorRep, error) {
	return engine.CredentialDoctorRep{Healthy: true}, nil
}

func (s *doctorFixStub) DoctorFix(_ context.Context, req engine.DoctorFixRequest) (engine.DoctorFixReport, error) {
	s.fixCalled = true
	s.lastFixReq = req
	return s.fixRep, s.fixErr
}

func newDoctorFixRuntime(t *testing.T, stub *doctorFixStub, locale domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog() 失败: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &outBuf,
		Stderr:          &errBuf,
		ShutdownTimeout: time.Second,
		Catalog:         cat,
		Localizer:       cat.For(locale),
		EngineFactory: func(_ context.Context, _ clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return opsHandle(stub), nil
		},
	}
	return rt, &outBuf, &errBuf
}

func TestDoctorReadOnlyPreservedAndFixFlagsGuarded(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub := &doctorFixStub{}
	rt, _, _ := newDoctorFixRuntime(t, stub, domi18n.LocaleEn)
	if code := cmdops.RunDoctor(context.Background(), rt, nil); code != clikit.ExitOK {
		t.Fatalf("只读 doctor 失败: %d", code)
	}
	if !stub.invDoctorCalled || stub.fixCalled {
		t.Fatalf("不带 --fix 时必须保持 100%% 只读: invCalled=%v fixCalled=%v", stub.invDoctorCalled, stub.fixCalled)
	}

	for _, badArgs := range [][]string{
		{"--dry-run"},
		{"--yes"},
		{"-y"},
		{"--store", "offline"},
		{"--class", "permissions"},
	} {
		if code := cmdops.RunDoctor(context.Background(), rt, badArgs); code != clikit.ExitUsage {
			t.Fatalf("args=%v 未带 --fix 期望 ExitUsage，实际=%d", badArgs, code)
		}
	}

	if code := cmdops.RunDoctor(context.Background(), rt, []string{"--fix"}); code != clikit.ExitUsage {
		t.Fatalf("doctor --fix 缺省 --yes/--dry-run 期望 ExitUsage，实际=%d", code)
	}
	if stub.fixCalled {
		t.Fatal("缺少 --yes 确认时绝不可调用 DoctorFix")
	}

	for _, badClass := range []string{"", "   ", ",", "permissions,,vault_prune", ",permissions", "permissions,"} {
		if code := cmdops.RunDoctor(context.Background(), rt, []string{"--fix", "--dry-run", "--class", badClass}); code != clikit.ExitUsage {
			t.Fatalf("doctor --fix --class %q 期望 ExitUsage，实际=%d", badClass, code)
		}
		if stub.fixCalled {
			t.Fatalf("非法 --class %q 绝不可调用 DoctorFix", badClass)
		}
	}
}

func TestDoctorFixDryRunAndLocalizedOutput(t *testing.T) {
	defer goleak.VerifyNone(t)
	act := engine.NewLocalizedDoctorFixAction(
		engine.DoctorFixClassPermissions,
		engine.DoctorFixStatusPlanned,
		"/home/ops/.xops",
		domi18n.NewMessage(domi18n.KeyUCCredDoctorFixTighten, domi18n.BoundStr("path", "/home/ops/.xops")),
		nil,
	)
	var rep engine.DoctorFixReport
	rep.DryRun = true
	rep.RecordAction(act)

	stub := &doctorFixStub{fixRep: rep}

	rtZh, outZh, _ := newDoctorFixRuntime(t, stub, domi18n.LocaleZh)
	code := cmdops.RunDoctor(context.Background(), rtZh, []string{
		"--fix", "--dry-run", "--store", "offline", "--class", "permissions,vault_prune",
	})
	if code != clikit.ExitOK {
		t.Fatalf("doctor --fix --dry-run 失败: %d out=%s", code, outZh.String())
	}
	if !stub.fixCalled || !stub.lastFixReq.DryRun || stub.lastFixReq.Store != "offline" || len(stub.lastFixReq.Classes) != 2 {
		t.Fatalf("DoctorFix 请求不符: %+v", stub.lastFixReq)
	}
	if !strings.Contains(outZh.String(), "安全修复汇总") || !strings.Contains(outZh.String(), "收敛 /home/ops/.xops 为仅所有者可访问权限") {
		t.Fatalf("中文输出应含本地化动作文本，实际=%s", outZh.String())
	}

	failRep := rep
	failRep.DryRun = false
	failRep.RecordAction(engine.NewLocalizedDoctorFixAction(
		engine.DoctorFixClassVaultPrune,
		engine.DoctorFixStatusFailed,
		"offline",
		domi18n.NewMessage(domi18n.KeyUCCredDoctorFixPrune, domi18n.BoundStr("store", "offline")),
		engine.ErrCorruptData,
	))
	stub.fixRep = failRep
	rtEn, outEn, _ := newDoctorFixRuntime(t, stub, domi18n.LocaleEn)
	code = cmdops.RunDoctor(context.Background(), rtEn, []string{"--fix", "--yes", "--json"})
	if code != clikit.ExitGeneral {
		t.Fatalf("存在失败修复项时应返回 ExitGeneral，实际=%d", code)
	}
	var decoded struct {
		OK     bool                   `json:"ok"`
		Action string                 `json:"action"`
		Yes    bool                   `json:"yes"`
		Report engine.DoctorFixReport `json:"report"`
	}
	if err := jsonv2.Unmarshal(outEn.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON 解析失败: %v\nraw=%s", err, outEn.String())
	}
	if decoded.OK || decoded.Action != "doctor_fix" || !decoded.Yes || decoded.Report.FailedCount != 1 {
		t.Fatalf("JSON 视图不符预期: %+v", decoded)
	}
}

func TestDoctorFixOrphanPruneClassParsing(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub := &doctorFixStub{fixRep: engine.DoctorFixReport{DryRun: true}}
	rt, _, errBuf := newDoctorFixRuntime(t, stub, domi18n.LocaleEn)

	if code := cmdops.RunDoctor(context.Background(), rt, []string{"--fix", "--dry-run", "--class", "orphan_prune"}); code != clikit.ExitOK {
		t.Fatalf("doctor --fix --dry-run --class orphan_prune 失败: code=%d err=%s", code, errBuf.String())
	}
	if !stub.fixCalled || len(stub.lastFixReq.Classes) != 1 || stub.lastFixReq.Classes[0].String() != "orphan_prune" {
		t.Fatalf("期望转发 orphan_prune 类别: called=%v classes=%v", stub.fixCalled, stub.lastFixReq.Classes)
	}

	stub.fixCalled = false
	errBuf.Reset()
	if code := cmdops.RunDoctor(context.Background(), rt, []string{"--fix", "--dry-run", "--class", "unknown_cls"}); code != clikit.ExitUsage {
		t.Fatalf("非法 --class 期望 ExitUsage，实际=%d", code)
	}
	if stub.fixCalled || !strings.Contains(errBuf.String(), "orphan_prune") {
		t.Fatalf("非法 --class 报错应提示包含 orphan_prune 的合法白名单: called=%v err=%q", stub.fixCalled, errBuf.String())
	}
}
