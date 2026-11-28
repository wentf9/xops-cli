package observability_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability"
	"github.com/wentf9/xops-cli/core/ports"
)

func assertObsAuditNoCanaries(t *testing.T, label string, err error, entries []ports.AuditEntry, canaries []string) {
	t.Helper()
	if err != nil {
		for _, c := range canaries {
			if strings.Contains(err.Error(), c) {
				t.Fatalf("%s error leaked command canary %q: %q", label, c, err.Error())
			}
		}
	}
	for _, entry := range entries {
		raw, mErr := jsonv2.Marshal(entry)
		mustNoErr(t, mErr, "Marshal(AuditEntry)")
		for _, c := range canaries {
			if strings.Contains(string(raw), c) || strings.Contains(entry.Reason(), c) || strings.Contains(entry.ErrorCode(), c) {
				t.Fatalf("%s audit entry leaked command canary %q: %s", label, c, raw)
			}
		}
	}
}

func TestObservabilityBlockedCommandPatternsAcrossProfiles(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, prof := range []gate.PolicyProfileKind{gate.PolicyProfileDirectOperator, gate.PolicyProfileStrictAgent} {
		verifyObsBlockedForProfile(t, prof)
	}
}

func verifyObsBlockedForProfile(t *testing.T, prof gate.PolicyProfileKind) {
	t.Helper()
	// 1. StreamLogs：docker* 拦截容器日志，tail* 拦截文件日志；且 0 会话打开、审计零泄露命令行文本。
	rigLogs := newObsRig(t, obsRigOpts{
		profile:         prof,
		fallback:        gate.NoElicitFallbackChallenge,
		blockedPatterns: []string{"docker*", "tail*"},
	})
	defer rigLogs.close()
	before := rigLogs.dialer.openCount.Load()

	dkTarget, err := observability.NewDockerLogTarget("svc-secret-1")
	mustNoErr(t, err, "NewDockerLogTarget")
	_, err = rigLogs.svc.StreamLogs(context.Background(), observability.LogStreamRequest{Plan: rigLogs.plan, Target: dkTarget})
	if !errors.Is(err, gate.ErrAuthorizationDenied) || errors.Is(err, gate.ErrApprovalRequired) || rigLogs.dialer.openCount.Load() != before {
		t.Fatalf("%s StreamLogs(docker) must be denied with 0 opens, err=%v", prof, err)
	}
	assertObsAuditNoCanaries(t, prof.String()+"/logs_docker", err, rigLogs.auditClust.Entries(), []string{"docker logs --tail"})

	logP, err := pathalg.ParseRemotePath("/var/log/app.log")
	mustNoErr(t, err, "ParseRemotePath")
	fileTarget, err := observability.NewFileLogTarget(logP)
	mustNoErr(t, err, "NewFileLogTarget")
	_, err = rigLogs.svc.StreamLogs(context.Background(), observability.LogStreamRequest{Plan: rigLogs.plan, Target: fileTarget})
	if !errors.Is(err, gate.ErrAuthorizationDenied) || errors.Is(err, gate.ErrApprovalRequired) || rigLogs.dialer.openCount.Load() != before {
		t.Fatalf("%s StreamLogs(file) must be denied with 0 opens, err=%v", prof, err)
	}
	assertObsAuditNoCanaries(t, prof.String()+"/logs_file", err, rigLogs.auditClust.Entries(), []string{"tail -n 100"})

	// 2. StreamMetrics：命中 *ps -eo* 黑名单立即拦截，0 会话打开，脚本原文不落盘审计。
	rigMet := newObsRig(t, obsRigOpts{
		profile:         prof,
		fallback:        gate.NoElicitFallbackChallenge,
		blockedPatterns: []string{"*ps -eo*"},
	})
	defer rigMet.close()
	_, err = rigMet.svc.StreamMetrics(context.Background(), observability.MetricsStreamRequest{Plan: rigMet.plan, MaxSamples: 1, TopProcesses: 3})
	if !errors.Is(err, gate.ErrAuthorizationDenied) || errors.Is(err, gate.ErrApprovalRequired) || rigMet.dialer.openCount.Load() != 0 {
		t.Fatalf("%s StreamMetrics must be denied with 0 opens, err=%v", prof, err)
	}
	assertObsAuditNoCanaries(t, prof.String()+"/metrics", err, rigMet.auditClust.Entries(), []string{"xops_sample", "ps -eo"})

	// 3. ExecuteGUI：命中 *xdotool* 黑名单立即拦截，0 会话打开，脚本正文不落盘审计。
	rigGUI := newObsRig(t, obsRigOpts{
		profile:         prof,
		fallback:        gate.NoElicitFallbackChallenge,
		blockedPatterns: []string{"*xdotool*"},
	})
	defer rigGUI.close()
	_, err = rigGUI.svc.ExecuteGUI(context.Background(), observability.GUIExecRequest{
		Plan: rigGUI.plan, Spec: observability.GUIActionSpec{Action: observability.GUIActionClick, X: 100, Y: 200},
	})
	if !errors.Is(err, gate.ErrAuthorizationDenied) || errors.Is(err, gate.ErrApprovalRequired) || rigGUI.dialer.openCount.Load() != 0 {
		t.Fatalf("%s ExecuteGUI must be denied with 0 opens, err=%v", prof, err)
	}
	assertObsAuditNoCanaries(t, prof.String()+"/gui", err, rigGUI.auditClust.Entries(), []string{"xdotool mousemove", "xops_geom"})
}
