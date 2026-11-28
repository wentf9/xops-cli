package playbook

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func mustPrivilegePolicy(t *testing.T, spec inventory.PrivilegePolicySpec) inventory.PrivilegePolicy {
	t.Helper()
	p, err := inventory.NewPrivilegePolicy(spec)
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(%+v) 失败: %v", spec, err)
	}
	return p
}

func TestPlaybookSettingsValidationCanonicalAndJSON(t *testing.T) {
	var zero PlaybookSettings
	if zero.IsValid() || !zero.IsZero() || zero.IsEmpty() ||
		zero.Concurrency().IsSome() || zero.Timeout().IsSome() || zero.Execution().IsSome() || zero.Privilege().IsSome() {
		t.Fatal("零值 PlaybookSettings 必须失败关闭")
	}
	if err := zero.WriteCanonical(&bytes.Buffer{}); !errors.Is(err, ErrInvalidPlaybook) {
		t.Fatalf("零值 WriteCanonical 期望 ErrInvalidPlaybook，实际=%v", err)
	}
	if _, err := jsonv2.Marshal(zero); !errors.Is(err, ErrInvalidPlaybook) {
		t.Fatalf("零值 Marshal 期望 ErrInvalidPlaybook，实际=%v", err)
	}

	emptySettings, err := NewPlaybookSettings(PlaybookSettingsSpec{})
	if err != nil || !emptySettings.IsValid() || !emptySettings.IsEmpty() {
		t.Fatalf("空 PlaybookSettingsSpec 应构造合法空设置: err=%v", err)
	}
	if err := emptySettings.WriteCanonical(nil); !errors.Is(err, ErrNilWriter) {
		t.Fatalf("WriteCanonical(nil) 期望 ErrNilWriter，实际=%v", err)
	}

	prof, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	priv := mustPrivilegePolicy(t, inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, NonInteractive: true, PromptPattern: algebraic.Some(`^Password:`),
	})
	fullSettings, err := NewPlaybookSettings(PlaybookSettingsSpec{
		Concurrency: algebraic.Some(uint32(8)),
		Timeout:     algebraic.Some(mustDuration(2 * time.Minute)),
		Execution:   algebraic.Some(prof),
		Privilege:   algebraic.Some(priv),
	})
	if err != nil || !fullSettings.IsValid() || fullSettings.IsEmpty() {
		t.Fatalf("全量 PlaybookSettings 构造失败: err=%v", err)
	}
	assertPlaybookSettingsInvalidSpecs(t)
	assertPlaybookSettingsJSONAndDigest(t, emptySettings, fullSettings)
}

func assertPlaybookSettingsInvalidSpecs(t *testing.T) {
	t.Helper()
	var (
		zeroProf execution.LaunchProfile
		zeroPriv inventory.PrivilegePolicy
	)
	badSpecs := []PlaybookSettingsSpec{
		{Concurrency: algebraic.Some(uint32(0))},
		{Concurrency: algebraic.Some(MaxPlaybookConcurrency + 1)},
		{Timeout: algebraic.Some(mustDuration(0))},
		{Timeout: algebraic.Some(mustDuration(-time.Second))},
		{Execution: algebraic.Some(zeroProf)},
		{Privilege: algebraic.Some(zeroPriv)},
	}
	for i, sp := range badSpecs {
		if _, err := NewPlaybookSettings(sp); !errors.Is(err, ErrInvalidPlaybook) {
			t.Fatalf("badSpecs[%d] 期望 ErrInvalidPlaybook，实际=%v", i, err)
		}
	}
	for _, badJSON := range []string{
		`null`,
		`{"concurrency":0}`,
		`{"concurrency":999}`,
		`{"timeout":"0s"}`,
		`{"concurrency":4,"unknown":true}`,
		`{"privilege":{"method":"sudo","prompt_pattern":"^pw:"}}`,
	} {
		var dst PlaybookSettings
		if err := jsonv2.Unmarshal([]byte(badJSON), &dst); err == nil || dst.IsValid() {
			t.Fatalf("非法 PlaybookSettings JSON %s 期望拒绝", badJSON)
		}
	}
}

func assertPlaybookSettingsJSONAndDigest(t *testing.T, emptySettings, fullSettings PlaybookSettings) {
	t.Helper()
	raw, err := jsonv2.Marshal(fullSettings, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal PlaybookSettings 失败: %v", err)
	}
	var rt PlaybookSettings
	if err := jsonv2.Unmarshal(raw, &rt); err != nil || !rt.Equal(fullSettings) {
		t.Fatalf("PlaybookSettings JSON 往返失败: err=%v raw=%s", err, raw)
	}

	sh, _ := NewStepShell(StepShellSpec{Command: "uname -a"})
	st, _ := NewStep(StepSpec{ID: mustStepID(t, "s1"), Action: sh})
	sel, _ := NewTargetSelector(TargetSelectorSpec{All: true})
	baseSpec := PlaybookSpec{
		Version: VersionV2, ID: mustPlaybookID(t, "pb-settings"), Name: "Settings Test",
		OnError: OnErrorFailFast, Target: sel, Steps: algebraic.NewNonEmpty(st),
	}
	if _, err := NewPlaybook(PlaybookSpec{
		Version: baseSpec.Version, ID: baseSpec.ID, Name: baseSpec.Name,
		OnError: baseSpec.OnError, Target: baseSpec.Target, Steps: baseSpec.Steps,
		Settings: algebraic.Some(PlaybookSettings{}),
	}); !errors.Is(err, ErrInvalidPlaybook) {
		t.Fatalf("Playbook 携带零值 PlaybookSettings 期望 ErrInvalidPlaybook，实际=%v", err)
	}

	pbNone, err := NewPlaybook(baseSpec)
	if err != nil {
		t.Fatalf("NewPlaybook(None) 失败: %v", err)
	}
	baseSpec.Settings = algebraic.Some(emptySettings)
	pbEmpty, err := NewPlaybook(baseSpec)
	if err != nil {
		t.Fatalf("NewPlaybook(Empty) 失败: %v", err)
	}
	baseSpec.Settings = algebraic.Some(fullSettings)
	pbFull, err := NewPlaybook(baseSpec)
	if err != nil {
		t.Fatalf("NewPlaybook(Full) 失败: %v", err)
	}
	if pbNone.Digest().Equal(pbEmpty.Digest()) || pbEmpty.Digest().Equal(pbFull.Digest()) || pbNone.Digest().Equal(pbFull.Digest()) {
		t.Fatal("settings 变化必须产出不同 Playbook.Digest")
	}
	pbRaw, err := pbFull.CanonicalJSON()
	if err != nil {
		t.Fatalf("pbFull.CanonicalJSON 失败: %v", err)
	}
	var rtPB Playbook
	if err := jsonv2.Unmarshal(pbRaw, &rtPB); err != nil || !rtPB.Equal(pbFull) || !rtPB.Digest().Equal(pbFull.Digest()) {
		t.Fatalf("带 Settings 的 Playbook JSON 往返失败: err=%v", err)
	}
	gotSettings, ok := rtPB.Settings().Get()
	if !ok || !gotSettings.Equal(fullSettings) {
		t.Fatalf("解码后 Playbook.Settings 失配: ok=%v", ok)
	}
}

func TestStepPrivilegeAllowedOnExecAndRejectedOnSFTP(t *testing.T) {
	privSudo := mustPrivilegePolicy(t, inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	privDoas := mustPrivilegePolicy(t, inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas, PromptPattern: algebraic.Some(`^doas:`)})
	var zeroPriv inventory.PrivilegePolicy

	if _, err := NewStepShell(StepShellSpec{Command: "id", Privilege: algebraic.Some(zeroPriv)}); !errors.Is(err, ErrInvalidStepAction) {
		t.Fatalf("StepShell 零值 Privilege 期望 ErrInvalidStepAction，实际=%v", err)
	}
	if _, err := NewStepScript(StepScriptSpec{
		Source: mustLocalSource(t, "run.sh"), SymlinkPolicy: pathalg.SymlinkReject,
		Privilege: algebraic.Some(zeroPriv),
	}); !errors.Is(err, ErrInvalidStepAction) {
		t.Fatalf("StepScript 零值 Privilege 期望 ErrInvalidStepAction，实际=%v", err)
	}

	shPlain, _ := NewStepShell(StepShellSpec{Command: "id"})
	shPriv, err := NewStepShell(StepShellSpec{Command: "id", Privilege: algebraic.Some(privSudo)})
	if err != nil || !shPriv.IsValid() {
		t.Fatalf("NewStepShell(Privilege) 失败: %v", err)
	}
	scPriv, err := NewStepScript(StepScriptSpec{
		Source: mustLocalSource(t, "scripts/fix.sh"), SymlinkPolicy: pathalg.SymlinkReject,
		Privilege: algebraic.Some(privDoas),
	})
	if err != nil || !scPriv.IsValid() {
		t.Fatalf("NewStepScript(Privilege) 失败: %v", err)
	}
	if EqualStepAction(shPlain, shPriv) {
		t.Fatal("有/无 Privilege 的 StepShell 不应相等")
	}

	var c1, c2 bytes.Buffer
	_ = shPlain.WriteCanonical(&c1)
	_ = shPriv.WriteCanonical(&c2)
	if bytes.Equal(c1.Bytes(), c2.Bytes()) {
		t.Fatal("Privilege 变化必须改变 StepShell 规范摘要")
	}
	assertStepPrivilegeRoundTripAndRejects(t, shPriv, scPriv)
}

func assertStepPrivilegeRoundTripAndRejects(t *testing.T, shPriv *StepShell, scPriv *StepScript) {
	t.Helper()
	for _, act := range []StepAction{shPriv, scPriv} {
		var buf bytes.Buffer
		if err := MarshalStepActionTo(jsontext.NewEncoder(&buf), act); err != nil {
			t.Fatalf("MarshalStepActionTo 失败: %v", err)
		}
		rt, err := UnmarshalStepActionFrom(jsontext.NewDecoder(bytes.NewReader(buf.Bytes())))
		if err != nil || !EqualStepAction(rt, act) {
			t.Fatalf("带 Privilege 的 StepAction 往返失败: err=%v raw=%s", err, buf.String())
		}
	}

	// StepCopy、StepTemplate 与 StepEnsure 顶层严格拒绝 privilege 字段（纯 SFTP 诚实边界）
	rejectedJSONs := []string{
		`{"kind":"copy","source":"a.txt","dest":"/tmp/a.txt","privilege":{"method":"sudo"}}`,
		`{"kind":"copy","source":"a.txt","dest":"/tmp/a.txt","privilege":{"method":"none"}}`,
		`{"kind":"template","source":"a.tmpl","dest":"/tmp/b.txt","privilege":{"method":"sudo"}}`,
		`{"kind":"template","source":"a.tmpl","dest":"/tmp/b.txt","privilege":{"method":"auto"}}`,
		`{"kind":"ensure","check":{"kind":"shell","command":"true"},"action":{"kind":"shell","command":"true"},"privilege":{"method":"sudo"}}`,
	}
	for i, js := range rejectedJSONs {
		if act, err := UnmarshalStepActionFrom(jsontext.NewDecoder(strings.NewReader(js))); err == nil || (act != nil && act.IsValid()) {
			t.Fatalf("rejectedJSONs[%d] 应严格拒绝 privilege: %s", i, js)
		}
	}
}

func TestStepRetriesAndRetryDelayContracts(t *testing.T) {
	sh, _ := NewStepShell(StepShellSpec{Command: "curl -fsS http://127.0.0.1:8080/health"})
	cp, _ := NewStepCopy(StepCopySpec{Source: mustLocalSource(t, "a.txt"), SymlinkPolicy: pathalg.SymlinkReject, Dest: mustRemotePath(t, "/tmp/a.txt")})
	ens, _ := NewStepEnsure(StepEnsureSpec{Check: sh, Action: cp, MaxRetries: 2})

	assertStepRetryRejections(t, sh, ens)
	assertStepRetryRoundTripAndDigest(t, sh, cp)
}

func assertStepRetryRejections(t *testing.T, sh *StepShell, ens *StepEnsure) {
	t.Helper()
	badSteps := []StepSpec{
		{ID: mustStepID(t, "s-over"), Action: sh, Retries: MaxStepRetries + 1},
		{ID: mustStepID(t, "s-delay-no-retry"), Action: sh, Retries: 0, RetryDelay: algebraic.Some(mustDuration(time.Second))},
		{ID: mustStepID(t, "s-zero-delay"), Action: sh, Retries: 2, RetryDelay: algebraic.Some(mustDuration(0))},
		{ID: mustStepID(t, "s-neg-delay"), Action: sh, Retries: 2, RetryDelay: algebraic.Some(mustDuration(-time.Second))},
		{ID: mustStepID(t, "s-ensure-retries"), Action: ens, Retries: 1},
		{ID: mustStepID(t, "s-ensure-delay"), Action: ens, Retries: 0, RetryDelay: algebraic.Some(mustDuration(time.Second))},
	}
	for i, sp := range badSteps {
		if _, err := NewStep(sp); !errors.Is(err, ErrInvalidStep) {
			t.Fatalf("badSteps[%d] 期望 ErrInvalidStep，实际=%v", i, err)
		}
	}
	badStepJSONs := []string{
		`{"id":"s1","retries":11,"action":{"kind":"shell","command":"true"}}`,
		`{"id":"s1","retries":0,"retry_delay":"1s","action":{"kind":"shell","command":"true"}}`,
		`{"id":"s1","retries":2,"retry_delay":"0s","action":{"kind":"shell","command":"true"}}`,
		`{"id":"s1","retries":1,"action":{"kind":"ensure","check":{"kind":"shell","command":"true"},"action":{"kind":"shell","command":"true"}}}`,
	}
	for i, js := range badStepJSONs {
		var st Step
		if err := jsonv2.Unmarshal([]byte(js), &st); err == nil || st.IsValid() {
			t.Fatalf("badStepJSONs[%d] 期望拒绝: %s", i, js)
		}
	}
}

func assertStepRetryRoundTripAndDigest(t *testing.T, sh *StepShell, cp *StepCopy) {
	t.Helper()
	s0, err := NewStep(StepSpec{ID: mustStepID(t, "s-plain"), Action: sh})
	if err != nil || s0.Retries() != 0 || s0.RetryDelay().IsSome() {
		t.Fatalf("无重试步骤构造异常: err=%v", err)
	}
	s1, err := NewStep(StepSpec{ID: mustStepID(t, "s-plain"), Action: sh, Retries: 3})
	if err != nil || s1.Retries() != 3 || s1.RetryDelay().IsSome() {
		t.Fatalf("无退避时长重试步骤构造异常: err=%v", err)
	}
	s2, err := NewStep(StepSpec{
		ID: mustStepID(t, "s-plain"), Action: sh, Retries: 3, RetryDelay: algebraic.Some(mustDuration(2 * time.Second)),
	})
	if err != nil || s2.Retries() != 3 || !s2.RetryDelay().IsSome() {
		t.Fatalf("带退避时长重试步骤构造异常: err=%v", err)
	}
	sCopyRetry, err := NewStep(StepSpec{
		ID: mustStepID(t, "s-copy"), Action: cp, Retries: MaxStepRetries, RetryDelay: algebraic.Some(mustDuration(500 * time.Millisecond)),
	})
	if err != nil || sCopyRetry.Retries() != MaxStepRetries {
		t.Fatalf("StepCopy 普通重试元数据应允许: err=%v", err)
	}
	if s0.Equal(s1) || s1.Equal(s2) {
		t.Fatal("不同 Retries 或 RetryDelay 的 Step 不应相等")
	}
	assertStepRetryPlaybookDigestAndJSON(t, s0, s1, s2, sCopyRetry)
}

func assertStepRetryPlaybookDigestAndJSON(t *testing.T, s0, s1, s2, sCopyRetry Step) {
	t.Helper()
	sel, _ := NewTargetSelector(TargetSelectorSpec{All: true})
	pb0, _ := NewPlaybook(PlaybookSpec{Version: VersionV2, ID: mustPlaybookID(t, "pb-r"), Name: "Retry", OnError: OnErrorFailFast, Target: sel, Steps: algebraic.NewNonEmpty(s0)})
	pb1, _ := NewPlaybook(PlaybookSpec{Version: VersionV2, ID: mustPlaybookID(t, "pb-r"), Name: "Retry", OnError: OnErrorFailFast, Target: sel, Steps: algebraic.NewNonEmpty(s1)})
	pb2, _ := NewPlaybook(PlaybookSpec{Version: VersionV2, ID: mustPlaybookID(t, "pb-r"), Name: "Retry", OnError: OnErrorFailFast, Target: sel, Steps: algebraic.NewNonEmpty(s2, sCopyRetry)})
	if pb0.Digest().Equal(pb1.Digest()) || pb1.Digest().Equal(pb2.Digest()) {
		t.Fatal("Step.Retries 或 Step.RetryDelay 变更必须改变 Playbook.Digest")
	}
	gotStep, idx, ok := pb2.StepByID(s2.ID())
	if !ok || idx != 0 || gotStep.Retries() != 3 || !gotStep.RetryDelay().IsSome() {
		t.Fatalf("StepByID 克隆必须完整保留 Retries 与 RetryDelay: ok=%v idx=%d retries=%d", ok, idx, gotStep.Retries())
	}
	raw, err := pb2.CanonicalJSON()
	if err != nil {
		t.Fatalf("pb2.CanonicalJSON 失败: %v", err)
	}
	var rt Playbook
	if err := jsonv2.Unmarshal(raw, &rt); err != nil || !rt.Equal(pb2) || !rt.Digest().Equal(pb2.Digest()) {
		t.Fatalf("带重试元数据的 Playbook JSON 往返失败: err=%v raw=%s", err, raw)
	}
	rawZero, _ := jsonv2.Marshal(s0, jsonv2.Deterministic(true))
	if strings.Contains(string(rawZero), "retries") || strings.Contains(string(rawZero), "retry_delay") {
		t.Fatalf("retries==0 时 JSON 不应冗余输出 retries/retry_delay: %s", rawZero)
	}
}
