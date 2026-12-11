package i18n

import (
	"errors"
	"strings"
	"testing"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
)

func TestCrossLayerDomainAndGateTemplates_BilingualParity(t *testing.T) {
	enLoc, zhLoc := mustLoadBilingualLocalizers(t)

	assertDomainLayerBilingualErrors(t, enLoc, zhLoc)
	assertInternalDomainStdlibPassthrough(t, enLoc, zhLoc)
	assertGateCustomNodeBilingualTemplates(t, enLoc, zhLoc)
}

func assertDomainLayerBilingualErrors(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()

	_, durErr := algebraic.ParseDuration("not-a-duration")
	cmdProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectCmd),
		Interpreter: execution.InterpreterCmd,
		Login:       execution.LoginModeDisabled,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile 失败: %v", err)
	}
	_, cmdScriptErr := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: cmdProf,
		Command: "echo hi",
	})
	_, hostIDErr := inventory.ParseHostID("bad/host")
	_, privPolicyErr := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:         inventory.PrivilegePolicyNone,
		NonInteractive: true,
	})
	profID, err := inventory.ParseProfileID("prod-base")
	if err != nil {
		t.Fatalf("ParseProfileID 失败: %v", err)
	}
	privRef, err := secret.NewRef("offline", "sudo-pw")
	if err != nil {
		t.Fatalf("secret.NewRef 失败: %v", err)
	}
	_, profilePrivErr := inventory.NewProfile(inventory.ProfileSpec{
		ID:                   profID,
		PrivilegePasswordRef: algebraic.Some(privRef),
	})
	_, prefixErr := netaddr.ParseIPPrefix("not-a-cidr")
	_, hostPortErr := netaddr.ParseHostPort("missing-port-host")
	_, originErr := option.ParseOriginKind("bogus-origin")
	_, remotePathErr := pathalg.ParseRemotePath("rel/bad\x00path")
	_, onErrPolicyErr := playbook.ParseOnErrorPolicy("bogus-policy")
	_, secretRefErr := secret.NewRef("", "ssh-key")
	_, riskErr := security.ParseRiskLevel("bogus-risk")

	cases := []crossLayerCase{
		{name: "domain/algebraic", err: durErr, wantZh: []string{"duration 无效", "not-a-duration"}, forbidZh: []string{"algebraic:", "invalid duration: not-a-duration"}},
		{name: "domain/execution/cmd_script", err: cmdScriptErr, wantZh: []string{"cmd.exe", "不支持", "PowerShell"}, forbidZh: []string{"does not support stdin script mode"}},
		{name: "domain/inventory", err: hostIDErr, wantZh: []string{"无效", "bad/host"}, forbidZh: []string{"inventory:", "invalid host_id"}},
		{name: "domain/inventory/privilege", err: privPolicyErr, wantZh: []string{"互斥", "privilege.none", "non_interactive"}, forbidZh: []string{"inventory:", "mutually exclusive"}},
		{
			name:     "domain/inventory/profile_priv_ref",
			err:      profilePrivErr,
			wantZh:   []string{"模板设置 privilege_password_ref", "显式声明提权策略"},
			forbidZh: []string{"inventory:", "requires an explicit privilege policy"},
		},
		{name: "domain/inventory/invalid_profile", err: inventory.ErrInvalidProfile, wantZh: []string{"复用模板实体"}, forbidZh: []string{"inventory:", "invalid Profile"}},
		{name: "domain/inventory/invalid_sync_source", err: inventory.ErrInvalidSyncSource, wantZh: []string{"同步来源元数据"}, forbidZh: []string{"inventory:", "invalid SyncSource"}},
		{name: "domain/inventory/invalid_adhoc_rule", err: inventory.ErrInvalidAdHocRule, wantZh: []string{"临时主机匹配规则"}, forbidZh: []string{"inventory:", "invalid AdHocRule"}},
		{name: "domain/netaddr/prefix", err: prefixErr, wantZh: []string{"无效", "not-a-cidr"}, forbidZh: []string{"netaddr:", "invalid prefix"}},
		{name: "domain/netaddr/invalid_prefix", err: netaddr.ErrInvalidPrefix, wantZh: []string{"IP CIDR 前缀"}, forbidZh: []string{"netaddr:", "invalid IP CIDR"}},
		{name: "domain/netaddr", err: hostPortErr, wantZh: []string{"地址 missing-port-host 必须符合"}, forbidZh: []string{"netaddr:", "must be in"}},
		{name: "domain/option", err: originErr, wantZh: []string{"未知的 origin", "bogus-origin"}, forbidZh: []string{"option:", "unknown origin"}},
		{name: "domain/pathalg", err: remotePathErr, wantZh: []string{"控制字符"}, forbidZh: []string{"pathalg:", "control characters"}},
		{name: "domain/playbook", err: onErrPolicyErr, wantZh: []string{"无效", "bogus-policy"}, forbidZh: []string{"playbook:", "invalid on_error"}},
		{name: "domain/secret", err: secretRefErr, wantZh: []string{"store 无效"}, forbidZh: []string{"secret:", "invalid store"}},
		{name: "domain/secret/empty_bearer", err: secret.ErrEmptyBearerToken, wantZh: []string{"Bearer 令牌为空"}, forbidZh: []string{"bearer token is empty"}},
		{name: "domain/secret/invalid_bearer", err: secret.ErrInvalidBearerToken, wantZh: []string{"Bearer 令牌包含空白、控制字符或超过最大长度"}, forbidZh: []string{"bearer token contains"}},
		{name: "domain/security", err: riskErr, wantZh: []string{"无效", "bogus-risk"}, forbidZh: []string{"security:", "invalid risk_level"}},
	}
	for _, tc := range cases {
		assertCrossLayerParity(t, tc, enLoc, zhLoc)
	}
}

func assertInternalDomainStdlibPassthrough(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	_, dialectErr := execution.ParseLaunchDialect("bogus-dialect")
	_, fsmErr := fsm.ParseApprovalPhase("bogus-phase")
	_, digestErr := plan.ParsePlanDigest("not-a-digest")
	for _, tc := range []struct {
		name     string
		err      error
		sentinel error
	}{
		{"domain/execution/parse_dialect", dialectErr, execution.ErrInvalidLaunchDialect},
		{"domain/fsm/parse_phase", fsmErr, fsm.ErrInvalidState},
		{"domain/plan/parse_digest", digestErr, plan.ErrInvalidDigest},
	} {
		if tc.err == nil || !errors.Is(tc.err, tc.sentinel) {
			t.Fatalf("%s: 期望匹配哨兵 %v, 实际=%v", tc.name, tc.sentinel, tc.err)
		}
		if gotEn, gotZh := enLoc.RenderError(tc.err), zhLoc.RenderError(tc.err); gotEn != tc.err.Error() || gotZh != tc.err.Error() {
			t.Fatalf("%s: 内部标准库错误应原样透传: en=%q zh=%q raw=%q", tc.name, gotEn, gotZh, tc.err.Error())
		}
	}
}

func assertGateCustomNodeBilingualTemplates(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()

	gateApprovalSentinel := domi18n.Sentinel(domi18n.KeyGateApprovalRequired)
	gateApprovalCanceled := domi18n.Sentinel(domi18n.KeyGateApprovalCanceled)
	gateApprovalRejected := domi18n.Sentinel(domi18n.KeyGateApprovalRejected)
	portsChannelUnavail := domi18n.Sentinel(domi18n.KeyPortsApprovalChannelUnavailable)
	engineApprovalSentinel := domi18n.Sentinel(domi18n.KeyEngineApprovalReq)
	engineApprovalRejected := domi18n.Sentinel(domi18n.KeyEngineApprovalReject)
	gatePanicSentinel := domi18n.Sentinel(domi18n.KeyGateOperationPanicked)
	ucAutoUncertain := domi18n.Sentinel(domi18n.KeyUCAutoUncertainOutcome)
	engineOutcomeUnknown := domi18n.Sentinel(domi18n.KeyEngineOutcomeUnknown)

	mappedApprovalUnavail := domi18n.WrapSentinel(
		engineApprovalSentinel,
		domi18n.WrapSentinel(gateApprovalSentinel, portsChannelUnavail),
		gateApprovalSentinel,
	)
	mappedApprovalCanceled := domi18n.WrapSentinel(
		engineApprovalRejected,
		domi18n.WrapSentinel(gateApprovalRejected, gateApprovalCanceled),
		gateApprovalRejected,
	)

	outcomeNode := &customLocalizableError{
		msg:   domi18n.NewMessage(domi18n.KeyGateExecutionOutcome, domi18n.Str("outcome", "unknown")),
		cause: domi18n.WrapSentinel(ucAutoUncertain, errors.New("transport reset")),
	}
	mappedOutcome := domi18n.WrapSentinel(engineOutcomeUnknown, outcomeNode, ucAutoUncertain)

	panicNode := &customLocalizableError{
		sentinel: gatePanicSentinel,
		msg:      domi18n.NewMessage(domi18n.KeyGateOpPanickedDetail, domi18n.BoundStr("panic", "nil-deref")),
	}
	invalidOutcomeNode := &customLocalizableError{msg: domi18n.NewMessage(domi18n.KeyGateInvalidOutcome)}
	invalidPanicNode := &customLocalizableError{msg: domi18n.NewMessage(domi18n.KeyGateOperationPanicked)}
	blockedCmdNode := &customLocalizableError{msg: domi18n.NewMessage(domi18n.KeyGateReasonBlockedCommand)}
	legacyConfigNode := &customLocalizableError{msg: domi18n.NewMessage(domi18n.KeyUCDoctorLegacyConfigDetected)}
	adhocMissingProfNode := &customLocalizableError{msg: domi18n.NewMessage(
		domi18n.KeyUCInvAdHocProfileMissing,
		domi18n.BoundStr("rule", "corp-net"),
		domi18n.BoundStr("host", "10.20.1.5"),
		domi18n.BoundStr("profile", "prod-bastion"),
	)}
	doctorAdHocMissingNode := &customLocalizableError{msg: domi18n.NewMessage(
		domi18n.KeyUCDoctorAdHocRuleMissingProfile,
		domi18n.BoundStr("rule", "corp-net"),
		domi18n.BoundStr("profile", "prod-bastion"),
	)}

	cases := []crossLayerCase{
		{
			name:     "gate/ApprovalChannelUnavailable+engine",
			err:      mappedApprovalUnavail,
			wantZh:   []string{"操作需要人工审批确认", "当前环境缺少受信任的人工审批通道"},
			forbidZh: []string{"engine:", "gate:", "ports:", "approval channel is unavailable"},
		},
		{
			name:     "gate/ApprovalCanceled+engine",
			err:      mappedApprovalCanceled,
			wantZh:   []string{"操作者拒绝了审批确认", "操作员取消了审批确认请求"},
			forbidZh: []string{"engine:", "gate:", "operator canceled approval"},
		},
		{
			name:     "gate/OutcomeError+engine",
			err:      mappedOutcome,
			wantZh:   []string{"副作用终态未知", "执行终态=unknown", "transport reset"},
			forbidZh: []string{"engine:", "gate:", "usecase/automation:", "execution outcome="},
		},
		{
			name:     "gate/OperationPanicError",
			err:      panicNode,
			wantZh:   []string{"授权回调发生 panic", "nil-deref"},
			forbidZh: []string{"gate:", "authorized callback panicked"},
		},
		{
			name:     "gate/OutcomeError-invalid",
			err:      invalidOutcomeNode,
			wantZh:   []string{"无效的执行终态"},
			forbidZh: []string{"gate:", "invalid ExecutionOutcome"},
		},
		{
			name:     "gate/OperationPanicError-invalid",
			err:      invalidPanicNode,
			wantZh:   []string{"授权回调发生 panic"},
			forbidZh: []string{"gate:", "authorized callback panicked"},
		},
		{
			name:     "gate/reason-blocked-command",
			err:      blockedCmdNode,
			wantZh:   []string{"禁用模式"},
			forbidZh: []string{"command matched blocked pattern"},
		},
		{
			name:     "doctor/legacy-config-detected",
			err:      legacyConfigNode,
			wantZh:   []string{"旧版配置文件", "xops-migrate"},
			forbidZh: []string{"legacy configuration file detected"},
		},
		{
			name:     "inventory/adhoc-profile-missing",
			err:      adhocMissingProfNode,
			wantZh:   []string{"临时主机规则", "corp-net", "10.20.1.5", "prod-bastion"},
			forbidZh: []string{"matched host", "does not exist"},
		},
		{
			name:     "doctor/adhoc-rule-missing-profile",
			err:      doctorAdHocMissingNode,
			wantZh:   []string{"临时主机规则", "corp-net", "prod-bastion"},
			forbidZh: []string{"references missing profile"},
		},
	}
	for _, tc := range cases {
		assertCrossLayerParity(t, tc, enLoc, zhLoc)
	}
}

type crossLayerCase struct {
	name     string
	err      error
	wantZh   []string
	forbidZh []string
}

func assertCrossLayerParity(t *testing.T, tc crossLayerCase, enLoc, zhLoc *Localizer) {
	t.Helper()
	if tc.err == nil {
		t.Fatalf("%s: 期望非 nil 错误", tc.name)
	}
	enText := enLoc.RenderError(tc.err)
	if enText != tc.err.Error() {
		t.Fatalf("%s: EN RenderError 与 err.Error() 不等价:\nRenderError: %q\nerr.Error(): %q", tc.name, enText, tc.err.Error())
	}
	if containsForbiddenCJKRune(enText) {
		t.Fatalf("%s: EN 输出不得包含 CJK/全角字符: %q", tc.name, enText)
	}

	zhText := zhLoc.RenderError(tc.err)
	if !containsHanRune(zhText) {
		t.Fatalf("%s: ZH 输出应为自然简体中文（缺少汉字）: %q", tc.name, zhText)
	}
	if hasRawPlaceholderToken(zhText) {
		t.Fatalf("%s: ZH 输出残留未替换占位符: %q", tc.name, zhText)
	}
	for _, want := range tc.wantZh {
		if !strings.Contains(zhText, want) {
			t.Fatalf("%s: ZH 输出缺少 %q: got=%q", tc.name, want, zhText)
		}
	}
	for _, forbid := range tc.forbidZh {
		if strings.Contains(zhText, forbid) {
			t.Fatalf("%s: ZH 输出泄露英文错误模板 %q: got=%q", tc.name, forbid, zhText)
		}
	}
}

func containsForbiddenCJKRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || (r >= 0x3000 && r <= 0x303F) || (r >= 0xFF00 && r <= 0xFFEF) {
			return true
		}
	}
	return false
}

func containsHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func hasRawPlaceholderToken(s string) bool {
	for i := range len(s) {
		if s[i] != '{' {
			continue
		}
		if end := strings.IndexByte(s[i+1:], '}'); end > 0 && isPlaceholderIdent(s[i+1:i+1+end]) {
			return true
		}
	}
	return false
}

func isPlaceholderIdent(k string) bool {
	if len(k) == 0 || len(k) > domi18n.MaxParamKeyBytes {
		return false
	}
	for i := range len(k) {
		c := k[i]
		isBase := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		isSep := i > 0 && (c == '.' || c == '-')
		if !isBase && !isSep {
			return false
		}
	}
	return true
}

func TestHasRawPlaceholderToken_AlignedWithParamKeyCharset(t *testing.T) {
	positives := []string{
		"missing {host}",
		"missing {node.id}",
		"missing {retry-count}",
		"missing {0_a.b-c}",
	}
	for _, s := range positives {
		if !hasRawPlaceholderToken(s) {
			t.Errorf("hasRawPlaceholderToken(%q) = false, 期望 true", s)
		}
	}
	negatives := []string{
		"no placeholder",
		"bad {.leading_dot}",
		"bad {-leading_dash}",
		"bad {}",
		"bad {a b}",
		"bad {" + strings.Repeat("a", domi18n.MaxParamKeyBytes+1) + "}",
	}
	for _, s := range negatives {
		if hasRawPlaceholderToken(s) {
			t.Errorf("hasRawPlaceholderToken(%q) = true, 期望 false", s)
		}
	}
}
