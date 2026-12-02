package option_test

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

// TestFourSlotPolicyPriorityAndOriginAdHocNodeClamp 验证 ADR-021 四槽优先级（CLI > Node > Profile > Global > Default）、
// OriginAdHoc 节点槽位静默钳位、废弃 Canonicalize* / OpenSSH Origin 拒绝与 WithoutEntityTargetAndProxyFields 剥离边界。
func TestFourSlotPolicyPriorityAndOriginAdHocNodeClamp(t *testing.T) {
	assertRemovedCanonicalizeAndOriginRejected(t)
	assertFourSlotPriorityManagedAndAdHoc(t)
	assertWithoutEntityTargetAndProxyFieldsPreserves47Keys(t)
}

func assertRemovedCanonicalizeAndOriginRejected(t *testing.T) {
	t.Helper()
	removedDirectives := []string{
		"CanonicalizeHostname yes",
		"CanonicalizeHostname always",
		"CanonicalDomains corp.local",
		"CanonicalizeMaxDots 1",
		"CanonicalizeFallbackLocal yes",
		"CanonicalizePermittedCNAMEs *.a:*.b",
		"canonicalize_hostname yes",
		"canonical_domains corp.local",
		"canonicalize_max_dots 2",
		"canonicalize_fallback_local no",
		"canonicalize_permitted_cnames *.a:*.b",
	}
	for _, raw := range removedDirectives {
		if _, err := option.ParseOption(raw); !errors.Is(err, option.ErrUnknownOption) {
			t.Fatalf("ADR-021 废弃指令 %q 应返回 ErrUnknownOption，实际=%v", raw, err)
		}
	}
	for _, badOrigin := range []string{"openssh_virtual", "openssh_derived", "invalid", ""} {
		if _, err := option.ParseOriginKind(badOrigin); !errors.Is(err, option.ErrInvalidOrigin) {
			t.Fatalf("ADR-021 废弃或非法 OriginKind %q 应返回 ErrInvalidOrigin，实际=%v", badOrigin, err)
		}
	}
	if !option.OriginManaged.IsPersistedInventory() || option.OriginAdHoc.IsPersistedInventory() || option.OriginInvalid.IsPersistedInventory() {
		t.Fatal("IsPersistedInventory 必须仅对 OriginManaged 返回 true")
	}
}

func assertFourSlotPriorityManagedAndAdHoc(t *testing.T) {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("10.0.0.5:22")
	cliOpts, err := option.ParseOptionLayer("ConnectTimeout 5s", "SendEnv CLI_VAR")
	if err != nil {
		t.Fatalf("ParseOptionLayer(cli) 失败: %v", err)
	}
	nodeOpts, err := option.ParseOptionLayer(
		"ConnectTimeout 10s",
		"ServerAliveInterval 15s",
		"ForwardAgent /tmp/node-agent.sock",
		"BatchMode yes",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer(node) 失败: %v", err)
	}
	profileOpts, err := option.ParseOptionLayer(
		"ServerAliveInterval 20s",
		"ServerAliveCountMax 5",
		"ForwardAgent /tmp/profile-agent.sock",
		"ProxyCommand ssh -W %h:%p bastion.internal",
		"PermitLocalCommand yes",
		"LocalCommand echo %T",
		"ControlMaster auto",
		"ControlPath ~/.xops/cm-%C",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer(profile) 失败: %v", err)
	}
	globalOpts, err := option.ParseOptionLayer(
		"ServerAliveCountMax 9",
		"StrictHostKeyChecking yes",
		"AddressFamily inet6",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer(global) 失败: %v", err)
	}

	polManaged, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, cliOpts, nodeOpts, profileOpts, globalOpts)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginManaged) 失败: %v", err)
	}
	assertManagedFourSlotResult(t, polManaged)

	polAdHoc, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, cliOpts, nodeOpts, profileOpts, globalOpts)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginAdHoc) 失败: %v", err)
	}
	assertAdHocFourSlotResult(t, polAdHoc)
	// 验证 OriginAdHoc 传入非零 nodeOpts 与传入 UnsetOptionLayer 完全等价。
	polAdHocUnsetNode, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, cliOpts, option.UnsetOptionLayer(), profileOpts, globalOpts)
	if err != nil || !polAdHoc.Equal(polAdHocUnsetNode) {
		t.Fatalf("OriginAdHoc 必须将 nodeOpts 槽位钳位为 Unset: err=%v equal=%v", err, polAdHoc.Equal(polAdHocUnsetNode))
	}
}

func assertManagedFourSlotResult(t *testing.T, pol option.EffectivePolicy) {
	t.Helper()
	ct, hasCT := pol.ConnectTimeout().Get()
	if !hasCT || ct.Std().Seconds() != 5 {
		t.Fatalf("OriginManaged CLI 槽位 ConnectTimeout 未胜出: has=%v dur=%v", hasCT, ct)
	}
	if pol.ServerAliveInterval().Std().Seconds() != 15 || !pol.BatchMode() ||
		pol.ForwardAgentSpec().Path() != "/tmp/node-agent.sock" {
		t.Fatalf("OriginManaged Node 槽位未覆盖 Profile: sai=%v batch=%v fa=%q", pol.ServerAliveInterval(), pol.BatchMode(), pol.ForwardAgentSpec().Path())
	}
	if pol.ServerAliveCountMax() != 5 || !pol.Control().IsEnabled() || !pol.PermitLocalCommand() || !pol.LocalCommand().IsSome() {
		t.Fatalf("OriginManaged Profile 槽位未覆盖 Global: sacm=%d ctrl=%v", pol.ServerAliveCountMax(), pol.Control().IsEnabled())
	}
	if pol.StrictHostKeyChecking() != option.StrictHostKeyCheckingYes || pol.AddressFamily() != option.AddressFamilyInet6 {
		t.Fatalf("OriginManaged Global 槽位未生效: shk=%v af=%v", pol.StrictHostKeyChecking(), pol.AddressFamily())
	}
}

func assertAdHocFourSlotResult(t *testing.T, pol option.EffectivePolicy) {
	t.Helper()
	ct, hasCT := pol.ConnectTimeout().Get()
	if !hasCT || ct.Std().Seconds() != 5 {
		t.Fatalf("OriginAdHoc CLI 槽位 ConnectTimeout 未胜出: has=%v dur=%v", hasCT, ct)
	}
	if pol.ServerAliveInterval().Std().Seconds() != 20 || pol.BatchMode() ||
		pol.ForwardAgentSpec().Path() != "/tmp/profile-agent.sock" {
		t.Fatalf("OriginAdHoc 必须忽略 nodeOpts 并回落 Profile: sai=%v batch=%v fa=%q", pol.ServerAliveInterval(), pol.BatchMode(), pol.ForwardAgentSpec().Path())
	}
	if pol.ServerAliveCountMax() != 5 || !pol.Control().IsEnabled() ||
		pol.StrictHostKeyChecking() != option.StrictHostKeyCheckingYes || pol.AddressFamily() != option.AddressFamilyInet6 {
		t.Fatalf("OriginAdHoc Profile/Global 槽位异常: sacm=%d shk=%v af=%v", pol.ServerAliveCountMax(), pol.StrictHostKeyChecking(), pol.AddressFamily())
	}
	if _, ok := pol.Proxy().(*option.ProxyCommandSpec); !ok {
		t.Fatalf("OriginAdHoc 应完整继承 Profile 槽位的 ProxyCommand，实际=%T", pol.Proxy())
	}
}

func assertWithoutEntityTargetAndProxyFieldsPreserves47Keys(t *testing.T) {
	t.Helper()
	specs := option.RegisteredOptionSpecs()
	if len(specs) != 52 {
		t.Fatalf("RegisteredOptionSpecs() 期望 52 项，实际 %d", len(specs))
	}
	strippedKeys := map[option.OptionKey]bool{
		option.KeyHostName:     true,
		option.KeyPort:         true,
		option.KeyUser:         true,
		option.KeyProxyJump:    true,
		option.KeyProxyCommand: true,
	}
	preservedCount := 0
	for _, sp := range specs {
		if !strippedKeys[sp.Key] {
			preservedCount++
		}
	}
	if preservedCount != 47 {
		t.Fatalf("剥离 4 项主字段（5 键）后应保留 47 项选项键，实际 %d", preservedCount)
	}
	layer, err := option.ParseOptionLayer(
		"HostName 10.0.0.1", "Port 2222", "User alice", "ProxyJump bastion.internal",
		"ControlMaster auto", "ServerAliveInterval 30s", "ForwardAgent yes",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer 失败: %v", err)
	}
	cleaned := layer.WithoutEntityTargetAndProxyFields()
	if _, forbidden := cleaned.FirstNodeForbiddenOptionField(); forbidden {
		t.Fatal("WithoutEntityTargetAndProxyFields 必须清除全部 4 项节点/Profile 禁止字段")
	}
	if cleaned.Control().Master() != option.ControlMasterAuto || cleaned.ServerAliveInterval().IsNone() || !cleaned.ForwardAgent().OrElse(false) {
		t.Fatal("WithoutEntityTargetAndProxyFields 不得误删非实体主字段选项")
	}
}

// TestForwardAgentSpecFourStateAndCompat 验证 A2 4 态 ForwardAgentSpec、渐进兼容 API 与 JSON 布尔/字符串双兼容编解码。
func TestForwardAgentSpecFourStateAndCompat(t *testing.T) {
	var zero option.ForwardAgentSpec
	if zero.IsValid() || zero.IsEnabled() || zero.Kind() != option.ForwardAgentUnset {
		t.Fatalf("零值 ForwardAgentSpec 必须无效且关闭: valid=%v en=%v kind=%v", zero.IsValid(), zero.IsEnabled(), zero.Kind())
	}
	assertForwardAgentParseAndMethods(t)
	assertForwardAgentLayerCompatAndJSON(t)
}

func assertForwardAgentParseAndMethods(t *testing.T) {
	t.Helper()
	dis, err := option.ParseForwardAgent("no")
	if err != nil || !dis.IsDisabled() || dis.IsEnabled() || dis.String() != "no" {
		t.Fatalf("ParseForwardAgent(no) 异常: %v %v", dis, err)
	}
	def, err := option.ParseForwardAgent("YES")
	if err != nil || !def.IsDefault() || !def.IsEnabled() || def.String() != "yes" {
		t.Fatalf("ParseForwardAgent(YES) 异常: %v %v", def, err)
	}
	envSpec, err := option.ParseForwardAgent("$CUSTOM_AGENT_SOCK")
	if err != nil || !envSpec.IsCustomPath() || !envSpec.IsEnabled() || !envSpec.IsEnvVar() || envSpec.EnvVarName() != "CUSTOM_AGENT_SOCK" {
		t.Fatalf("ParseForwardAgent($ENV) 异常: %v %v", envSpec, err)
	}
	pathSpec, err := option.ParseForwardAgent("~/.ssh/corp-agent.sock")
	if err != nil || !pathSpec.IsCustomPath() || !pathSpec.IsEnabled() || pathSpec.IsEnvVar() || pathSpec.Path() != "~/.ssh/corp-agent.sock" {
		t.Fatalf("ParseForwardAgent(path) 异常: %v %v", pathSpec, err)
	}
	tplSpec, err := option.ParseForwardAgent("${XDG_RUNTIME_DIR}/ssh-agent.sock")
	if err != nil || !tplSpec.IsCustomPath() || !tplSpec.IsEnabled() || tplSpec.IsEnvVar() {
		t.Fatalf("ParseForwardAgent(${ENV}/path) 异常: %v %v", tplSpec, err)
	}
	for _, bad := range []string{"", "none", "$1BAD", "${1BAD}", "${UNCLOSED", "/bad/%Z.sock", "/bad\npath"} {
		if _, err := option.ParseForwardAgent(bad); !errors.Is(err, option.ErrInvalidOption) {
			t.Fatalf("非法 ForwardAgent %q 应拒绝，实际=%v", bad, err)
		}
	}
}

func assertForwardAgentLayerCompatAndJSON(t *testing.T) {
	t.Helper()
	pathSpec, _ := option.ParseForwardAgent("/run/user/1000/corp.sock")
	lBoolTrue := option.UnsetOptionLayer().WithForwardAgent(true)
	lBoolFalse := option.UnsetOptionLayer().WithForwardAgent(false)
	lCustom := option.UnsetOptionLayer().WithForwardAgentSpec(pathSpec)

	if v, ok := lBoolTrue.ForwardAgent().Get(); !ok || !v {
		t.Fatal("WithForwardAgent(true) 兼容访问器应返回 Some(true)")
	}
	if v, ok := lBoolFalse.ForwardAgent().Get(); !ok || v {
		t.Fatal("WithForwardAgent(false) 兼容访问器应返回 Some(false)")
	}
	if v, ok := lCustom.ForwardAgent().Get(); !ok || !v {
		t.Fatal("CustomPath 在 bool 兼容视图中应映射为 Some(true)")
	}
	if sp, ok := lCustom.ForwardAgentSpec().Get(); !ok || !sp.Equal(pathSpec) {
		t.Fatal("ForwardAgentSpec 访问器未保留 CustomPath")
	}
	// JSON 兼容解码旧 bool（true/false）与字符串形式，并拒绝非法 JSON 类型。
	for _, tc := range []struct {
		raw  string
		kind option.ForwardAgentKind
		en   bool
	}{
		{`{"forward_agent":true}`, option.ForwardAgentDefault, true},
		{`{"forward_agent":false}`, option.ForwardAgentDisabled, false},
		{`{"forward_agent":"yes"}`, option.ForwardAgentDefault, true},
		{`{"forward_agent":"no"}`, option.ForwardAgentDisabled, false},
		{`{"forward_agent":"$MY_SOCK"}`, option.ForwardAgentCustomPath, true},
		{`{"forward_agent":"/tmp/agent.sock"}`, option.ForwardAgentCustomPath, true},
	} {
		var dec option.OptionLayer
		if err := jsonv2.Unmarshal([]byte(tc.raw), &dec); err != nil {
			t.Fatalf("解码 %s 失败: %v", tc.raw, err)
		}
		sp, ok := dec.ForwardAgentSpec().Get()
		if !ok || sp.Kind() != tc.kind || sp.IsEnabled() != tc.en {
			t.Fatalf("解码 %s 语义异常: ok=%v kind=%v en=%v", tc.raw, ok, sp.Kind(), sp.IsEnabled())
		}
	}
	var badLayer option.OptionLayer
	if err := jsonv2.Unmarshal([]byte(`{"forward_agent":123}`), &badLayer); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("非 bool/string 的 forward_agent JSON 应拒绝，实际=%v", err)
	}
}

// TestTwoStageZeroShellCommandParser 验证 E3+C2 两阶段零 Shell 解析器（元字符拦截、引号上下文、exec 剥离、单遍防注入与 %T 边界）。
func TestTwoStageZeroShellCommandParser(t *testing.T) {
	assertStage1ShellMetaBlocked(t)
	assertStage1ExecStripAndQuotes(t)
	assertWholeLineCommandParityWithStage1(t)
	assertBackslashWindowsUNCAndRootHome(t)
	assertStage2NoResplitAndNoDoubleExpand(t)
	assertTunnelTokenLocalOnlyAndExecutable(t)
}

func testTokenCtx() option.TokenContext {
	return option.TokenContext{
		LocalHost: "workstation.corp.local", TargetHost: "db01.internal", Port: 2222,
		RemoteUser: "deploy", OriginalHost: "db01", LocalUser: "alice", LocalUID: "1000",
		HomeDir: "/home/alice smith", JumpHost: "bastion.corp", TunnelDevice: "tun0",
	}
}

func mustProxyCmd(t *testing.T, raw string) option.SanitizedCmd {
	t.Helper()
	cmd, err := option.NewProxySanitizedCmd(raw)
	if err != nil {
		t.Fatalf("NewProxySanitizedCmd(%q) 失败: %v", raw, err)
	}
	return cmd
}

func mustLocalCmd(t *testing.T, raw string) option.SanitizedCmd {
	t.Helper()
	cmd, err := option.NewLocalSanitizedCmd(raw)
	if err != nil {
		t.Fatalf("NewLocalSanitizedCmd(%q) 失败: %v", raw, err)
	}
	return cmd
}

func assertStage1ShellMetaBlocked(t *testing.T) {
	t.Helper()
	cases := []struct {
		raw  string
		meta string
	}{
		{"nc %h %p | logger", "|"},
		{"nc %h %p && echo ok", "&&"},
		{"nc %h %p || true", "||"},
		{"echo hi; id", ";"},
		{"echo hi > /tmp/out", ">"},
		{"cat < /etc/passwd", "<"},
		{"echo `whoami`", "`"},
		{"echo $(whoami)", "$("},
		{"sleep 1 &", "&"},
	}
	for _, tc := range cases {
		_, err := option.ParseProxyCommandTemplate(mustProxyCmd(t, tc.raw))
		if !errors.Is(err, option.ErrInvalidProxyRoute) {
			t.Fatalf("ProxyCommand(%q) 期望包装 ErrInvalidProxyRoute，实际=%v", tc.raw, err)
		}
		assertShellMetaDiagnostic(t, err, tc.meta)

		_, err = option.ParseLocalCommandTemplate(mustLocalCmd(t, tc.raw))
		if !errors.Is(err, option.ErrInvalidOption) {
			t.Fatalf("LocalCommand(%q) 期望包装 ErrInvalidOption，实际=%v", tc.raw, err)
		}
		assertShellMetaDiagnostic(t, err, tc.meta)
	}
	// 显式包装为 sh -c '...' 时单引号内元字符允许通过阶段 1 与阶段 2。
	argv, err := option.ExpandProxyCommand(mustProxyCmd(t, "sh -c 'nc %h %p | cat'"), testTokenCtx(), nil)
	if err != nil || !slices.Equal(argv, []string{"sh", "-c", "nc db01.internal 2222 | cat"}) {
		t.Fatalf("显式 sh -c '...' 应通过两阶段解析: argv=%q err=%v", argv, err)
	}
}

func assertShellMetaDiagnostic(t *testing.T, err error, meta string) {
	t.Helper()
	node, ok := i18n.InspectNode(err)
	if !ok || node.Message.ID() != i18n.KeyOptionShellMetaForbidden {
		t.Fatalf("期望结构化消息 ID=%s，实际 ok=%v err=%v", i18n.KeyOptionShellMetaForbidden, ok, err)
	}
	if !strings.Contains(err.Error(), "sh -c") || !strings.Contains(err.Error(), meta) {
		t.Fatalf("错误诊断应包含元字符 %q 及 sh -c 建议，实际=%q", meta, err.Error())
	}
}

func assertStage1ExecStripAndQuotes(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	env := func(k string) (string, bool) {
		m := map[string]string{"PROXY": "gw.corp", "ARG": "two words $OTHER %h"}
		v, ok := m[k]
		return v, ok
	}
	// 行首未加引号 exec 剥离（仅当后续仍有词元）。
	got, err := option.ExpandProxyCommand(mustProxyCmd(t, "exec ssh -W %h:%p $PROXY"), ctx, env)
	if err != nil || !slices.Equal(got, []string{"ssh", "-W", "db01.internal:2222", "gw.corp"}) {
		t.Fatalf("行首裸 exec 剥离异常: got=%q err=%v", got, err)
	}
	// 加引号的 'exec' / "exec"、大写 EXEC 与单独 exec 均不得被剥离。
	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{`'exec' ssh -W %h:%p gw`, []string{"exec", "ssh", "-W", "db01.internal:2222", "gw"}},
		{`"exec" ssh -W %h:%p gw`, []string{"exec", "ssh", "-W", "db01.internal:2222", "gw"}},
		{`EXEC ssh -W %h:%p gw`, []string{"EXEC", "ssh", "-W", "db01.internal:2222", "gw"}},
		{`exec`, []string{"exec"}},
	} {
		argv, err := option.ExpandProxyCommand(mustProxyCmd(t, tc.raw), ctx, env)
		if err != nil || !slices.Equal(argv, tc.want) {
			t.Fatalf("ExpandProxyCommand(%q) 异常: got=%q want=%q err=%v", tc.raw, argv, tc.want, err)
		}
	}
	// 双引号内保留 Windows 路径反斜杠且允许 \" / \\ / \$，单引号内禁止 $VAR 与 ~ 展开但保留 % 展开。
	argv, err := option.ExpandLocalCommand(mustLocalCmd(t, `"C:\Program Files\bin\tool.exe" "\$KEEP" '$PROXY' '~/lit' ~/bin/%u`), ctx, env)
	want := []string{`C:\Program Files\bin\tool.exe`, `$KEEP`, `$PROXY`, `~/lit`, `/home/alice smith/bin/alice`}
	if err != nil || !slices.Equal(argv, want) {
		t.Fatalf("引号/转义/波浪号展开异常: got=%q want=%q err=%v", argv, want, err)
	}
}

func assertStage2NoResplitAndNoDoubleExpand(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	ctx.HomeDir = "/home/alice $EVIL %p"
	env := func(k string) (string, bool) {
		m := map[string]string{"EVIL": "PWNED", "VAL": "alpha beta $EVIL %h", "BAD": "bad\nline"}
		v, ok := m[k]
		return v, ok
	}
	// %d 展开结果包含空格、$EVIL 与 %p：绝不二次分词、绝不二次展开 $EVIL 或 %p！
	argv, err := option.ExpandLocalCommand(mustLocalCmd(t, `notify --home=%d --env=${VAL} ~`), ctx, env)
	want := []string{"notify", "--home=/home/alice $EVIL %p", "--env=alpha beta $EVIL %h", "/home/alice $EVIL %p"}
	if err != nil || !slices.Equal(argv, want) {
		t.Fatalf("单遍无重叠展开违例: got=%q want=%q err=%v", argv, want, err)
	}
	// 环境变量含控制字符或畸形 ${...} 必须失败关闭。
	for _, bad := range []string{"echo $BAD", "echo ${}", "echo ${1INVALID}", "echo ${UNCLOSED"} {
		if _, err := option.ExpandLocalCommand(mustLocalCmd(t, bad), ctx, env); !errors.Is(err, option.ErrInvalidOption) {
			t.Fatalf("非法环境展开 %q 应拒绝，实际=%v", bad, err)
		}
	}
}

func assertTunnelTokenLocalOnlyAndExecutable(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	// LocalCommand 放行 %T，ProxyCommand 严格拒绝 %T。
	argv, err := option.ExpandLocalCommand(mustLocalCmd(t, "ip link set %T up"), ctx, nil)
	if err != nil || !slices.Equal(argv, []string{"ip", "link", "set", "tun0", "up"}) {
		t.Fatalf("LocalCommand %%T 展开失败: argv=%q err=%v", argv, err)
	}
	if _, err := option.ParseProxyCommandTemplate(mustLocalCmd(t, "nc %h %p %T")); !errors.Is(err, option.ErrInvalidProxyRoute) {
		t.Fatalf("ProxyCommand 必须拒绝 %%T，实际=%v", err)
	}
	if _, err := option.ParseProxyCommand("nc %h %p %T"); !errors.Is(err, option.ErrInvalidProxyRoute) {
		t.Fatalf("ParseProxyCommand 必须拒绝 %%T，实际=%v", err)
	}
	// LocalCommand %T 在 TunnelDevice 为空或含控制字符时失败关闭。
	ctxEmptyTun := ctx
	ctxEmptyTun.TunnelDevice = ""
	if _, err := option.ExpandLocalCommand(mustLocalCmd(t, "ip link set %T up"), ctxEmptyTun, nil); !errors.Is(err, option.ErrInvalidPercentInput) {
		t.Fatalf("空 TunnelDevice 展开 %%T 应返回 ErrInvalidPercentInput，实际=%v", err)
	}
	ctxBadTun := ctx
	ctxBadTun.TunnelDevice = "tun0\nrm"
	if _, err := option.ExpandLocalCommand(mustLocalCmd(t, "ip link set %T up"), ctxBadTun, nil); !errors.Is(err, option.ErrInvalidPercentInput) {
		t.Fatalf("含控制字符 TunnelDevice 应返回 ErrInvalidPercentInput，实际=%v", err)
	}
	// ExpandExecutable 仅展开 arg0（租约前冻结可执行文件）且 parse/expand 全路径禁止 arg0 含 %T。
	tpl, err := option.ParseLocalCommandTemplate(mustLocalCmd(t, "~/bin/setup-tun %T %h"))
	if err != nil {
		t.Fatalf("ParseLocalCommandTemplate 失败: %v", err)
	}
	arg0, err := tpl.ExpandExecutable(ctxEmptyTun, nil)
	if err != nil || arg0 != "/home/alice smith/bin/setup-tun" {
		t.Fatalf("ExpandExecutable 应在 TunnelDevice 尚未就绪时成功解析 arg0: arg0=%q err=%v", arg0, err)
	}
	assertLocalCommandArg0RejectsTunnelToken(t, ctx)
}

func assertLocalCommandArg0RejectsTunnelToken(t *testing.T, ctx option.TokenContext) {
	t.Helper()
	for _, badArg0 := range []string{
		"/bin/%T arg",
		"/usr/local/bin/hook-%T %h",
		"exec /usr/local/bin/hook-%T %h",
		`"/bin/%T" arg`,
		`'/bin/%T' arg`,
	} {
		if _, err := option.NewLocalSanitizedCmd(badArg0); !errors.Is(err, option.ErrInvalidOption) || !errors.Is(err, option.ErrInvalidPercentInput) {
			t.Fatalf("NewLocalSanitizedCmd(%q) 必须拒绝 arg0 含 %%T，实际=%v", badArg0, err)
		}
		if _, err := option.ParseOption("LocalCommand " + badArg0); !errors.Is(err, option.ErrInvalidOption) || !errors.Is(err, option.ErrInvalidPercentInput) {
			t.Fatalf("ParseOption(LocalCommand %q) 必须拒绝 arg0 含 %%T，实际=%v", badArg0, err)
		}
	}
	// 字面 %%T 在 arg0 中合法（展开为字面 %T），且加引号的 "exec" 作为 arg0 后参数放行 %T。
	litArgv, err := option.ExpandLocalCommand(mustLocalCmd(t, `/bin/hook-%%T %T`), ctx, nil)
	if err != nil || !slices.Equal(litArgv, []string{"/bin/hook-%T", "tun0"}) {
		t.Fatalf("arg0 字面 %%%%T 展开异常: argv=%q err=%v", litArgv, err)
	}
	quotedExecArgv, err := option.ExpandLocalCommand(mustLocalCmd(t, `"exec" %T`), ctx, nil)
	if err != nil || !slices.Equal(quotedExecArgv, []string{"exec", "tun0"}) {
		t.Fatalf(`加引号 "exec" %%T 展开异常: argv=%q err=%v`, quotedExecArgv, err)
	}
}

func assertWholeLineCommandParityWithStage1(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	env := func(k string) (string, bool) {
		m := map[string]string{"FOO": "EXPANDED", "HOME": "/home/ops"}
		v, ok := m[k]
		return v, ok
	}
	proxyCases := []struct {
		directive string
		wantRaw   string
		wantArgv  []string
	}{
		{`ProxyCommand "/opt/my proxy/bin"`, `"/opt/my proxy/bin"`, []string{"/opt/my proxy/bin"}},
		{`ProxyCommand "a\"b"`, `"a\"b"`, []string{`a"b`}},
		{`ProxyCommand echo \"hi\"`, `echo \"hi\"`, []string{"echo", `"hi"`}},
		{`ProxyCommand "a b"c %h`, `"a b"c %h`, []string{"a bc", "db01.internal"}},
		{`ProxyCommand "none"`, `"none"`, []string{"none"}},
	}
	for _, tc := range proxyCases {
		opt, err := option.ParseOption(tc.directive)
		if err != nil || opt.RawValue() != tc.wantRaw {
			t.Fatalf("ParseOption(%q) 失败或剥离引号: raw=%q err=%v", tc.directive, opt.RawValue(), err)
		}
		pc, ok := opt.Layer().Proxy().(*option.ProxyCommandSpec)
		if !ok {
			t.Fatalf("ParseOption(%q) 期望 ProxyCommandSpec，实际=%T", tc.directive, opt.Layer().Proxy())
		}
		argv, err := option.ExpandProxyCommand(pc.Command(), ctx, env)
		if err != nil || !slices.Equal(argv, tc.wantArgv) {
			t.Fatalf("ExpandProxyCommand(%q) 异常: got=%q want=%q err=%v", tc.directive, argv, tc.wantArgv, err)
		}
	}
	assertWholeLineLocalAndRemoteParity(t, ctx, env)
}

func assertWholeLineLocalAndRemoteParity(t *testing.T, ctx option.TokenContext, env func(string) (string, bool)) {
	t.Helper()
	localCases := []struct {
		directive string
		wantRaw   string
		wantArgv  []string
	}{
		{`LocalCommand "/Users/alice/My Scripts/notify.sh"`, `"/Users/alice/My Scripts/notify.sh"`, []string{"/Users/alice/My Scripts/notify.sh"}},
		{`LocalCommand '$FOO'`, `'$FOO'`, []string{"$FOO"}},
		{`LocalCommand '/opt/a;b/hook.sh'`, `'/opt/a;b/hook.sh'`, []string{"/opt/a;b/hook.sh"}},
		{`LocalCommand "/opt/a&b/hook.sh"`, `"/opt/a&b/hook.sh"`, []string{"/opt/a&b/hook.sh"}},
		{`LocalCommand "$HOME"/bin/setup.sh %T`, `"$HOME"/bin/setup.sh %T`, []string{"/home/ops/bin/setup.sh", "tun0"}},
		{`LocalCommand echo it\'s`, `echo it\'s`, []string{"echo", "it's"}},
	}
	for _, tc := range localCases {
		opt, err := option.ParseOption(tc.directive)
		if err != nil || opt.RawValue() != tc.wantRaw {
			t.Fatalf("ParseOption(%q) 失败或剥离引号: raw=%q err=%v", tc.directive, opt.RawValue(), err)
		}
		lc, hasLC := opt.Layer().LocalCommand().Get()
		if !hasLC {
			t.Fatalf("ParseOption(%q) 缺失 LocalCommand", tc.directive)
		}
		argv, err := option.ExpandLocalCommand(lc, ctx, env)
		if err != nil || !slices.Equal(argv, tc.wantArgv) {
			t.Fatalf("ExpandLocalCommand(%q) 异常: got=%q want=%q err=%v", tc.directive, argv, tc.wantArgv, err)
		}
	}
	// RemoteCommand 同样保留整行原样（含远端 Shell 元字符与单令牌引号）。
	for _, tc := range [][2]string{
		{`RemoteCommand echo hi; id`, `echo hi; id`},
		{`RemoteCommand '/opt/my script.sh'`, `'/opt/my script.sh'`},
		{`RemoteCommand echo it\'s`, `echo it\'s`},
	} {
		opt, err := option.ParseOption(tc[0])
		if err != nil || opt.RawValue() != tc[1] {
			t.Fatalf("ParseOption(%q) 异常: raw=%q want=%q err=%v", tc[0], opt.RawValue(), tc[1], err)
		}
	}
}

func assertBackslashWindowsUNCAndRootHome(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	env := func(k string) (string, bool) {
		if k == "PROXY" {
			return "gw.corp", true
		}
		return "", false
	}
	// 1. '%' 非反斜杠可转义字符：Windows 路径 C:\Users\%r\... 保留 '\' 且展开 %r；echo \%%T 与原始校验一致，绝不展开 %T。
	proxyCases := []struct {
		raw  string
		want []string
	}{
		{`C:\Users\%r\bin\connect.exe %h %p`, []string{`C:\Users\deploy\bin\connect.exe`, "db01.internal", "2222"}},
		{`echo \%%T \%%h`, []string{"echo", `\%T`, `\%h`}},
		{`\\server\share\proxy.exe %h %p`, []string{`\\server\share\proxy.exe`, "db01.internal", "2222"}},
	}
	for _, tc := range proxyCases {
		argv, err := option.ExpandProxyCommand(mustProxyCmd(t, tc.raw), ctx, env)
		if err != nil || !slices.Equal(argv, tc.want) {
			t.Fatalf("ExpandProxyCommand(%q) 异常: got=%q want=%q err=%v", tc.raw, argv, tc.want, err)
		}
	}
	if _, err := option.NewProxySanitizedCmd(`echo \%`); !errors.Is(err, option.ErrInvalidPercentInput) {
		t.Fatalf(`NewProxySanitizedCmd(echo \%%) 应拒绝孤立 %%，实际=%v`, err)
	}
	if _, err := option.NewLocalSanitizedCmd(`printf \%s %h`); !errors.Is(err, option.ErrInvalidPercentInput) {
		t.Fatalf(`NewLocalSanitizedCmd(printf %%s) 应拒绝非法 %%s，实际=%v`, err)
	}
	assertWindowsTildeUNCAndRootHomeLocal(t, ctx, env)
}

func assertWindowsTildeUNCAndRootHomeLocal(t *testing.T, ctx option.TokenContext, env func(string) (string, bool)) {
	t.Helper()
	// 2. '~' 仅在词元首部允许反斜杠转义；Windows 路径中段 \~\ 与 UNC 前缀均保持完整；POSIX \\ 转义语义保持完整。
	localCases := []struct {
		raw  string
		want []string
	}{
		{`C:\Temp\~work\tool.exe %T`, []string{`C:\Temp\~work\tool.exe`, "tun0"}},
		{`echo \~/foo \~ a\~b`, []string{"echo", "~/foo", "~", `a\~b`}},
		{`\\.\pipe\hook.exe %T`, []string{`\\.\pipe\hook.exe`, "tun0"}},
		{`\\?\C:\Tools\hook.exe %h`, []string{`\\?\C:\Tools\hook.exe`, "db01.internal"}},
		{`echo \\ \\"hi" \\'lo' \\$PROXY \\foo\ bar`, []string{"echo", `\`, `\hi`, `\lo`, `\gw.corp`, `\foo bar`}},
	}
	for _, tc := range localCases {
		argv, err := option.ExpandLocalCommand(mustLocalCmd(t, tc.raw), ctx, env)
		if err != nil || !slices.Equal(argv, tc.want) {
			t.Fatalf("ExpandLocalCommand(%q) 异常: got=%q want=%q err=%v", tc.raw, argv, tc.want, err)
		}
	}
	if _, err := option.ParseProxyCommandTemplate(mustProxyCmd(t, `echo \\; id`)); !errors.Is(err, option.ErrInvalidProxyRoute) {
		t.Fatalf(`echo \\; id 应仍被阶段 1 拦截未加引号分号，实际=%v`, err)
	}
	// 3. HomeDir=="/" 与 Windows 盘根 HomeDir==`C:\` 展开 ~/foo 或 ~\foo 不得产生双分隔符。
	rootCtx := ctx
	rootCtx.HomeDir = "/"
	argvRoot, err := option.ExpandLocalCommand(mustLocalCmd(t, `~/foo ~/ ~`), rootCtx, nil)
	if err != nil || !slices.Equal(argvRoot, []string{"/foo", "/", "/"}) {
		t.Fatalf("HomeDir==\"/\" 展开异常: got=%q err=%v", argvRoot, err)
	}
	winRootCtx := ctx
	winRootCtx.HomeDir = `C:\`
	argvWinRoot, err := option.ExpandLocalCommand(mustLocalCmd(t, `~\bin\tool.exe`), winRootCtx, nil)
	if err != nil || !slices.Equal(argvWinRoot, []string{`C:\bin\tool.exe`}) {
		t.Fatalf("HomeDir==`C:\\` 展开异常: got=%q err=%v", argvWinRoot, err)
	}
}
