package priv_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

const wantSuBootstrap = `x=$(LC_ALL=C awk "BEGIN{h=ARGV[1];for(a=3;a<ARGC;a++){s=ARGV[a];for(i=1;i<=length(s);i+=2)printf ARGV[2],(index(h,substr(s,i,1))-1)*16+index(h,substr(s,i+1,1))-1}printf ARGV[2],46;exit}" 0123456789abcdef %c "$@") && set -- && eval "unset x; ${x%.}"`

// TestEscalator_SuHexBootstrapZeroInjectionAndChunking 验证 formatSuWrapper 跨未知目标登录壳的纯 hex+awk 协议：
//   - 恒定引导器严格 0 单引号 / 0 反斜杠 / 0 感叹号 / 0 换行 / 0 回车；
//   - 覆盖 fish \' RCE 注入、反斜杠、感叹号、多行换行、UTF-8 多字节、尾部换行、退出码保活、$#==0 与 x 未泄露；
//   - 覆盖全部支持外层方言（Unknown/POSIX/Fish/Csh）与超长载荷（> 512 hex 字符）分片上限与无损往返解码。
func TestEscalator_SuHexBootstrapZeroInjectionAndChunking(t *testing.T) {
	defer goleak.VerifyNone(t)
	if strings.ContainsAny(wantSuBootstrap, "'\\!\n\r") {
		t.Fatalf("su 恒定引导器严禁含单引号/反斜杠/感叹号/换行/回车: %q", wantSuBootstrap)
	}
	esc, err := priv.NewEscalator(priv.Config{
		Entropy:          tck.NewDeterministicEntropy(95),
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewEscalator: %v", err)
	}
	targetUser, _ := option.ParseUsername("ops")

	adversarialCmd := strings.Join([]string{
		`printf '%s' 'fish_rce\'; touch /tmp/pwn #'`,
		`printf '%s' 'backslash\\and!bang'`,
		"printf '%s' '\xe4\xb8\xad\xe6\x96\x87UTF8'",
		`printf 'argc=%d;x=%s\n' "$#" "${x-UNSET}"`,
		`exit 42`,
	}, "\n") + "\n\n"

	for _, dialect := range []execution.LaunchDialect{
		execution.DialectUnknown,
		execution.DialectPOSIX,
		execution.DialectFish,
		execution.DialectCsh,
	} {
		t.Run("Adversarial_"+dialect.String(), func(t *testing.T) {
			verifySuAdversarialDialect(t, esc, targetUser, dialect, adversarialCmd)
		})
	}

	t.Run("OversizedPayloadChunksAtMost512HexChars", func(t *testing.T) {
		verifySuOversizedPayloadChunking(t, esc, targetUser)
	})
}

func verifySuAdversarialDialect(t *testing.T, esc *priv.Escalator, targetUser option.Username, dialect execution.LaunchDialect, adversarialCmd string) {
	t.Helper()
	prof := buildLaunchProfileForDialect(t, dialect)
	plan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: prof,
		Command: adversarialCmd,
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(%s): %v", dialect, err)
	}
	rendered := captureRenderedPrivCmd(t, esc, ports.PrivilegeMethodSu, targetUser, plan)
	inner := verifySuOuterAndExtractInner(t, dialect, rendered)
	decoded := verifySuInnerStructureAndDecode(t, inner, 1)
	if !strings.HasPrefix(decoded, "printf '%s' '[xops-priv-ready-") || !strings.HasSuffix(decoded, adversarialCmd) {
		t.Fatalf("su 解码载荷失配: got=%q", decoded)
	}
}

func buildLaunchProfileForDialect(t *testing.T, dialect execution.LaunchDialect) execution.LaunchProfile {
	t.Helper()
	if dialect == execution.DialectUnknown {
		return execution.DefaultServerLaunchProfile()
	}
	prof, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(dialect),
		Interpreter: execution.InterpreterServer,
		Login:       execution.LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile(%s): %v", dialect, err)
	}
	return prof
}

func verifySuOversizedPayloadChunking(t *testing.T, esc *priv.Escalator, targetUser option.Username) {
	t.Helper()
	longCmd := "printf '%s' '" + strings.Repeat("Ab!\\09\xe6\xb5\x8b\n", 120) + "'\n"
	plan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: longCmd,
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(long): %v", err)
	}
	rendered := captureRenderedPrivCmd(t, esc, ports.PrivilegeMethodSu, targetUser, plan)
	inner := verifySuOuterAndExtractInner(t, execution.DialectPOSIX, rendered)
	decoded := verifySuInnerStructureAndDecode(t, inner, 3)
	if !strings.HasSuffix(decoded, longCmd) {
		t.Fatalf("超长分片解码后载荷长度/内容不一致: decodedLen=%d wantSuffixLen=%d", len(decoded), len(longCmd))
	}
}

func verifySuOuterAndExtractInner(t *testing.T, outerDialect execution.LaunchDialect, rendered string) string {
	t.Helper()
	const wantPrefix = "/usr/bin/env LC_ALL=C su 'ops' -c "
	if !strings.HasPrefix(rendered, wantPrefix) {
		t.Fatalf("su 外层前缀异常 (%s): %q", outerDialect, rendered)
	}
	quotedInner := rendered[len(wantPrefix):]
	if strings.Contains(quotedInner, "fish_rce") || strings.Contains(quotedInner, "/tmp/pwn") || strings.Contains(quotedInner, "bang") {
		t.Fatalf("su 外层严禁泄漏任何原始用户命令片段: %q", rendered)
	}
	return unquoteOuterSingleArg(t, outerDialect, quotedInner)
}

func unquoteOuterSingleArg(t *testing.T, outerDialect execution.LaunchDialect, quoted string) string {
	t.Helper()
	if len(quoted) < 2 || quoted[0] != '\'' || quoted[len(quoted)-1] != '\'' {
		t.Fatalf("外层参数未以单引号包裹 (%s): %q", outerDialect, quoted)
	}
	body := quoted[1 : len(quoted)-1]
	if outerDialect == execution.DialectFish {
		// QuoteFish 在单引号内仅转义 \\ 与 \'。
		var b strings.Builder
		for i := 0; i < len(body); i++ {
			if body[i] == '\\' && i+1 < len(body) && (body[i+1] == '\'' || body[i+1] == '\\') {
				i++
			}
			b.WriteByte(body[i])
		}
		return b.String()
	}
	// QuotePOSIX 与 QuoteCsh 对无感叹号/换行字符串均以 '\'' 转义单引号。
	return strings.ReplaceAll(body, `'\''`, `'`)
}

func verifySuInnerStructureAndDecode(t *testing.T, inner string, minChunks int) string {
	t.Helper()
	const wantHead = "exec /bin/sh -c '" + wantSuBootstrap + "' _ "
	if !strings.HasPrefix(inner, wantHead) {
		t.Fatalf("su 内层引导头与规范不匹配:\ngot:  %q\nwant: %q", inner, wantHead)
	}
	hexTail := inner[len(wantHead):]
	if strings.ContainsAny(hexTail, "'\\!\n\r\"$;`") {
		t.Fatalf("su hex 载荷区域含非法壳元字符: %q", hexTail)
	}
	chunks := strings.Fields(hexTail)
	if len(chunks) < minChunks {
		t.Fatalf("期望至少 %d 个 hex 分片，实际 %d", minChunks, len(chunks))
	}
	var decoded bytes.Buffer
	for idx, ch := range chunks {
		if len(ch) == 0 || len(ch) > 512 || len(ch)%2 != 0 || !isLowerHexString(ch) {
			t.Fatalf("分片 #%d 非法（须为 2..512 偶数小写 hex）: %q", idx, ch)
		}
		b, err := hex.DecodeString(ch)
		if err != nil {
			t.Fatalf("分片 #%d hex 解码失败: %v", idx, err)
		}
		decoded.Write(b)
	}
	return decoded.String()
}

func isLowerHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

type readyBannerCase struct {
	name    string
	method  ports.PrivilegeMethod
	pattern algebraic.Option[string]
	banner  string
}

// TestEscalator_ReadyTokenDominatesPrecedingPasswordBanner 端到端验证：
// 同一读片内前置 PAM 横幅含 "password:"（或自定义 PromptPattern）后紧接 readyToken（pStart < readyIdx）时，
// Escalator 绝不向已就绪进程 stdin 注入密码，且完整保留后置 stderr/stdout 输出。
func TestEscalator_ReadyTokenDominatesPrecedingPasswordBanner(t *testing.T) {
	defer goleak.VerifyNone(t)
	esc, err := priv.NewEscalator(priv.Config{
		Entropy:          tck.NewDeterministicEntropy(96),
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewEscalator: %v", err)
	}
	cmd := tck.MustCommandPlan(t, "id")
	cases := []readyBannerCase{
		{
			name:    "SuPAMPasswordBannerBeforeReady",
			method:  ports.PrivilegeMethodSu,
			pattern: algebraic.None[string](),
			banner:  "PAM notice: your password: will expire tomorrow\n",
		},
		{
			name:    "DoasCustomPatternBannerBeforeReady",
			method:  ports.PrivilegeMethodDoas,
			pattern: algebraic.Some(`Enter Passcode:\s*`),
			banner:  "Warning banner: Enter Passcode: (not a real prompt)\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { verifyEscalatorReadyDominatesCase(t, esc, cmd, tc) })
	}
}

func verifyEscalatorReadyDominatesCase(t *testing.T, esc *priv.Escalator, cmd execution.CommandPlan, tc readyBannerCase) {
	t.Helper()
	var sawPass bytes.Buffer
	sess := newScriptedSession(0, func(rendered string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(rendered, `[xops-priv-ready-`)
		if readyTok == "" {
			t.Errorf("未能从渲染命令提取 readyToken: %q", rendered)
		}
		out := &gatedStepReader{closedCh: closedCh, steps: []readStep{{data: []byte("uid=0\n")}, {err: io.EOF}}}
		errR := &gatedStepReader{closedCh: closedCh, steps: []readStep{
			{data: []byte(tc.banner + readyTok + "post-ready-stderr\n")},
			{err: io.EOF},
		}}
		return out, errR
	})
	sess.stdin.onWriteHook = func(s string) { sawPass.WriteString(s) }
	req, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:        tc.method,
		Command:       cmd,
		PromptPattern: tc.pattern,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	var stdout, stderr bytes.Buffer
	err = secret.WithBytes([]byte("MUST-NOT-LEAK-TO-READY-STDIN"), func(box *secret.SecretBox) error {
		out, runErr := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, box, ports.ExecStreams{
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if runErr != nil {
			return runErr
		}
		if comp, ok := out.(*execution.OutcomeCompleted); !ok || !comp.Succeeded() {
			t.Fatalf("期望提权成功，实际 %#v", out)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunPrivileged: %v", err)
	}
	if sawPass.Len() != 0 {
		t.Fatalf("readyToken 已出现时严禁向已就绪进程 stdin 注入密码，实际写入: %q", sawPass.String())
	}
	if stdout.String() != "uid=0\n" || stderr.String() != "post-ready-stderr\n" {
		t.Fatalf("输出不匹配: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}
