package execution

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func TestFishCshEnumCodecAndParse(t *testing.T) {
	assertDialectRoundTrip(t, "fish", DialectFish)
	assertDialectRoundTrip(t, "FISH ", DialectFish)
	assertDialectRoundTrip(t, "csh", DialectCsh)
	assertDialectRoundTrip(t, " Csh ", DialectCsh)
	if _, err := ParseLaunchDialect("csh\t"); !errors.Is(err, ErrInvalidLaunchDialect) {
		t.Fatalf("含控制字符的 LaunchDialect 必须失败关闭，实际=%v", err)
	}
	if !DialectFish.IsUnixShell() || !DialectCsh.IsUnixShell() || DialectCmd.IsUnixShell() || DialectRaw.IsUnixShell() {
		t.Fatal("IsUnixShell 分类不符合预期")
	}

	assertInterpreterRoundTrip(t, "fish", InterpreterFish)
	assertInterpreterRoundTrip(t, "csh", InterpreterCsh)
	assertInterpreterRoundTrip(t, "tcsh", InterpreterTcsh)
	assertInterpreterRoundTrip(t, " TCSH ", InterpreterTcsh)
	if InterpreterFish.IsPOSIXShell() || InterpreterCsh.IsPOSIXShell() || InterpreterTcsh.IsPOSIXShell() {
		t.Fatal("INV-E4 违例：fish/csh/tcsh 不得归类为 IsPOSIXShell")
	}
	if !InterpreterCsh.IsCshFamily() || !InterpreterTcsh.IsCshFamily() || InterpreterFish.IsCshFamily() {
		t.Fatal("IsCshFamily 分类不符合预期")
	}
	badD := DialectFish
	if err := badD.UnmarshalText([]byte("ksh")); !errors.Is(err, ErrInvalidLaunchDialect) || badD != DialectUnknown {
		t.Fatalf("非法 LaunchDialect 反序列化必须失败并归零: err=%v val=%v", err, badD)
	}
	badI := InterpreterTcsh
	if err := badI.UnmarshalText([]byte("ksh")); !errors.Is(err, ErrInvalidInterpreter) || badI != InterpreterInvalid {
		t.Fatalf("非法 Interpreter 反序列化必须失败并归零: err=%v val=%v", err, badI)
	}
}

func assertDialectRoundTrip(t *testing.T, raw string, want LaunchDialect) {
	t.Helper()
	got, err := ParseLaunchDialect(raw)
	if err != nil || got != want || !got.IsValid() || got.IsZero() {
		t.Fatalf("ParseLaunchDialect(%q) = (%v, %v), want %v", raw, got, err, want)
	}
	txt, err := got.MarshalText()
	if err != nil || string(txt) != want.String() {
		t.Fatalf("MarshalText(%v) = (%q, %v)", got, txt, err)
	}
	var dec LaunchDialect
	if err := dec.UnmarshalText(txt); err != nil || dec != want {
		t.Fatalf("UnmarshalText(%q) = (%v, %v)", txt, dec, err)
	}
}

func assertInterpreterRoundTrip(t *testing.T, raw string, want Interpreter) {
	t.Helper()
	got, err := ParseInterpreter(raw)
	if err != nil || got != want || !got.IsValid() || got.IsZero() {
		t.Fatalf("ParseInterpreter(%q) = (%v, %v), want %v", raw, got, err, want)
	}
	txt, err := got.MarshalText()
	if err != nil || string(txt) != want.String() {
		t.Fatalf("MarshalText(%v) = (%q, %v)", got, txt, err)
	}
	var dec Interpreter
	if err := dec.UnmarshalText(txt); err != nil || dec != want {
		t.Fatalf("UnmarshalText(%q) = (%v, %v)", txt, dec, err)
	}
}

func TestFishCshLaunchProfileMatrixAndINVE4(t *testing.T) {
	seenCanonical := make(map[string]LaunchProfile)
	dialects := []algebraic.Option[LaunchDialect]{
		algebraic.None[LaunchDialect](),
		algebraic.Some(DialectPOSIX),
		algebraic.Some(DialectFish),
		algebraic.Some(DialectCsh),
		algebraic.Some(DialectPowerShell),
		algebraic.Some(DialectCmd),
		algebraic.Some(DialectRaw),
	}
	for _, dOpt := range dialects {
		for interp := InterpreterServer; interp <= InterpreterTcsh; interp++ {
			for login := LoginModeDisabled; login <= LoginModeInherit; login++ {
				assertMatrixCell(t, dOpt, interp, login, seenCanonical)
			}
		}
	}
}

func assertMatrixCell(t *testing.T, dOpt algebraic.Option[LaunchDialect], interp Interpreter, login LoginMode, seen map[string]LaunchProfile) {
	t.Helper()
	p, err := NewLaunchProfile(LaunchProfileSpec{Dialect: dOpt, Interpreter: interp, Login: login})
	wantOK := expectedMatrixAllowed(dOpt, interp, login)
	if (err == nil) != wantOK {
		t.Fatalf("matrix(%v, %s, %s): err=%v, wantOK=%v", dOpt, interp, login, err, wantOK)
	}
	if !wantOK {
		return
	}
	d := p.Dialect()
	wantPOSIX := d == DialectPOSIX && (interp == InterpreterServer || interp.IsPOSIXShell())
	if p.IsPOSIXBourne() != wantPOSIX {
		t.Fatalf("INV-E4(%s, %s, %s): IsPOSIXBourne=%v, want=%v", d, interp, login, p.IsPOSIXBourne(), wantPOSIX)
	}
	if !wantPOSIX {
		if vErr := p.ValidatePOSIXBourne(); !errors.Is(vErr, ErrNotPOSIXBourne) {
			t.Fatalf("ValidatePOSIXBourne(%s, %s) 期望 ErrNotPOSIXBourne，实际=%v", d, interp, vErr)
		}
	}
	assertCanonicalUniqueAndJSON(t, p, seen)
}

func expectedMatrixAllowed(dOpt algebraic.Option[LaunchDialect], interp Interpreter, login LoginMode) bool {
	d, hasD := dOpt.Get()
	switch {
	case interp == InterpreterServer:
		return login == LoginModeInherit
	case interp.IsUnixShell():
		if !hasD || !d.IsUnixShell() {
			return false
		}
		return login != LoginModeLogin || (!interp.IsCshFamily() && interp != InterpreterSH)
	case interp.IsPowerShell():
		return hasD && d != DialectRaw && login != LoginModeLogin
	case interp == InterpreterCmd:
		return hasD && d == DialectCmd && login != LoginModeLogin
	default:
		return false
	}
}

func assertCanonicalUniqueAndJSON(t *testing.T, p LaunchProfile, seen map[string]LaunchProfile) {
	t.Helper()
	var buf bytes.Buffer
	if err := p.WriteCanonical(&buf); err != nil {
		t.Fatalf("WriteCanonical 失败: %v", err)
	}
	key := buf.String()
	if prev, dup := seen[key]; dup {
		t.Fatalf("LaunchProfile 规范哈希碰撞: %#v vs %#v", prev, p)
	}
	seen[key] = p
	assertLaunchProfileRoundTrip(t, p.Dialect().String()+"/"+p.Interpreter().String(), p)
}

func TestQuoteFishAndQuoteCshInvariants(t *testing.T) {
	fishSamples := []string{
		"", "plain", "hello world", "it's ok", `back\slash`, `trail\`, `\'combo`,
		"$HOME (uname -s) `id` !hist ; & |", "line1\nline2\r\n\t中文",
	}
	for _, s := range fishSamples {
		q, err := QuoteFish(s)
		if err != nil {
			t.Fatalf("QuoteFish(%q) 失败: %v", s, err)
		}
		got, err := unquoteFishForTest(q)
		if err != nil || got != s {
			t.Fatalf("QuoteFish 往返失真: in=%q quoted=%q decoded=%q err=%v", s, q, got, err)
		}
	}
	if q, _ := QuoteFish(`a'b\c\`); q != `'a\'b\\c\\'` {
		t.Fatalf("QuoteFish 精确转义不符: got=%q", q)
	}

	cshSamples := []string{
		"", "plain", "it's ok", "bang! !! !$ !123", `\!escaped`,
		"line1\nline2\n", "slash\\\nline", `trail\`, "a'\n!b\t中文 $HOME `id`",
	}
	for _, s := range cshSamples {
		q, err := QuoteCsh(s)
		if err != nil {
			t.Fatalf("QuoteCsh(%q) 失败: %v", s, err)
		}
		assertCshQuotedSafety(t, s, q)
	}
	if q, _ := QuoteCsh("quote' bang! line1\nline2 \\slash $HOME"); q != `'quote'\'' bang\! line1\`+"\n"+`line2 \slash $HOME'` {
		t.Fatalf("QuoteCsh 精确转义不符: got=%q", q)
	}
	assertQuoteFishCshRejections(t)
}

func assertCshQuotedSafety(t *testing.T, orig, q string) {
	t.Helper()
	if len(q) < 2 || q[0] != '\'' || q[len(q)-1] != '\'' {
		t.Fatalf("QuoteCsh 未以单引号包裹: in=%q out=%q", orig, q)
	}
	if strings.ContainsAny(q, "\x00\r") {
		t.Fatalf("QuoteCsh 输出含 NUL/CR: in=%q out=%q", orig, q)
	}
	for i := range len(q) {
		if (q[i] == '!' || q[i] == '\n') && (i == 0 || q[i-1] != '\\') {
			t.Fatalf("QuoteCsh 存在未转义 %q: in=%q out=%q", q[i], orig, q)
		}
	}
	got, err := unquoteCshForTest(q)
	if err != nil || got != orig {
		t.Fatalf("QuoteCsh 往返失真: in=%q quoted=%q decoded=%q err=%v", orig, q, got, err)
	}
}

func assertQuoteFishCshRejections(t *testing.T) {
	t.Helper()
	for _, bad := range []string{"nul\x00byte", "ctrl\x07bell", "bidi\u202erev", string([]byte{0xff, 0xfe})} {
		if _, err := QuoteFish(bad); !errors.Is(err, ErrInvalidShellQuote) {
			t.Fatalf("QuoteFish(%q) 期望 ErrInvalidShellQuote，实际=%v", bad, err)
		}
		if _, err := QuoteCsh(bad); !errors.Is(err, ErrInvalidShellQuote) {
			t.Fatalf("QuoteCsh(%q) 期望 ErrInvalidShellQuote，实际=%v", bad, err)
		}
	}
	for _, cr := range []string{"a\rb", "a\r\nb", "\r"} {
		if _, err := QuoteCsh(cr); !errors.Is(err, ErrInvalidShellQuote) {
			t.Fatalf("QuoteCsh(%q) 含 CR 期望 ErrInvalidShellQuote，实际=%v", cr, err)
		}
	}
}

func TestFishAndCshCommandPlanRendering(t *testing.T) {
	wd, err := pathalg.ParseAbsRemotePath("/var/tmp/dir'bang!")
	if err != nil {
		t.Fatalf("ParseAbsRemotePath: %v", err)
	}
	assertFishPlanRendering(t, wd)
	assertCshPlanRendering(t, wd)
	assertCrossDialectUnixRendering(t, wd)
}

func assertFishPlanRendering(t *testing.T, wd pathalg.RemotePath) {
	t.Helper()
	fishProf, err := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectFish), InterpreterFish, LoginModeLogin})
	if err != nil {
		t.Fatalf("fishProf: %v", err)
	}
	// 1. Fish 命令模式（含 WorkDir + Env + Argv）
	pCmd := mustCommandPlan(t, CommandPlanSpec{
		Kind: PlanKindCommand, Profile: fishProf,
		Argv:    []string{"printf", "%s", `a\'b`},
		WorkDir: algebraic.Some(wd), Env: map[string]string{"APP": `x\y`},
	})
	rendered, err := pCmd.RenderCommand()
	if err != nil || !strings.HasPrefix(rendered, "fish -l -c '") {
		t.Fatalf("fish command 渲染异常: out=%q err=%v", rendered, err)
	}
	inner, err := unquoteFishForTest(strings.TrimPrefix(rendered, "fish -l -c "))
	wantInner := `cd -- '/var/tmp/dir\'bang!'; or exit $status; set -gx APP 'x\\y'; or exit $status; 'printf' '%s' 'a\\\'b'`
	if err != nil || inner != wantInner {
		t.Fatalf("fish command 内层失真:\ngot:  %q (err=%v)\nwant: %q", inner, err, wantInner)
	}
	// 2. Fish 零参数与带参数脚本模式
	pScript0 := mustCommandPlan(t, CommandPlanSpec{
		Kind: PlanKindScript, Profile: fishProf, Command: "echo $status",
		WorkDir: algebraic.Some(wd), Env: map[string]string{"K": "v"},
	})
	if out, err := pScript0.RenderCommand(); err != nil || out != "fish -l" {
		t.Fatalf("fish 无参脚本 RenderCommand 异常: out=%q err=%v", out, err)
	}
	stdin0, ok0 := pScript0.StdinPayload()
	wantStdin0 := "cd -- '/var/tmp/dir\\'bang!'; or exit $status; set -gx K 'v'; or exit $status\necho $status"
	if !ok0 || stdin0 != wantStdin0 {
		t.Fatalf("fish 脚本 StdinPayload 异常:\ngot:  %q\nwant: %q", stdin0, wantStdin0)
	}
	pScriptArgs := mustCommandPlan(t, CommandPlanSpec{
		Kind: PlanKindScript, Profile: fishProf, Command: "echo $argv[1]",
		Argv: []string{"--flag", `it's \ok`, ""},
	})
	outArgs, err := pScriptArgs.RenderCommand()
	if err != nil || !strings.HasPrefix(outArgs, "fish -l -c ") {
		t.Fatalf("fish 带参脚本 RenderCommand 异常: out=%q err=%v", outArgs, err)
	}
	srcCmd, err := unquoteFishForTest(strings.TrimPrefix(outArgs, "fish -l -c "))
	if err != nil || srcCmd != `source - '--flag' 'it\'s \\ok' ''` {
		t.Fatalf("fish 带参脚本内层异常: got=%q err=%v", srcCmd, err)
	}
	// 3. Server + DialectFish 直通模式
	srvFish, _ := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectFish), InterpreterServer, LoginModeInherit})
	pSrv := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: srvFish, Command: "pwd", WorkDir: algebraic.Some(wd)})
	if out, err := pSrv.RenderCommand(); err != nil || out != `cd -- '/var/tmp/dir\'bang!'; or exit $status; pwd` {
		t.Fatalf("server+fish 渲染异常: out=%q err=%v", out, err)
	}
}

func assertCshPlanRendering(t *testing.T, wd pathalg.RemotePath) {
	t.Helper()
	for _, interp := range []Interpreter{InterpreterCsh, InterpreterTcsh} {
		assertSingleCshInterpreterRendering(t, interp, wd)
		assertCshScriptArgvRejected(t, interp)
	}
	// Server + DialectCsh 拒绝含 CR 的命令
	srvCsh, _ := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectCsh), InterpreterServer, LoginModeInherit})
	if _, err := NewCommandPlan(CommandPlanSpec{Kind: PlanKindCommand, Profile: srvCsh, Command: "echo a\rb"}); !errors.Is(err, ErrInvalidShellQuote) {
		t.Fatalf("server+csh 含 CR 期望 ErrInvalidShellQuote，实际=%v", err)
	}
}

func assertSingleCshInterpreterRendering(t *testing.T, interp Interpreter, wd pathalg.RemotePath) {
	t.Helper()
	prof, err := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectCsh), interp, LoginModeDisabled})
	if err != nil {
		t.Fatalf("%s prof: %v", interp, err)
	}
	pCmd := mustCommandPlan(t, CommandPlanSpec{
		Kind: PlanKindCommand, Profile: prof, Command: "echo ok!\npwd",
		WorkDir: algebraic.Some(wd), Env: map[string]string{"K": "val!"},
	})
	out, err := pCmd.RenderCommand()
	prefix := interp.String() + " -c "
	if err != nil || !strings.HasPrefix(out, prefix) {
		t.Fatalf("%s command 渲染异常: out=%q err=%v", interp, out, err)
	}
	wantInner := "cd -- '/var/tmp/dir'\\''bang\\!' || exit $status\nsetenv K 'val\\!' || exit $status\necho ok!\npwd"
	assertCshQuotedSafety(t, wantInner, strings.TrimPrefix(out, prefix))

	// 零参数脚本正常支持
	pScript0 := mustCommandPlan(t, CommandPlanSpec{
		Kind: PlanKindScript, Profile: prof, Command: "echo ok",
		WorkDir: algebraic.Some(wd), Env: map[string]string{"A": "b!"},
	})
	if sOut, err := pScript0.RenderCommand(); err != nil || sOut != interp.String()+" -s" {
		t.Fatalf("%s 零参脚本 RenderCommand 异常: out=%q err=%v", interp, sOut, err)
	}
	stdin, ok := pScript0.StdinPayload()
	wantStdin := "cd -- '/var/tmp/dir'\\''bang\\!' || exit $status\nsetenv A 'b\\!' || exit $status\necho ok"
	if !ok || stdin != wantStdin {
		t.Fatalf("%s 脚本 StdinPayload 异常:\ngot:  %q\nwant: %q", interp, stdin, wantStdin)
	}
	raw, err := pScript0.CanonicalJSON()
	var rt CommandPlan
	if err != nil || jsonv2.Unmarshal(raw, &rt) != nil || !rt.Equal(pScript0) {
		t.Fatalf("%s 零参脚本 JSON 往返失败: err=%v", interp, err)
	}
}

func assertCshScriptArgvRejected(t *testing.T, interp Interpreter) {
	t.Helper()
	// 核心锁定契约：csh/tcsh 脚本携带非空 Argv 必须 fail-closed 返回 ErrUnsupportedExecutionCombination
	for _, dialect := range []LaunchDialect{DialectCsh, DialectPOSIX, DialectFish} {
		pCross, _ := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(dialect), interp, LoginModeDisabled})
		if _, err := NewCommandPlan(CommandPlanSpec{
			Kind: PlanKindScript, Profile: pCross, Command: "echo $1", Argv: []string{"arg1"},
		}); !errors.Is(err, ErrUnsupportedExecutionCombination) {
			t.Fatalf("%s/%s 带参脚本期望 ErrUnsupportedExecutionCombination，实际=%v", dialect, interp, err)
		}
	}
}

func assertCrossDialectUnixRendering(t *testing.T, wd pathalg.RemotePath) {
	t.Helper()
	// DialectFish 外层壳调用 bash（含反斜杠必须按 Fish 规则转义）
	fishBash, err := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectFish), InterpreterBash, LoginModeDisabled})
	if err != nil {
		t.Fatalf("fishBash: %v", err)
	}
	pFB := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: fishBash, Command: `printf '%s' 'a\b'`})
	outFB, err := pFB.RenderCommand()
	if err != nil || !strings.HasPrefix(outFB, "bash -c ") {
		t.Fatalf("fish/bash 渲染失败: out=%q err=%v", outFB, err)
	}
	decFB, err := unquoteFishForTest(strings.TrimPrefix(outFB, "bash -c "))
	if err != nil || decFB != `printf '%s' 'a\b'` {
		t.Fatalf("fish/bash 外层还原失真: got=%q err=%v", decFB, err)
	}
	// DialectCsh 外层壳调用 sh 带参脚本（参数必须按 Csh 规则转义）
	cshSH, err := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectCsh), InterpreterSH, LoginModeDisabled})
	if err != nil {
		t.Fatalf("cshSH: %v", err)
	}
	pCS := mustCommandPlan(t, CommandPlanSpec{
		Kind: PlanKindScript, Profile: cshSH, Command: `echo "$1"`, Argv: []string{"hi!"}, WorkDir: algebraic.Some(wd),
	})
	if outCS, err := pCS.RenderCommand(); err != nil || outCS != `sh -s -- 'hi\!'` {
		t.Fatalf("csh/sh 带参脚本外层引用异常: out=%q err=%v", outCS, err)
	}
	// DialectPOSIX 外层壳调用 fish 带参脚本
	posixFish, _ := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectPOSIX), InterpreterFish, LoginModeDisabled})
	pPF := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindScript, Profile: posixFish, Command: "echo $argv", Argv: []string{`a'b\c`}})
	outPF, err := pPF.RenderCommand()
	if err != nil || !strings.HasPrefix(outPF, "fish -c ") {
		t.Fatalf("posix/fish 带参脚本渲染失败: out=%q err=%v", outPF, err)
	}
	decPF, err := unquotePOSIXForTest(strings.TrimPrefix(outPF, "fish -c "))
	if err != nil || decPF != `source - 'a\'b\\c'` {
		t.Fatalf("posix/fish 带参脚本还原失真: got=%q err=%v", decPF, err)
	}
}

// unquotePOSIXForTest 是用于属性测试的纯函数 POSIX 单引号还原器。
func unquotePOSIXForTest(q string) (string, error) {
	if len(q) < 2 || q[0] != '\'' || q[len(q)-1] != '\'' {
		return "", ErrInvalidShellQuote
	}
	var b strings.Builder
	for i := 1; i < len(q)-1; i++ {
		if q[i] != '\'' {
			b.WriteByte(q[i])
			continue
		}
		if i+3 < len(q) && q[i:i+4] == `'\''` {
			b.WriteByte('\'')
			i += 3
			continue
		}
		return "", ErrInvalidShellQuote
	}
	return b.String(), nil
}

// unquoteFishForTest 是用于属性测试的纯函数 Fish 单引号还原器（仅识别 \' 与 \\）。
func unquoteFishForTest(q string) (string, error) {
	if len(q) < 2 || q[0] != '\'' || q[len(q)-1] != '\'' {
		return "", ErrInvalidShellQuote
	}
	var b strings.Builder
	for i := 1; i < len(q)-1; i++ {
		if q[i] == '\\' && i+1 < len(q)-1 && (q[i+1] == '\\' || q[i+1] == '\'') {
			b.WriteByte(q[i+1])
			i++
			continue
		}
		if q[i] == '\'' {
			return "", ErrInvalidShellQuote
		}
		b.WriteByte(q[i])
	}
	return b.String(), nil
}

// unquoteCshForTest 是用于属性测试的纯函数 C-shell 单引号还原器（识别单引号逃逸、\! 与 \\\n）。
func unquoteCshForTest(q string) (string, error) {
	if len(q) < 2 || q[0] != '\'' || q[len(q)-1] != '\'' {
		return "", ErrInvalidShellQuote
	}
	var b strings.Builder
	for i := 1; i < len(q)-1; i++ {
		ch, step, err := decodeCshQuotedByte(q, i)
		if err != nil {
			return "", err
		}
		b.WriteByte(ch)
		i += step
	}
	return b.String(), nil
}

func decodeCshQuotedByte(q string, i int) (byte, int, error) {
	switch q[i] {
	case '\'':
		if i+3 < len(q) && q[i:i+4] == `'\''` {
			return '\'', 3, nil
		}
		return 0, 0, ErrInvalidShellQuote
	case '\\':
		if i+1 < len(q)-1 && (q[i+1] == '!' || q[i+1] == '\n') {
			return q[i+1], 1, nil
		}
		return '\\', 0, nil
	case '!', '\n':
		return 0, 0, ErrInvalidShellQuote
	default:
		return q[i], 0, nil
	}
}
