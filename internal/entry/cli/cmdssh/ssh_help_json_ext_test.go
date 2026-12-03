package cmdssh_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestRunSSH_EffectiveJSONForSpecAndResolveHelpCommon(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	// 1. R-N6: Global.JSON=true 下解析早退，--json=false 覆写为纯文本错，未显式声明仍输出 JSON。
	assertEarlyUsageJSONMode(t, cat, true, []string{"--json=false", "--badflag"}, false, cmdssh.RunSSH)
	assertEarlyUsageJSONMode(t, cat, true, []string{"--badflag"}, true, cmdssh.RunSSH)

	// 2. R-N7: 后置 --lang zh 与 --port abc -h / -h --badflag 零触盘输出帮助。
	for _, tc := range []struct {
		args   []string
		substr string
	}{
		{[]string{"-h", "--lang", "zh"}, "远端主机连接端口"},
		{[]string{"node1", "-h", "--lang", "zh"}, "远端主机连接端口"},
		{[]string{"--port", "abc", "-h"}, "xops ssh"},
		{[]string{"-h", "--badflag"}, "xops ssh"},
	} {
		rt, out, errBuf, calls := newArgparserRuntime(&argparserSSHStub{}, cat, false)
		if code := cmdssh.RunSSH(context.Background(), rt, tc.args); code != clikit.ExitOK || *calls != 0 || !strings.Contains(out.String(), tc.substr) {
			t.Fatalf("RunSSH(%v) 帮助收口异常: code=%d calls=%d out=%q err=%q", tc.args, code, *calls, out.String(), errBuf.String())
		}
	}

	// 3. R-N7 + R-N6: 帮助路径非法 --lang 返 ExitUsage 并遵循 JSON 三态规则。
	assertEarlyUsageJSONMode(t, cat, false, []string{"--lang", "fr", "-h"}, false, cmdssh.RunSSH)
	assertEarlyUsageJSONMode(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdssh.RunSSH)
	assertEarlyUsageJSONMode(t, cat, false, []string{"-h", "--lang", "fr", "--json"}, true, cmdssh.RunSSH)
	assertEarlyUsageJSONMode(t, cat, true, []string{"-h", "--lang", "fr", "--json=false"}, false, cmdssh.RunSSH)
}

func TestRunTunnel_EffectiveJSONForSpecAndResolveHelpCommon(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	// 1. R-N6: Global.JSON=true 下解析早退，--json=false 覆写为纯文本错，未显式声明仍输出 JSON。
	assertEarlyUsageJSONMode(t, cat, true, []string{"--json=false", "--badflag"}, false, cmdssh.RunTunnel)
	assertEarlyUsageJSONMode(t, cat, true, []string{"--badflag"}, true, cmdssh.RunTunnel)

	// 2. R-N7: tunnel -p abc help 与后置 --lang zh 零触盘输出帮助。
	for _, tc := range []struct {
		args   []string
		substr string
	}{
		{[]string{"-p", "abc", "help"}, "tunnel"},
		{[]string{"-p", "2222", "help", "--lang", "zh"}, "OpenSSH 转发规格"},
		{[]string{"-h", "--lang", "zh"}, "显示此帮助信息"},
	} {
		rt, out, errBuf, calls := newArgparserRuntime(&argparserSSHStub{}, cat, false)
		if code := cmdssh.RunTunnel(context.Background(), rt, tc.args); code != clikit.ExitOK || *calls != 0 || !strings.Contains(out.String(), tc.substr) {
			t.Fatalf("RunTunnel(%v) 帮助收口异常: code=%d calls=%d out=%q err=%q", tc.args, code, *calls, out.String(), errBuf.String())
		}
	}

	// 3. R-N7 + R-N6: 帮助路径非法 --lang 返 ExitUsage 并遵循 JSON 三态规则。
	assertEarlyUsageJSONMode(t, cat, false, []string{"-p", "2222", "help", "--lang", "fr"}, false, cmdssh.RunTunnel)
	assertEarlyUsageJSONMode(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdssh.RunTunnel)
	assertEarlyUsageJSONMode(t, cat, true, []string{"-p", "2222", "help", "--lang", "fr", "--json=false"}, false, cmdssh.RunTunnel)
}

func TestRunMux_EffectiveJSONForSpecAndResolveHelpCommon(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	// 1. R-N6: Global.JSON=true 下叶级与前置 --json=false 均覆写早退为纯文本错。
	assertEarlyUsageJSONMode(t, cat, true, []string{"status", "--json=false", "--badflag"}, false, cmdssh.RunMux)
	assertEarlyUsageJSONMode(t, cat, true, []string{"--json=false", "status", "--badflag"}, false, cmdssh.RunMux)
	assertEarlyUsageJSONMode(t, cat, true, []string{"status", "--badflag"}, true, cmdssh.RunMux)

	// 2. R-N7: mux start --port abc -h 与后置 --lang zh 零触盘输出帮助。
	for _, tc := range []struct {
		args   []string
		substr string
	}{
		{[]string{"start", "--port", "abc", "-h"}, "mux"},
		{[]string{"status", "-h", "--lang", "zh"}, "覆盖 ControlMaster 控制套接字路径"},
		{[]string{"-h", "--lang", "zh"}, "覆盖 ControlMaster 控制套接字路径"},
	} {
		rt, out, errBuf, calls := newArgparserRuntime(&argparserSSHStub{}, cat, false)
		if code := cmdssh.RunMux(context.Background(), rt, tc.args); code != clikit.ExitOK || *calls != 0 || !strings.Contains(out.String(), tc.substr) {
			t.Fatalf("RunMux(%v) 帮助收口异常: code=%d calls=%d out=%q err=%q", tc.args, code, *calls, out.String(), errBuf.String())
		}
	}

	// 3. R-N7 + R-N6: 顶层 PrepareSubcommand 与叶级帮助路径非法 --lang 均返 ExitUsage 且遵循三态 JSON。
	assertEarlyUsageJSONMode(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdssh.RunMux)
	assertEarlyUsageJSONMode(t, cat, false, []string{"help", "--lang", "fr"}, false, cmdssh.RunMux)
	assertEarlyUsageJSONMode(t, cat, false, []string{"status", "-h", "--lang", "fr"}, false, cmdssh.RunMux)
	assertEarlyUsageJSONMode(t, cat, false, []string{"status", "--lang", "fr", "-h"}, false, cmdssh.RunMux)
	assertEarlyUsageJSONMode(t, cat, true, []string{"-h", "--lang", "fr", "--json=false"}, false, cmdssh.RunMux)
}

func assertEarlyUsageJSONMode(
	t *testing.T,
	cat *i18n.Catalog,
	globalJSON bool,
	args []string,
	wantJSON bool,
	run func(context.Context, *clikit.Runtime, []string) int,
) {
	t.Helper()
	rt, out, errBuf, calls := newArgparserRuntime(&argparserSSHStub{}, cat, globalJSON)
	if code := run(context.Background(), rt, args); code != clikit.ExitUsage || *calls != 0 {
		t.Fatalf("args=%v 期望 ExitUsage 且 0 触盘: code=%d calls=%d out=%q err=%q", args, code, *calls, out.String(), errBuf.String())
	}
	if wantJSON {
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(out.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
			t.Fatalf("args=%v 期望 JSON usage_error: err=%v out=%q errBuf=%q", args, err, out.String(), errBuf.String())
		}
		return
	}
	if out.Len() != 0 || errBuf.Len() == 0 {
		t.Fatalf("args=%v 期望纯文本错误（stdout 空、stderr 非空）: out=%q err=%q", args, out.String(), errBuf.String())
	}
}
