package cmdasset_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func newColorTestRuntime(
	t *testing.T,
	stub *uxOverhaulStub,
	locale domi18n.Locale,
	hostColor termstyle.HostCaps,
	initRes clikit.ConfigInitResult,
) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &out,
		Stderr:          &errBuf,
		ShutdownTimeout: time.Second,
		Catalog:         cat,
		Localizer:       cat.For(locale),
		HostColor:       hostColor,
		Hooks: clikit.SubEntryHooks{
			ResolveWorkDir: func() (pathalg.LocalDir, error) { return pathalg.ParseLocalDir("/work") },
			ResolveHomeDir: func() (pathalg.LocalDir, error) { return pathalg.ParseLocalDir("/home/ops") },
			InitConfig: func(context.Context, clikit.ConfigInitRequest) (clikit.ConfigInitResult, error) {
				return initRes, nil
			},
		},
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			h := assetHandle(stub)
			h.StreamTTYCols = func(io.Writer) (int, bool) {
				if hostColor.Stdout.IsTTY {
					return 100, true
				}
				return 0, false
			}
			return h, nil
		},
	}
	return rt, &out, &errBuf
}

func assertStripLinesEqual(t *testing.T, label, colored, plain string) {
	t.Helper()
	cLines := strings.Split(colored, "\n")
	pLines := strings.Split(plain, "\n")
	if len(cLines) != len(pLines) {
		t.Fatalf("%s 行数不一致: colored=%d plain=%d\ncolored=%q\nplain=%q", label, len(cLines), len(pLines), colored, plain)
	}
	for i := range cLines {
		if got := termkit.SanitizeDisplay(cLines[i]); got != pLines[i] {
			t.Fatalf("%s 第 %d 行去色后与素文本不等:\ngot =%q\nwant=%q", label, i, got, pLines[i])
		}
	}
}

func buildColorTestStub(t *testing.T) (*uxOverhaulStub, clikit.ConfigInitResult) {
	t.Helper()
	g, rev := buildUXFixtureGraph(t)
	posixRes := mustUnmarshalJSON[engine.ShellProbeResult](t, `{"dialect":"posix","interpreter":"bash","os_family":"linux","probe_stage":2}`)
	stub := &uxOverhaulStub{
		renameManageStub: &renameManageStub{
			p3AssetStub: &p3AssetStub{
				nodes:            g.Nodes(),
				probeErrByTarget: map[string]error{"bad-node": errors.New("connection refused")},
			},
			graph: g,
		},
		rev:              rev,
		shellResByTarget: map[string]engine.ShellProbeResult{"ubuntu": posixRes},
		vaultStatusResp:  mustDecodeStatus(t, `{"state":"unlocked","known_stores":["offline"]}`),
	}
	initRes := clikit.ConfigInitResult{
		Path:              "/home/ops/.xops/config.yaml",
		DefaultStore:      "offline",
		StoreKind:         "offline_aead",
		FallbackUsed:      true,
		KeychainAvailable: false,
	}
	return stub, initRes
}

type colorMatrixCase struct {
	name      string
	run       func(context.Context, *clikit.Runtime, []string) int
	baseArgs  []string
	wantCodes []string
}

func assertColorMatrixCase(t *testing.T, stub *uxOverhaulStub, initRes clikit.ConfigInitResult, tc colorMatrixCase) {
	t.Helper()
	nonTTY := termstyle.HostCaps{}
	ttyClean := termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}
	ttyNoColor := termstyle.HostCaps{
		Env:    termstyle.EnvSnapshot{NoColor: "1"},
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}

	outAlways := runColorCmdOK(t, stub, initRes, nonTTY, tc.run, appendArgs(tc.baseArgs, "--color=always"))
	assertContainsAllSeqs(t, tc.name+" --color=always", outAlways, tc.wantCodes)

	outNever := runColorCmdOK(t, stub, initRes, ttyClean, tc.run, appendArgs(tc.baseArgs, "--color=never"))
	assertZeroANSI(t, tc.name+" --color=never on TTY", outNever)
	assertStripLinesEqual(t, tc.name, outAlways, outNever)

	outNoColor := runColorCmdOK(t, stub, initRes, ttyNoColor, tc.run, tc.baseArgs)
	assertZeroANSI(t, tc.name+" NO_COLOR=1 on TTY", outNoColor)

	outJSON := runColorCmdOK(t, stub, initRes, ttyClean, tc.run, appendArgs(tc.baseArgs, "--json", "--color=always"))
	assertZeroANSI(t, tc.name+" --json --color=always", outJSON)
	var decoded map[string]any
	if err := jsonv2.Unmarshal([]byte(outJSON), &decoded); err != nil {
		t.Fatalf("%s --json --color=always invalid JSON: err=%v raw=%q", tc.name, err, outJSON)
	}
}

func appendArgs(base []string, extra ...string) []string {
	out := make([]string, 0, len(base)+len(extra))
	out = append(out, base...)
	return append(out, extra...)
}

func runColorCmdOK(
	t *testing.T,
	stub *uxOverhaulStub,
	initRes clikit.ConfigInitResult,
	caps termstyle.HostCaps,
	run func(context.Context, *clikit.Runtime, []string) int,
	args []string,
) string {
	t.Helper()
	rt, out, errBuf := newColorTestRuntime(t, stub, domi18n.LocaleEn, caps, initRes)
	if code := run(context.Background(), rt, args); code != clikit.ExitOK {
		t.Fatalf("cmd %v failed: code=%d stderr=%q", args, code, errBuf.String())
	}
	return out.String()
}

func assertContainsAllSeqs(t *testing.T, label, out string, seqs []string) {
	t.Helper()
	for _, seq := range seqs {
		if !strings.Contains(out, seq) {
			t.Fatalf("%s missing %q:\n%q", label, seq, out)
		}
	}
}

func assertZeroANSI(t *testing.T, label, out string) {
	t.Helper()
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("%s emitted unexpected ANSI:\n%q", label, out)
	}
}

func TestCmdAsset_ColorPolicyMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub, initRes := buildColorTestStub(t)

	cases := []colorMatrixCase{
		{name: "hosts list", run: cmdasset.RunHosts, baseArgs: []string{"list"}, wantCodes: []string{"\x1b[2m"}},
		{name: "hosts get", run: cmdasset.RunHosts, baseArgs: []string{"get", "ubuntu"}, wantCodes: []string{"\x1b[2m"}},
		{name: "hosts probe single ok", run: cmdasset.RunHosts, baseArgs: []string{"probe", "ubuntu"}, wantCodes: []string{"\x1b[32m"}},
		{name: "creds status unlocked", run: cmdasset.RunVault, baseArgs: []string{"status"}, wantCodes: []string{"\x1b[32m"}},
		{name: "config init fallback", run: cmdasset.RunConfig, baseArgs: []string{"init"}, wantCodes: []string{"\x1b[32m", "\x1b[33m"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertColorMatrixCase(t, stub, initRes, tc)
		})
	}
	oneStepInitRes := clikit.ConfigInitResult{
		Path:             "/home/ops/.xops/config.yaml",
		DefaultStore:     "offline",
		StoreKind:        "offline_aead",
		UnlockMode:       "key_file",
		KeyFilePath:      "/home/ops/.xops/vault.key",
		VaultInitialized: true,
		KeyFileCreated:   true,
	}
	t.Run("init one-step keyfile created", func(t *testing.T) {
		assertColorMatrixCase(t, stub, oneStepInitRes, colorMatrixCase{
			name:      "init one-step keyfile created",
			run:       cmdasset.RunInit,
			baseArgs:  nil,
			wantCodes: []string{"\x1b[32m", "\x1b[33m", "\x1b[36m"},
		})
	})
}

func TestCmdAsset_ColorSemanticRolesAndVaultStates(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub, initRes := buildColorTestStub(t)
	nonTTY := termstyle.HostCaps{}

	assertVaultStatusRoles(t, stub, initRes, nonTTY)

	rtProbe, outProbe, _ := newColorTestRuntime(t, stub, domi18n.LocaleEn, nonTTY, initRes)
	if code := cmdasset.RunHosts(context.Background(), rtProbe, []string{"probe", "ubuntu", "bad-node", "--color=always"}); code != clikit.ExitGeneral {
		t.Fatalf("multi probe with failure expected ExitGeneral, got %d", code)
	}
	assertContainsAllSeqs(t, "multi probe", outProbe.String(), []string{"\x1b[2m", "\x1b[32m", "\x1b[31m"})

	outAll := runColorCmdOK(t, stub, initRes, nonTTY, cmdasset.RunHosts, []string{"list", "--kind", "all", "--color=always"})
	assertContainsAllSeqs(t, "hosts list --kind all", outAll, []string{"\x1b[1m"})

	outMut := runColorCmdOK(t, stub, initRes, nonTTY, cmdasset.RunHosts, []string{"node", "update", "ubuntu", "--privilege", "su", "--color=always"})
	assertContainsAllSeqs(t, "hosts node update", outMut, []string{"\x1b[32m"})

	outAdd := runColorCmdOK(t, stub, initRes, nonTTY, cmdasset.RunHosts, []string{"add", "web2", "deploy@192.0.2.22", "--color=always"})
	assertContainsAllSeqs(t, "hosts add", outAdd, []string{"\x1b[32m"})

	outPlan := runColorCmdOK(t, stub, initRes, nonTTY, cmdasset.RunConfig, []string{"import", "~/.ssh/config", "--plan", "--color=always"})
	assertContainsAllSeqs(t, "config import --plan", outPlan, []string{"\x1b[1m"})

	outDoc := runColorCmdOK(t, stub, initRes, nonTTY, cmdasset.RunVault, []string{"doctor", "--color=always"})
	assertContainsAllSeqs(t, "creds doctor", outDoc, []string{"\x1b[32m"})
}

func assertVaultStatusRoles(t *testing.T, stub *uxOverhaulStub, initRes clikit.ConfigInitResult, caps termstyle.HostCaps) {
	t.Helper()
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`{"state":"locked","known_stores":["offline"]}`, "\x1b[33m"},
		{`{"state":"uninitialized","known_stores":["offline"]}`, "\x1b[33m"},
		{`{"state":"locked","known_stores":["offline"],"unlock_mode":"key_file"}`, "\x1b[34m"},
	} {
		stub.vaultStatusResp = mustDecodeStatus(t, tc.raw)
		out := runColorCmdOK(t, stub, initRes, caps, cmdasset.RunVault, []string{"status", "--color=always"})
		assertContainsAllSeqs(t, "creds status "+tc.raw, out, []string{tc.want})
	}
}

func TestCmdAsset_SanitizeBeforeStyleAndLeafUsageErrorColor(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub, initRes := buildColorTestStub(t)
	stub.probeErrByTarget["bad-node"] = errors.New("boom \x1b]52;c;ZXZpbA==\x07 \x1b[32mFAKE_OK")

	rt, out, _ := newColorTestRuntime(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, initRes)
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"probe", "bad-node", "--color=always"}); code != clikit.ExitGeneral {
		t.Fatalf("probe bad-node expected ExitGeneral, got %d", code)
	}
	got := out.String()
	if strings.Contains(got, "\x1b]52;") || strings.Contains(got, "\x1b[32m") {
		t.Fatalf("untrusted escape sequence leaked past Sanitize-Before-Style:\n%q", got)
	}
	assertContainsAllSeqs(t, "probe failure", got, []string{"\x1b[31m"})

	ttyCaps := termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}
	rtErr, _, errBuf := newColorTestRuntime(t, stub, domi18n.LocaleEn, ttyCaps, initRes)
	if code := cmdasset.RunHosts(context.Background(), rtErr, []string{"list", "--no-such-flag", "--color=never"}); code != clikit.ExitUsage {
		t.Fatalf("unknown flag expected ExitUsage, got %d", code)
	}
	assertZeroANSI(t, "leaf usage error --color=never", errBuf.String())
}
