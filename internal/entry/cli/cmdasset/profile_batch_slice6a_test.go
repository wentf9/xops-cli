package cmdasset_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestHostsProfileBatch_FlagValidationAndHelpWidth(t *testing.T) {
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		parentHelp := cat.For(loc).T(i18n.KeyCLIHelpHosts)
		if !strings.Contains(parentHelp, "attach|detach") {
			t.Fatalf("locale=%s hosts help 缺少 attach|detach:\n%s", loc, parentHelp)
		}
		for i, line := range strings.Split(parentHelp, "\n") {
			if cols := termkit.StringWidth(line); cols > 96 {
				t.Fatalf("locale=%s hosts help 第 %d 行超 96 列 (%d): %q", loc, i+1, cols, line)
			}
		}
		helpText := cat.For(loc).T(i18n.KeyCLIHelpHostsProfile)
		if !strings.Contains(helpText, "attach") || !strings.Contains(helpText, "detach") || !strings.Contains(helpText, "--clear-identity") {
			t.Fatalf("locale=%s hosts profile help 缺少 attach/detach/--clear-identity:\n%s", loc, helpText)
		}
		for i, line := range strings.Split(helpText, "\n") {
			if cols := termkit.StringWidth(line); cols > 96 {
				t.Fatalf("locale=%s hosts profile help 第 %d 行超 96 列 (%d): %q", loc, i+1, cols, line)
			}
		}
	}

	rt := &clikit.Runtime{Catalog: cat, Localizer: cat.For(domi18n.LocaleEn), Stdin: strings.NewReader("")}
	var out, errBuf bytes.Buffer
	rt.Stdout, rt.Stderr = &out, &errBuf

	if code := cmdasset.RunHosts(context.Background(), rt, []string{"profile", "attach", "prod"}); code != clikit.ExitUsage {
		t.Fatalf("缺少选择器期望 ExitUsage(%d)，实际=%d stderr=%q", clikit.ExitUsage, code, errBuf.String())
	}
	errBuf.Reset()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"profile", "detach", "prod", "--nodes", "web-1", "--clear-identity"}); code != clikit.ExitUsage {
		t.Fatalf("detach 传 --clear-identity 期望 ExitUsage(%d)，实际=%d stderr=%q", clikit.ExitUsage, code, errBuf.String())
	}
	errBuf.Reset()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"profile", "attach", "--nodes", "web-1"}); code != clikit.ExitUsage {
		t.Fatalf("缺少 profile-id 期望 ExitUsage(%d)，实际=%d stderr=%q", clikit.ExitUsage, code, errBuf.String())
	}
}
