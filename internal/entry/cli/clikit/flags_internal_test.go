package clikit

import (
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestConsumeSubcommandPrefixAndWithPrefix(t *testing.T) {
	defer goleak.VerifyNone(t)

	prefix, rest, err := consumeSubcommandPrefix([]string{"--lang", "zh", "--json", "--policy", "strict_agent", "list", "--kind", "all"})
	if err != nil {
		t.Fatalf("consumeSubcommandPrefix 失败: %v", err)
	}
	if !prefix.JSON || prefix.Policy != engine.PolicyProfileStrictAgent ||
		prefix.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh {
		t.Fatalf("前置通用标志解析异常: %+v", prefix)
	}
	if !slices.Equal(rest, []string{"list", "--kind", "all"}) {
		t.Fatalf("剩余子命令参数失配: %v", rest)
	}

	helpPrefix, helpRest, err := consumeSubcommandPrefix([]string{"--lang", "zh", "--help"})
	if err != nil || !helpPrefix.ShowHelp || len(helpRest) != 0 {
		t.Fatalf("--lang zh --help 应置位 ShowHelp: prefix=%+v rest=%v err=%v", helpPrefix, helpRest, err)
	}
	dnsPrefix, dnsRest, err := consumeSubcommandPrefix([]string{"--dns-server", "8.8.8.8", "list"})
	if err != nil || !slices.Equal(dnsPrefix.DNSServers, []string{"8.8.8.8:53"}) || !slices.Equal(dnsRest, []string{"list"}) {
		t.Fatalf("子命令 --dns-server 解析异常: prefix=%+v rest=%v err=%v", dnsPrefix, dnsRest, err)
	}
	assertConsumeSubcommandPrefixShortHelpNoCluster(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	baseRT := &Runtime{Catalog: cat, Localizer: cat.For(domi18n.LocaleEn)}
	nextRT := baseRT.WithPrefix(prefix)
	if nextRT.EffectiveLocale() != domi18n.LocaleZh || !nextRT.EffectiveJSON(false) ||
		nextRT.EffectiveInitOptions(engine.PolicyProfileInvalid).PolicyProfile != engine.PolicyProfileStrictAgent {
		t.Fatalf("WithPrefix 未正确合并前置通用标志: next=%+v", nextRT)
	}
	if baseRT.EffectiveLocale() != domi18n.LocaleEn || baseRT.EffectiveJSON(false) {
		t.Fatalf("WithPrefix 不得修改原 Runtime")
	}
}

func assertConsumeSubcommandPrefixShortHelpNoCluster(t *testing.T) {
	t.Helper()
	if !errors.Is(ErrUsage, cliflag.ErrUsage) {
		t.Fatalf("clikit.ErrUsage 与 cliflag.ErrUsage 必须为同一权威哨兵: %v vs %v", ErrUsage, cliflag.ErrUsage)
	}
	for _, bad := range []string{"-vh", "-hh", "-hv"} {
		if _, _, bErr := consumeSubcommandPrefix([]string{bad, "list"}); !errors.Is(bErr, ErrUsage) ||
			!errors.Is(bErr, cliflag.ErrUsage) ||
			!domi18n.HasErrorID(bErr, i18n.KeyCLIShortHelpNoCluster) {
			t.Fatalf("consumeSubcommandPrefix(%q) 期望 KeyCLIShortHelpNoCluster，实际=%v", bad, bErr)
		}
	}
}
