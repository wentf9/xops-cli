package assetfmt

import (
	"errors"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func TestProbeSpecFromSelectionItem_PreservesInlineOverrides(t *testing.T) {
	defer goleak.VerifyNone(t)

	nid, err := inventory.ParseNodeID("web-1")
	if err != nil {
		t.Fatalf("ParseNodeID: %v", err)
	}
	cases := []struct {
		name     string
		origin   option.OriginKind
		raw      string
		label    string
		wantSpec string
		wantDisp string
	}{
		{"managed_inline_user", option.OriginManaged, "root@web-1", "web-1", "root@web-1", "root@web-1"},
		{"managed_ns_inline_user", option.OriginManaged, "managed:root@web-1", "web-1", "managed:root@web-1", "managed:root@web-1"},
		{"managed_inline_port", option.OriginManaged, "web-1:2222", "web-1", "web-1:2222", "web-1:2222"},
		{"managed_ns_inline_port", option.OriginManaged, "managed:web-1:2222", "web-1", "managed:web-1:2222", "managed:web-1:2222"},
		{"managed_ipv6_port", option.OriginManaged, "[::1]:2222", "web-1", "[::1]:2222", "[::1]:2222"},
		{"managed_plain_id", option.OriginManaged, "web-1", "web-1", "web-1", "web-1"},
		{"managed_plain_alias", option.OriginManaged, "web-alias", "web-1", "web-1", "web-alias"},
		{"managed_plain_ns", option.OriginManaged, "managed:web-alias", "web-1", "web-1", "managed:web-alias"},
		{"managed_bare_ipv6", option.OriginManaged, "fe80::1", "web-1", "web-1", "fe80::1"},
		{"managed_empty_raw", option.OriginManaged, "", "web-1", "web-1", "web-1"},
		{"adhoc_raw", option.OriginAdHoc, "ops@10.0.0.9:2222", "10.0.0.9", "ops@10.0.0.9:2222", "ops@10.0.0.9:2222"},
		{"adhoc_label_fallback", option.OriginAdHoc, "", "prod-bastion", "prod-bastion", "prod-bastion"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var item engine.SelectionItem
			item.NodeID = nid
			item.Summary.OriginKind = tc.origin
			item.Summary.RawInput = tc.raw
			item.Summary.NodeLabel = tc.label
			if got := probeTargetFromSelectionItem(item); got.Spec != tc.wantSpec || got.Display != tc.wantDisp {
				t.Fatalf("probeTargetFromSelectionItem(%+v)=%+v, want spec=%q disp=%q", tc, got, tc.wantSpec, tc.wantDisp)
			}
		})
	}
}

func TestParseHostsProbeFlags_CliflagParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	f, err := ParseHostsProbeFlags([]string{
		"--port", "2222", "--user", "ops", "--identity-file", "~/.ssh/k1",
		"--proxy-jump", "bastion", "--option", "BatchMode=yes",
		"--cipher", "aes256-gcm@openssh.com", "--ipv4", "--ipv6",
		"--privilege", "--", "  -host-1  ",
	})
	if err != nil {
		t.Fatalf("ParseHostsProbeFlags 失败: %v", err)
	}
	if !f.Privilege || len(f.Pos) != 1 || f.Pos[0] != "-host-1" {
		t.Fatalf("probe 标志或目标归一化失配: priv=%v pos=%v", f.Privilege, f.Pos)
	}
	if fam, ok := f.CLIOpts.AddressFamily().Get(); !ok || fam != option.AddressFamilyInet6 {
		t.Fatalf("--ipv4 --ipv6 末次覆盖失配: ok=%v fam=%v", ok, fam)
	}

	multi, err := ParseHostsProbeFlags([]string{"ubuntu", "bsd", "win", "ubuntu"})
	if err != nil || len(multi.Pos) != 3 || multi.Pos[0] != "ubuntu" || multi.Pos[1] != "bsd" || multi.Pos[2] != "win" {
		t.Fatalf("多位置目标解析失配: pos=%v err=%v", multi.Pos, err)
	}

	h, err := ParseHostsProbeFlags([]string{"--concurrency", "0", "-h", "--lang", "zh"})
	if err != nil || !h.Common.ShowHelp || h.Common.Locale.OrElse(domi18n.LocaleEn) != domi18n.LocaleZh {
		t.Fatalf("--concurrency 0 -h --lang zh 帮助短路失配: h=%+v err=%v", h.Common, err)
	}
	if _, err := ParseHostsProbeFlags([]string{"--lang", "fr", "-h"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("--lang fr -h 期望 ErrUsage，实际=%v", err)
	}

	for _, bad := range [][]string{
		{""},
		{"   "},
		{"--", ""},
		{"", "--all"},
		{"-hp", "web-1"},
		{"--ipv4=false", "web-1"},
	} {
		if _, err := ParseHostsProbeFlags(bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("ParseHostsProbeFlags(%v) 期望 ErrUsage，实际=%v", bad, err)
		}
	}
}

func TestParseVaultAndRename_HelpAndDashBoundary(t *testing.T) {
	defer goleak.VerifyNone(t)

	rn, err := ParseRenameNodeFlags([]string{"--keep-alias", "--", "-old", "-new"})
	if err != nil || !rn.KeepAlias || !rn.CascadeRefs || len(rn.Pos) != 2 || rn.Pos[0] != "-old" || rn.Pos[1] != "-new" {
		t.Fatalf("ParseRenameNodeFlags -- 透传失配: %+v err=%v", rn, err)
	}

	totpHelp, err := ParseEnrollTOTPArgs([]string{"--digits", "0", "-h", "--lang", "zh"})
	if err != nil || !totpHelp.Common.ShowHelp || totpHelp.Common.Locale.OrElse(domi18n.LocaleEn) != domi18n.LocaleZh {
		t.Fatalf("ParseEnrollTOTPArgs 帮助短路失配: %+v err=%v", totpHelp.Common, err)
	}
	if _, err := ParseEnrollChallengeArgs([]string{"-h", "--lang", "fr"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("ParseEnrollChallengeArgs -h --lang fr 期望 ErrUsage，实际=%v", err)
	}
	if _, err := ParseVaultRewrapArgs(nil, []string{"--", "extra"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("ParseVaultRewrapArgs -- extra 期望 ErrUsage，实际=%v", err)
	}
	if _, err := ParseVaultDirOpArgs(VaultLeafSpec("clone"), []string{"--overwrite", "--dest", "/tmp/x", "--"}, "dest", "overwrite"); err != nil {
		t.Fatalf("ParseVaultDirOpArgs 末尾空 -- 应放行: %v", err)
	}
}
