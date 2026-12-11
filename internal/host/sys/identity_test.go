package sys

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestNormalizeWindowsLocalUser(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "github_runner_host_prefix", raw: `fv-az123\runneradmin`, want: "runneradmin"},
		{name: "corp_domain_prefix", raw: `CORP\alice`, want: "alice"},
		{name: "nested_domain_prefix", raw: `DOMAIN\SUB\bob`, want: "bob"},
		{name: "plain_username", raw: "plain", want: "plain"},
		{name: "plain_with_spaces", raw: "  plain  ", want: "plain"},
		{name: "domain_with_surrounding_spaces", raw: "  CORP\\  alice  ", want: "alice"},
		{name: "domain_only_trailing_backslash", raw: `DOMAIN\`, want: ""},
		{name: "domain_trailing_backslash_and_spaces", raw: "DOMAIN\\   ", want: ""},
		{name: "single_backslash", raw: `\`, want: ""},
		{name: "empty", raw: "", want: ""},
		{name: "whitespace_only", raw: " \t\n ", want: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeWindowsLocalUser(tc.raw); got != tc.want {
				t.Fatalf("normalizeWindowsLocalUser(%q) = %q, 期望 %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestNormalizeWindowsLocalUser_CompatibleWithOptionParseUsername(t *testing.T) {
	rawWinUser := `fv-az123\runneradmin`
	if _, err := option.ParseUsername(rawWinUser); err == nil {
		t.Fatalf("未归一化的 Windows 域用户名 %q 必须被 option.ParseUsername 拒绝", rawWinUser)
	}

	norm := normalizeWindowsLocalUser(rawWinUser)
	parsed, err := option.ParseUsername(norm)
	if err != nil {
		t.Fatalf("option.ParseUsername(%q) 失败: %v", norm, err)
	}
	if !parsed.IsValid() || parsed.String() != "runneradmin" {
		t.Fatalf("解析结果 = %q (valid=%v), 期望 %q", parsed.String(), parsed.IsValid(), "runneradmin")
	}

	id, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "fv-az123",
		LocalUser: norm,
		LocalUID:  "S-1-5-21-1000",
		HomeDir:   `C:\Users\runneradmin`,
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo 失败: %v", err)
	}
	parsedFromID, err := option.ParseUsername(id.LocalUser())
	if err != nil || parsedFromID.String() != "runneradmin" {
		t.Fatalf("LocalIdentityInfo.LocalUser() = %q 经 option.ParseUsername 校验失败: parsed=%q err=%v",
			id.LocalUser(), parsedFromID.String(), err)
	}
}
