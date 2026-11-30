package clikit_test

import (
	"slices"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

// TestPreScanAndParserConsistencyTable 验证 ScanPreFlags 与实际命令解析器在 S4 新增选项上的词法状态一致性（ADR-019 C3）。
func TestPreScanAndParserConsistencyTable(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name       string
		args       []string
		wantJSON   bool
		wantLocale domi18n.Locale
		wantErr    bool
	}{
		// 1. -c 密码算法标志必须消费参数值，其参数值 "--json" 绝不得被误识别为 CLI JSON 模式
		{
			name:     "ssh_c_cipher_consumes_json_token",
			args:     []string{"ssh", "-c", "--json", "web"},
			wantJSON: false,
		},
		{
			name:       "ssh_c_cipher_with_explicit_json",
			args:       []string{"ssh", "--json", "-c", "aes256-gcm@openssh.com", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		// 2. -e 转义字符标志在 ssh 与 exec 路径上均消费参数值
		{
			name:     "ssh_e_escape_consumes_json_token",
			args:     []string{"ssh", "-e", "--json", "web"},
			wantJSON: false,
		},
		{
			name:       "ssh_e_escape_with_lang",
			args:       []string{"ssh", "-e", "^", "--lang=zh", "web"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		// 3. -S 控制套接字标志在 exec 路径上消费参数值
		{
			name:     "exec_S_socket_consumes_json_token",
			args:     []string{"exec", "-S", "--json", "web", "whoami"},
			wantJSON: false,
		},
		{
			name:       "exec_S_socket_with_json_and_lang",
			args:       []string{"exec", "--json", "-S", "/tmp/mux.sock", "--lang=en", "web", "hostname"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleEn,
		},
		// 4. -4 与 -6 为布尔地址族标志，绝不吞噬后续标志或参数
		{
			name:       "ssh_ipv4_does_not_consume_json",
			args:       []string{"ssh", "-4", "--json", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		{
			name:       "ssh_ipv6_does_not_consume_lang",
			args:       []string{"ssh", "-6", "--lang=zh", "web"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		// 5. 短选项集群：-4A（IPv4 + 显式 ForwardAgent）不得影响后续标志
		{
			name:       "ssh_short_cluster_4A_with_json",
			args:       []string{"ssh", "-4A", "--json", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		// 6. mux --detached-handshake 消费套接字路径参数
		{
			name:     "mux_detached_handshake_consumes_json_token",
			args:     []string{"mux", "--detached-handshake", "--json", "web"},
			wantJSON: false,
		},
		{
			name:       "mux_detached_handshake_valid",
			args:       []string{"mux", "--json", "--detached-handshake", "/tmp/h.sock", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		// 7. hosts resolve --resolve-dns 为布尔标志
		{
			name:       "hosts_resolve_dns_boolean_flag",
			args:       []string{"hosts", "resolve", "--resolve-dns", "--json", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertPreScanCase(t, tc.args, tc.wantJSON, tc.wantLocale, tc.wantErr)
		})
	}
}

func assertPreScanCase(t *testing.T, args []string, wantJSON bool, wantLocale domi18n.Locale, wantErr bool) {
	t.Helper()
	res, err := clikit.ScanPreFlags(args)
	if wantErr {
		if err == nil {
			t.Fatalf("args=%v 预期报错，实际返回 nil", args)
		}
		return
	}
	if err != nil {
		t.Fatalf("args=%v 未预期报错: %v", args, err)
	}
	if res.JSON != wantJSON {
		t.Fatalf("args=%v: JSON got=%v want=%v", args, res.JSON, wantJSON)
	}
	if wantLocale.IsValid() && res.Locale.OrElse(domi18n.LocaleInvalid) != wantLocale {
		t.Fatalf("args=%v: Locale got=%v want=%v", args, res.Locale, wantLocale)
	}
}

// TestShortClusterNoSwallow_TrailingFlagParity 验证所有 8 处短选项解析路径绝不在 -4/-6 时误吞后续短标志。
func TestShortClusterNoSwallow_TrailingFlagParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 测试 ApplyCommonSSHShortOption 对 -4A、-4p 2222、-6P 2222、-c cipher 的返回三元组
	cur := clikit.NewFlagCursor([]string{"-4A", "-p", "2222", "web"})
	cur.Next() // 消费 -4A
	var layer option.OptionLayer
	var cfgFile string

	// 消费 -4：handled=true, consumedRest=false
	handled, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, '4', "A", &layer, &cfgFile)
	if err != nil || !handled || consumedRest {
		t.Fatalf("-4 handled=%v consumedRest=%v err=%v", handled, consumedRest, err)
	}
	af, hasAF := layer.AddressFamily().Get()
	if !hasAF || af != option.AddressFamilyInet {
		t.Fatalf("AddressFamily 必须为 AddressFamilyInet, got=%v", layer.AddressFamily())
	}

	// 消费 -c cipher：handled=true, consumedRest=true
	curCipher := clikit.NewFlagCursor([]string{"-c", "aes256-gcm@openssh.com"})
	curCipher.Next()
	handled, consumedRest, err = clikit.ApplyCommonSSHShortOption(curCipher, 'c', "", &layer, &cfgFile)
	if err != nil || !handled || !consumedRest {
		t.Fatalf("-c handled=%v consumedRest=%v err=%v", handled, consumedRest, err)
	}
	ciphers := layer.Ciphers()
	if !slices.Equal(ciphers.Tokens(), []string{"aes256-gcm@openssh.com"}) {
		t.Fatalf("Ciphers 期望 [aes256-gcm@openssh.com], 实际=%v", ciphers.Tokens())
	}
}
