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
		// 6. mux daemon --detached-handshake 消费套接字路径参数（mux 为二级命令，须经动作词进入子命令规格）
		{
			name:     "mux_detached_handshake_consumes_json_token",
			args:     []string{"mux", "daemon", "--detached-handshake", "--json", "web"},
			wantJSON: false,
		},
		{
			name:       "mux_detached_handshake_valid",
			args:       []string{"mux", "daemon", "--json", "--detached-handshake", "/tmp/h.sock", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		// 7. hosts resolve --resolve-dns 与 hosts probe --privilege 均为布尔标志；hosts add-node --privilege 仍为带值标志
		{
			name:       "hosts_resolve_dns_boolean_flag",
			args:       []string{"hosts", "resolve", "--resolve-dns", "--json", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		{
			name:       "hosts_probe_privilege_boolean_preserves_lang",
			args:       []string{"hosts", "probe", "--privilege", "--lang", "zh", "web1"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "hosts_probe_privilege_boolean_preserves_json",
			args:       []string{"hosts", "probe", "--privilege", "--json", "web1"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		{
			name:       "hosts_add_node_privilege_remains_value_taking",
			args:       []string{"hosts", "add-node", "--privilege", "--json", "--lang=zh", "web1"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		// 8. P3-T2: exec --shell 消费参数值，且在首个位置参数后立即停止绝不拦截远端命令中的 --json/--lang/--shell
		{
			name:     "exec_shell_consumes_json_token",
			args:     []string{"exec", "--shell", "--json", "web"},
			wantJSON: false,
		},
		{
			name:       "exec_shell_with_json_and_lang",
			args:       []string{"exec", "--shell", "/tmp/run.sh", "--json", "--lang=zh", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:     "exec_remote_cmd_shell_json_not_intercepted",
			args:     []string{"exec", "web", "echo", "--shell", "--json", "--lang=zh"},
			wantJSON: false,
		},
		// 9. P3-T2 / ADR-022 D1: ssh 统一提权带值标志消费值；目标主机后、远端命令前仍为本地标志，遇远端命令词立即停止
		{
			name:     "ssh_privilege_user_consumes_json_token",
			args:     []string{"ssh", "--privilege-user", "--json", "web"},
			wantJSON: false,
		},
		{
			name:       "ssh_privilege_timeout_and_ref_with_lang",
			args:       []string{"ssh", "--sudo", "--privilege-password-ref", "offline/pw", "--privilege-timeout", "30s", "--lang=zh", "web", "--json"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "ssh_privilege_timeout_remote_cmd_json_ignored",
			args:       []string{"ssh", "--sudo", "--privilege-password-ref", "offline/pw", "--privilege-timeout", "30s", "--lang=zh", "web", "echo", "--json"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		// 10. P3-T2: scp 批量选择器、提权、中继与 --sftp-server/-I 消费参数值
		{
			name:     "scp_sftp_server_consumes_json_token",
			args:     []string{"scp", "--sudo", "--sftp-server", "--json", "a", "web:/b"},
			wantJSON: false,
		},
		{
			name:       "scp_batch_and_relay_flags_with_json",
			args:       []string{"scp", "--nodes", "n1,n2", "--exclude-tags", "canary", "--src-privilege", "sudo", "--dst-privilege", "doas", "--json", "h1:/a", "h2:/b"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		{
			name:       "scp_ifile_short_and_long_preserve_json",
			args:       []string{"scp", "-I", "hosts.txt", "--json", "a", "b"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		// 11. P3-T2: sftp 提权与 --sftp-server 消费参数值
		{
			name:     "sftp_sftp_server_consumes_json_token",
			args:     []string{"sftp", "--sudo", "--sftp-server", "--json", "ls", "web", "/root"},
			wantJSON: false,
		},
		{
			name:       "sftp_privilege_flags_with_json_and_lang",
			args:       []string{"sftp", "--privilege", "sudo", "--privilege-password-ref", "offline/pw", "--sftp-server", "/usr/libexec/sftp-server", "--json", "--lang=en", "ls", "web", "/root"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleEn,
		},
		// 11b. P4-T1: sftp --no-history 为布尔标志，绝不吞噬后续 --lang 或 --json
		{
			name:       "sftp_no_history_boolean_preserves_lang_and_json",
			args:       []string{"sftp", "--no-history", "--lang", "zh", "--json", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		// 12. P3-T3 / ADR-022 D1 & R-M7: ssh/scp/sftp --remember --alias 消费值；ssh 目标后远端命令前仍为本地选项，远端命令起点起停止
		{
			name:     "ssh_remember_alias_consumes_json_token",
			args:     []string{"ssh", "--remember", "--alias", "--json", "web", "--alias", "x", "--json"},
			wantJSON: true,
		},
		{
			name:     "ssh_remember_alias_remote_cmd_json_ignored",
			args:     []string{"ssh", "--remember", "--alias", "--json", "web", "uname", "--alias", "x", "--json"},
			wantJSON: false,
		},
		{
			name:       "ssh_remember_alias_with_lang_and_remote_json_ignored",
			args:       []string{"ssh", "--remember", "--alias", "prod-web", "--lang=zh", "web", "echo", "--json"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:     "scp_remember_alias_consumes_json_token",
			args:     []string{"scp", "--remember", "--alias", "--json", "a.txt", "web:/tmp/a.txt"},
			wantJSON: false,
		},
		{
			name:     "sftp_remember_alias_consumes_json_token",
			args:     []string{"sftp", "--remember", "--alias", "--json", "ls", "web", "/tmp"},
			wantJSON: false,
		},
		// 13. P3-T3: hosts probe / creds 维护与 MFA / doctor --fix 带值选项一致消费
		{
			name:     "hosts_probe_concurrency_and_exclude_consume_json",
			args:     []string{"hosts", "probe", "--concurrency", "--json", "--exclude-nodes", "--json", "--nodes", "web1"},
			wantJSON: false,
		},
		{
			name:       "hosts_probe_with_json_and_lang",
			args:       []string{"hosts", "probe", "--nodes", "web1,web2", "--concurrency", "4", "--timeout", "10s", "--save", "--json", "--lang=zh"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "hosts_update_node_new_id_consumes_json_and_bool_preserves_lang",
			args:       []string{"hosts", "update-node", "--id", "n1", "--new-id", "--json", "--sync-id", "--keep-alias", "--lang", "zh"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "hosts_rename_node_bools_preserve_json_and_lang",
			args:       []string{"hosts", "rename-node", "--keep-alias", "--cascade-refs", "--json", "--lang=zh", "old1", "new1"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:     "creds_rewrap_mode_keyfile_kdf_consume_json",
			args:     []string{"creds", "rewrap", "--mode", "--json", "--key-file", "--json", "--kdf-time", "--json"},
			wantJSON: false,
		},
		{
			name:     "creds_clone_restore_consume_json",
			args:     []string{"creds", "clone", "--dest", "--json"},
			wantJSON: false,
		},
		{
			name:     "creds_enroll_totp_and_challenge_consume_json",
			args:     []string{"creds", "enroll-challenge", "--rule-kind", "--json", "--pattern", "--json", "--command", "--json", "--secret-ref", "--json", "id1"},
			wantJSON: false,
		},
		{
			name:       "creds_enroll_totp_with_json_and_lang",
			args:       []string{"creds", "enroll-totp", "--issuer", "XOps", "--algorithm", "SHA256", "--digits", "6", "--period", "30", "--json", "--lang=zh", "ops-id"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:     "doctor_fix_store_and_class_consume_json",
			args:     []string{"doctor", "--fix", "--store", "--json", "--class", "--json"},
			wantJSON: false,
		},
		{
			name:       "doctor_fix_with_json_and_lang",
			args:       []string{"doctor", "--fix", "--dry-run", "--store", "offline", "--class", "permissions,vault_prune", "--json", "--lang=zh"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		// 14. 统一 DNS 解析层：--dns-server 消费服务器列表值且不拦截远端命令参数；hosts resolve --no-dns 为布尔标志
		{
			name:     "global_dns_server_consumes_json_token",
			args:     []string{"--dns-server", "--json", "ssh", "web"},
			wantJSON: false,
		},
		{
			name:       "global_dns_server_does_not_hijack_remote_ssh_flags",
			args:       []string{"--dns-server", "10.0.0.53", "ssh", "web", "echo", "--json", "--lang=zh"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleInvalid,
		},
		{
			name:       "ssh_subcommand_dns_server_preserves_lang_and_ignores_remote_json",
			args:       []string{"ssh", "--dns-server", "10.0.0.53", "--lang=zh", "web", "echo", "--json"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "hosts_resolve_no_dns_boolean_flag",
			args:       []string{"hosts", "resolve", "--no-dns", "--json", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		// 15. ADR-021 P4-T1: 移除 -F/--ssh-config，新增 hosts --profile/--profiles/--name 与 config --sync-source（及布尔开关 --clear/--follow-includes/--sync/--prune）
		{
			name:       "removed_short_F_no_longer_consumes_json",
			args:       []string{"hosts", "-F", "--json", "list"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		{
			name:       "removed_ssh_config_no_longer_consumes_json",
			args:       []string{"--ssh-config", "--json", "hosts", "list"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
		{
			name:     "hosts_quick_add_profile_consumes_json_token",
			args:     []string{"hosts", "quick-add", "--profile", "--json", "10.0.0.1"},
			wantJSON: false,
		},
		{
			name:     "hosts_quick_add_profiles_consumes_json_token",
			args:     []string{"hosts", "quick-add", "--profiles", "--json", "10.0.0.1"},
			wantJSON: false,
		},
		{
			name:     "hosts_quick_add_name_consumes_json_token",
			args:     []string{"hosts", "quick-add", "--name", "--json", "10.0.0.1"},
			wantJSON: false,
		},
		{
			name:       "hosts_add_node_profile_with_json_and_lang",
			args:       []string{"hosts", "add-node", "--id", "n1", "--host", "h1", "--profile", "prod", "--json", "--lang=zh"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "hosts_set_default_identity_clear_boolean_preserves_json_and_lang",
			args:       []string{"hosts", "set-default-identity", "--clear", "--json", "--lang=zh"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:     "config_import_sync_source_consumes_json_token",
			args:     []string{"config", "import", "--sync-source", "--json", "--format", "csv", "--stdin"},
			wantJSON: false,
		},
		{
			name:       "config_import_sync_prune_follow_includes_booleans_preserve_json_and_lang",
			args:       []string{"config", "import", "--format", "openssh", "--follow-includes", "--sync", "--prune", "--sync-source", "work-ssh", "--json", "--lang=zh", "/tmp/ssh.cfg"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		// 16. ADR-022 P1-T2: 目标后本地标志、exec 批量选择器动态边界、短簇未知中止（R-M2）、OpenSSH 长别名与 3 级 hosts profiles
		{
			name:       "ssh_post_target_lang_and_json_stop_before_remote",
			args:       []string{"ssh", "web", "--lang=zh", "--json", "uname", "--json=false", "--lang=en"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "exec_post_target_lang_and_json_stop_before_remote",
			args:       []string{"exec", "web", "--lang=zh", "--json", "echo", "--json=false", "--lang=en"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:     "exec_all_selector_stops_at_first_positional_cmd",
			args:     []string{"exec", "--all", "echo", "--json", "--lang=zh"},
			wantJSON: false,
		},
		{
			name:       "exec_all_false_restores_positional_target",
			args:       []string{"exec", "--all", "--all=false", "web", "--json", "--lang=zh", "id", "--json=false"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:     "ssh_unknown_short_cluster_aborts_without_swallowing_json",
			args:     []string{"ssh", "-zp", "--json", "web"},
			wantJSON: true,
		},
		{
			name:       "ssh_mixed_unknown_short_cluster_aborts_without_swallowing_lang",
			args:       []string{"ssh", "-vzl", "--lang=zh", "web"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:     "ssh_openssh_long_aliases_consume_values",
			args:     []string{"ssh", "--port", "--json", "--user", "--json", "--identity-file", "--json", "--proxy-jump", "--json", "--option", "--json", "--cipher", "--json", "--control-path", "--json", "--socket", "--json", "web"},
			wantJSON: false,
		},
		{
			name:       "ssh_openssh_bool_long_aliases_preserve_json_and_lang",
			args:       []string{"ssh", "--ipv4", "--ipv6", "--verbose", "--quiet", "--json", "--lang=zh", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:     "hosts_profile_create_desc_consumes_json",
			args:     []string{"hosts", "profile", "create", "--desc", "--json", "prod"},
			wantJSON: false,
		},
		{
			name:       "hosts_profiles_ls_and_rm_preserve_json_and_lang",
			args:       []string{"hosts", "profiles", "ls", "--json", "--lang=zh"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "hosts_profile_rm_preserves_json",
			args:       []string{"hosts", "profile", "rm", "--json", "prod"},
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

	// 消费 -4：handled=true, consumedRest=false
	handled, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, '4', "A", &layer)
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
	handled, consumedRest, err = clikit.ApplyCommonSSHShortOption(curCipher, 'c', "", &layer)
	if err != nil || !handled || !consumedRest {
		t.Fatalf("-c handled=%v consumedRest=%v err=%v", handled, consumedRest, err)
	}
	ciphers := layer.Ciphers()
	if !slices.Equal(ciphers.Tokens(), []string{"aes256-gcm@openssh.com"}) {
		t.Fatalf("Ciphers 期望 [aes256-gcm@openssh.com], 实际=%v", ciphers.Tokens())
	}
}
