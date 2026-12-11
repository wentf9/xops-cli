package clikit_test

import (
	"slices"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func TestPreScanAndParserConsistencyTable(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name       string
		args       []string
		wantJSON   bool
		wantLocale domi18n.Locale
		wantErr    bool
	}{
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
		{
			name:       "ssh_short_cluster_4A_with_json",
			args:       []string{"ssh", "-4A", "--json", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleInvalid,
		},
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
			name:       "hosts_node_add_privilege_remains_value_taking",
			args:       []string{"hosts", "node", "add", "--privilege", "--json", "--lang=zh", "web1"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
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
		{
			name:       "sftp_no_history_boolean_preserves_lang_and_json",
			args:       []string{"sftp", "--no-history", "--lang", "zh", "--json", "web"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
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
			name:       "hosts_node_update_new_id_consumes_json_and_bool_preserves_lang",
			args:       []string{"hosts", "node", "update", "--id", "n1", "--new-id", "--json", "--sync-id", "--keep-alias", "--lang", "zh"},
			wantJSON:   false,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "hosts_node_rename_bools_preserve_json_and_lang",
			args:       []string{"hosts", "node", "rename", "--keep-alias", "--cascade-refs", "--json", "--lang=zh", "old1", "new1"},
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
			name:     "hosts_add_profile_consumes_json_token",
			args:     []string{"hosts", "add", "--profile", "--json", "10.0.0.1"},
			wantJSON: false,
		},
		{
			name:     "hosts_add_profiles_consumes_json_token",
			args:     []string{"hosts", "add", "--profiles", "--json", "10.0.0.1"},
			wantJSON: false,
		},
		{
			name:     "hosts_add_name_consumes_json_token",
			args:     []string{"hosts", "add", "--name", "--json", "10.0.0.1"},
			wantJSON: false,
		},
		{
			name:       "hosts_node_add_profile_with_json_and_lang",
			args:       []string{"hosts", "node", "add", "--id", "n1", "--host", "h1", "--profile", "prod", "--json", "--lang=zh"},
			wantJSON:   true,
			wantLocale: domi18n.LocaleZh,
		},
		{
			name:       "hosts_default_identity_clear_boolean_preserves_json_and_lang",
			args:       []string{"hosts", "default-identity", "--clear", "--json", "--lang=zh"},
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
			name: "ssh_openssh_long_aliases_consume_values",
			args: []string{
				"ssh", "--port", "--json", "--user", "--json", "--identity-file", "--json",
				"--proxy-jump", "--json", "--option", "--json", "--cipher", "--json",
				"--control-path", "--json", "--socket", "--json", "web",
			},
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

func TestShortClusterNoSwallow_TrailingFlagParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	spec := cliflag.CommandSpec{
		Name:       "ssh-short-test",
		StopPolicy: cliflag.StopAtDash,
		Flags: cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs(),
			[]cliflag.FlagDef{{ID: "forward-agent", Long: "forward-agent", Shorts: []byte{'A'}, Kind: cliflag.FlagBool}},
		),
	}
	parsed, err := cliflag.Parse(spec, []string{"-4A", "-p", "2222", "-c", "aes256-gcm@openssh.com", "web"})
	if err != nil {
		t.Fatalf("cliflag.Parse 失败: %v", err)
	}
	var layer option.OptionLayer
	sawA := false
	for _, occ := range parsed.Occurrences {
		if occ.ID == "forward-agent" {
			sawA = occ.BoolVal
			continue
		}
		if handled, aErr := clikit.ApplyCommonSSHOccurrence(occ, &layer); !handled || aErr != nil {
			t.Fatalf("ApplyCommonSSHOccurrence(%+v): handled=%v err=%v", occ, handled, aErr)
		}
	}
	if !sawA {
		t.Fatal("-4A 中的 -A 不得被 -4 误吞")
	}
	af, hasAF := layer.AddressFamily().Get()
	if !hasAF || af != option.AddressFamilyInet {
		t.Fatalf("AddressFamily 必须为 AddressFamilyInet, got=%v", layer.AddressFamily())
	}
	ciphers := layer.Ciphers()
	if !slices.Equal(ciphers.Tokens(), []string{"aes256-gcm@openssh.com"}) {
		t.Fatalf("Ciphers 期望 [aes256-gcm@openssh.com], 实际=%v", ciphers.Tokens())
	}
}
