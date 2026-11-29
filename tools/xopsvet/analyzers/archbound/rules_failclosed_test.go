package archbound

import (
	"testing"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

func TestCheckImportAllowedOSFSFourLayerTCB(t *testing.T) {
	mod := vetutil.ModulePrefix
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		// LayerCoreOSFS 允许导入 winpipe、unixipc 与 osfsutil 及 x/sys/{unix,windows}
		{name: "osfs_allows_winpipe", pkgPath: mod + "/core/osfs", impPath: mod + "/core/osfs/internal/winpipe", wantOK: true},
		{name: "osfs_allows_unixipc", pkgPath: mod + "/core/osfs", impPath: mod + "/core/osfs/internal/unixipc", wantOK: true},
		{name: "osfs_allows_osfsutil", pkgPath: mod + "/core/osfs", impPath: mod + "/core/osfs/internal/osfsutil", wantOK: true},
		{name: "osfs_allows_xsys_unix", pkgPath: mod + "/core/osfs", impPath: "golang.org/x/sys/unix", wantOK: true},
		{name: "osfs_allows_xsys_windows", pkgPath: mod + "/core/osfs", impPath: "golang.org/x/sys/windows", wantOK: true},
		{name: "osfs_denies_plugin", pkgPath: mod + "/core/osfs", impPath: "plugin", wantOK: false},
		{name: "osfs_denies_runtime_cgo", pkgPath: mod + "/core/osfs", impPath: "runtime/cgo", wantOK: false},
		// LayerCoreOSFSWinPipe 最小权限边界
		{name: "winpipe_allows_xsys_windows", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "golang.org/x/sys/windows", wantOK: true},
		{name: "winpipe_allows_net", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "net", wantOK: true},
		{name: "winpipe_allows_os", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "os", wantOK: true},
		{name: "winpipe_denies_xsys_unix", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "golang.org/x/sys/unix", wantOK: false},
		{name: "winpipe_denies_net_http", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "net/http", wantOK: false},
		{name: "winpipe_denies_os_exec", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "os/exec", wantOK: false},
		{name: "winpipe_denies_syscall", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "syscall", wantOK: false},
		{name: "winpipe_denies_unsafe", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "unsafe", wantOK: false},
		{name: "winpipe_denies_reflect", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "reflect", wantOK: false},
		{name: "winpipe_denies_filepath", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: "path/filepath", wantOK: false},
		{name: "winpipe_denies_domain", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: mod + "/core/domain/pathalg", wantOK: false},
		{name: "winpipe_denies_unixipc", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: mod + "/core/osfs/internal/unixipc", wantOK: false},
		{name: "winpipe_denies_osfsutil", pkgPath: mod + "/core/osfs/internal/winpipe", impPath: mod + "/core/osfs/internal/osfsutil", wantOK: false},
		{name: "winpipe_test_denies_tck", pkgPath: mod + "/core/osfs/internal/winpipe", isTest: true, impPath: mod + "/core/ports/tck", wantOK: false},
		// LayerCoreOSFSUnixIPC 最小权限边界（对 os/os/* 比 winpipe 更严）
		{name: "unixipc_allows_xsys_unix", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "golang.org/x/sys/unix", wantOK: true},
		{name: "unixipc_allows_net", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "net", wantOK: true},
		{name: "unixipc_allows_domain", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: mod + "/core/domain/i18n", wantOK: true},
		{name: "unixipc_allows_ports", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: mod + "/core/ports", wantOK: true},
		{name: "unixipc_allows_self_subpkg", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: mod + "/core/osfs/internal/unixipc/sub", wantOK: true},
		{name: "unixipc_denies_os", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "os", wantOK: false},
		{name: "unixipc_denies_os_exec", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "os/exec", wantOK: false},
		{name: "unixipc_denies_os_signal", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "os/signal", wantOK: false},
		{name: "unixipc_denies_net_http", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "net/http", wantOK: false},
		{name: "unixipc_denies_xsys_windows", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "golang.org/x/sys/windows", wantOK: false},
		{name: "unixipc_denies_other_thirdparty", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "example.com/thirdparty", wantOK: false},
		{name: "unixipc_denies_syscall", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "syscall", wantOK: false},
		{name: "unixipc_denies_unsafe", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "unsafe", wantOK: false},
		{name: "unixipc_denies_reflect", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "reflect", wantOK: false},
		{name: "unixipc_denies_crypto_tls", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "crypto/tls", wantOK: false},
		{name: "unixipc_denies_log_syslog", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "log/syslog", wantOK: false},
		{name: "unixipc_denies_plugin", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "plugin", wantOK: false},
		{name: "unixipc_denies_embed", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "embed", wantOK: false},
		{name: "unixipc_denies_filepath", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: "path/filepath", wantOK: false},
		{name: "unixipc_denies_parent_osfs", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: mod + "/core/osfs", wantOK: false},
		{name: "unixipc_denies_winpipe", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: mod + "/core/osfs/internal/winpipe", wantOK: false},
		{name: "unixipc_denies_osfsutil", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: mod + "/core/osfs/internal/osfsutil", wantOK: false},
		{name: "unixipc_denies_events", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: mod + "/core/events", wantOK: false},
		{name: "unixipc_denies_conc", pkgPath: mod + "/core/osfs/internal/unixipc", impPath: mod + "/core/conc", wantOK: false},
		{name: "unixipc_test_denies_tck", pkgPath: mod + "/core/osfs/internal/unixipc", isTest: true, impPath: mod + "/core/ports/tck", wantOK: false},
		{name: "unixipc_test_denies_os", pkgPath: mod + "/core/osfs/internal/unixipc", isTest: true, impPath: "os", wantOK: false},
		// LayerCoreOSFSInternal（含 osfsutil）默认零特权纯辅助边界
		{name: "osfsutil_allows_domain", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: mod + "/core/domain/pathalg", wantOK: true},
		{name: "osfsutil_allows_ports", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: mod + "/core/ports", wantOK: true},
		{name: "osfsutil_allows_io_fs", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "io/fs", wantOK: true},
		{name: "osfsutil_allows_crypto_rand", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "crypto/rand", wantOK: true},
		{name: "osfsutil_denies_os", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "os", wantOK: false},
		{name: "osfsutil_denies_os_exec", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "os/exec", wantOK: false},
		{name: "osfsutil_denies_net", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "net", wantOK: false},
		{name: "osfsutil_denies_net_http", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "net/http", wantOK: false},
		{name: "osfsutil_denies_syscall", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "syscall", wantOK: false},
		{name: "osfsutil_denies_unsafe", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "unsafe", wantOK: false},
		{name: "osfsutil_denies_reflect", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "reflect", wantOK: false},
		{name: "osfsutil_denies_crypto_tls", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "crypto/tls", wantOK: false},
		{name: "osfsutil_denies_log_syslog", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "log/syslog", wantOK: false},
		{name: "osfsutil_denies_plugin", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "plugin", wantOK: false},
		{name: "osfsutil_denies_embed", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "embed", wantOK: false},
		{name: "osfsutil_denies_filepath", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "path/filepath", wantOK: false},
		{name: "osfsutil_denies_xsys_unix", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "golang.org/x/sys/unix", wantOK: false},
		{name: "osfsutil_denies_xsys_windows", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: "golang.org/x/sys/windows", wantOK: false},
		{name: "osfsutil_denies_parent_osfs", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: mod + "/core/osfs", wantOK: false},
		{name: "osfsutil_denies_winpipe", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: mod + "/core/osfs/internal/winpipe", wantOK: false},
		{name: "osfsutil_denies_unixipc", pkgPath: mod + "/core/osfs/internal/osfsutil", impPath: mod + "/core/osfs/internal/unixipc", wantOK: false},
		{name: "osfsutil_test_denies_tck", pkgPath: mod + "/core/osfs/internal/osfsutil", isTest: true, impPath: mod + "/core/ports/tck", wantOK: false},
		// 外部层禁止穿透导入 osfs 内部子包
		{name: "engine_denies_osfsutil", pkgPath: mod + "/core/engine", impPath: mod + "/core/osfs/internal/osfsutil", wantOK: false},
		{name: "engine_denies_winpipe", pkgPath: mod + "/core/engine", impPath: mod + "/core/osfs/internal/winpipe", wantOK: false},
		{name: "engine_denies_unixipc", pkgPath: mod + "/core/engine", impPath: mod + "/core/osfs/internal/unixipc", wantOK: false},
		{name: "host_denies_osfsutil", pkgPath: mod + "/internal/host/store", impPath: mod + "/core/osfs/internal/osfsutil", wantOK: false},
		{name: "host_denies_unixipc", pkgPath: mod + "/internal/host/store", impPath: mod + "/core/osfs/internal/unixipc", wantOK: false},
		{name: "sshnet_denies_winpipe", pkgPath: mod + "/core/internal/sshnet/mux", impPath: mod + "/core/osfs/internal/winpipe", wantOK: false},
		{name: "sshnet_denies_unixipc", pkgPath: mod + "/core/internal/sshnet/mux", impPath: mod + "/core/osfs/internal/unixipc", wantOK: false},
		{name: "cmd_xops_denies_unixipc", pkgPath: mod + "/cmd/xops", impPath: mod + "/core/osfs/internal/unixipc", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := vetutil.ClassifyPackage(tc.pkgPath)
			reason, ok := checkImportAllowed(src, tc.isTest, tc.impPath)
			if ok != tc.wantOK {
				t.Fatalf("checkImportAllowed(%s, test=%v, %s) = (%q, %v), want %v", tc.pkgPath, tc.isTest, tc.impPath, reason, ok, tc.wantOK)
			}
		})
	}
}

func TestCheckExternalImportFailClosedMatrix(t *testing.T) {
	mod := vetutil.ModulePrefix
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		// 迁移层外部库精确白名单
		{name: "migrate_vault_allows_argon2", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "golang.org/x/crypto/argon2", wantOK: true},
		{name: "migrate_vault_allows_ssh", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "golang.org/x/crypto/ssh", wantOK: true},
		{name: "migrate_vault_denies_scrypt", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "golang.org/x/crypto/scrypt", wantOK: false},
		{name: "migrate_vault_denies_purego", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "github.com/ebitengine/purego", wantOK: false},
		{name: "migrate_vault_denies_dbus", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "github.com/godbus/dbus/v5", wantOK: false},
		{name: "migrate_vault_denies_yaml", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "migrate_allows_yaml", pkgPath: mod + "/internal/migrate/legacyschema", impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "migrate_allows_ssh", pkgPath: mod + "/internal/migrate/transform", impPath: "golang.org/x/crypto/ssh", wantOK: true},
		{name: "migrate_denies_argon2", pkgPath: mod + "/internal/migrate/transform", impPath: "golang.org/x/crypto/argon2", wantOK: false},
		{name: "migrate_denies_bubbletea", pkgPath: mod + "/internal/migrate/wizard", impPath: "charm.land/bubbletea/v2", wantOK: false},
		{name: "cmd_migrate_prod_denies_yaml", pkgPath: mod + "/cmd/xops-migrate", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "cmd_migrate_prod_denies_ssh", pkgPath: mod + "/cmd/xops-migrate", impPath: "golang.org/x/crypto/ssh", wantOK: false},
		{name: "cmd_migrate_test_allows_yaml", pkgPath: mod + "/cmd/xops-migrate", isTest: true, impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "cmd_migrate_test_allows_ssh", pkgPath: mod + "/cmd/xops-migrate", isTest: true, impPath: "golang.org/x/crypto/ssh", wantOK: true},
		{name: "cmd_migrate_test_denies_purego", pkgPath: mod + "/cmd/xops-migrate", isTest: true, impPath: "github.com/ebitengine/purego", wantOK: false},
		// Host Vault 子包锁死
		{name: "vault_root_denies_argon2", pkgPath: mod + "/internal/host/vault", impPath: "golang.org/x/crypto/argon2", wantOK: false},
		{name: "vault_offline_allows_argon2", pkgPath: mod + "/internal/host/vault/offline", impPath: "golang.org/x/crypto/argon2", wantOK: true},
		{name: "vault_offline_allows_chacha", pkgPath: mod + "/internal/host/vault/offline", impPath: "golang.org/x/crypto/chacha20poly1305", wantOK: true},
		{name: "vault_offline_denies_purego", pkgPath: mod + "/internal/host/vault/offline", impPath: "github.com/ebitengine/purego", wantOK: false},
		{name: "vault_keychain_allows_purego", pkgPath: mod + "/internal/host/vault/keychain", impPath: "github.com/ebitengine/purego", wantOK: true},
		{name: "vault_keychain_denies_dbus", pkgPath: mod + "/internal/host/vault/keychain", impPath: "github.com/godbus/dbus/v5", wantOK: false},
		{name: "vault_secretservice_allows_dbus", pkgPath: mod + "/internal/host/vault/secretservice", impPath: "github.com/godbus/dbus/v5", wantOK: true},
		{name: "vault_wincred_allows_windows", pkgPath: mod + "/internal/host/vault/wincred", impPath: "golang.org/x/sys/windows", wantOK: true},
		{name: "vault_helper_allows_argon2", pkgPath: mod + "/internal/host/vault/helper", impPath: "golang.org/x/crypto/argon2", wantOK: true},
		{name: "vault_helper_denies_chacha", pkgPath: mod + "/internal/host/vault/helper", impPath: "golang.org/x/crypto/chacha20poly1305", wantOK: false},
		// SSHNet / HostOther / Entry / Engine / CmdXops 子包锁死与 Fail-Closed
		{name: "sshnet_mux_allows_windows", pkgPath: mod + "/core/internal/sshnet/mux", impPath: "golang.org/x/sys/windows", wantOK: true},
		{name: "sshnet_forward_denies_windows", pkgPath: mod + "/core/internal/sshnet/forward", impPath: "golang.org/x/sys/windows", wantOK: false},
		{name: "host_yamlcodec_allows_yaml", pkgPath: mod + "/internal/host/store/yamlcodec", impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "host_audit_denies_yaml", pkgPath: mod + "/internal/host/audit", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "entry_tui_allows_bubbletea", pkgPath: mod + "/internal/entry/tui", impPath: "charm.land/bubbletea/v2", wantOK: true},
		{name: "entry_tui_allows_lipgloss", pkgPath: mod + "/internal/entry/tui", impPath: "charm.land/lipgloss/v2", wantOK: true},
		{name: "entry_cli_denies_bubbletea", pkgPath: mod + "/internal/entry/cli", impPath: "charm.land/bubbletea/v2", wantOK: false},
		{name: "entry_cmdops_allows_yaml", pkgPath: mod + "/internal/entry/cli/cmdops", impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "entry_cmdasset_denies_yaml", pkgPath: mod + "/internal/entry/cli/cmdasset", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "engine_prod_denies_ssh", pkgPath: mod + "/core/engine", impPath: "golang.org/x/crypto/ssh", wantOK: false},
		{name: "engine_test_allows_ssh", pkgPath: mod + "/core/engine", isTest: true, impPath: "golang.org/x/crypto/ssh", wantOK: true},
		{name: "cmd_xops_prod_denies_ssh", pkgPath: mod + "/cmd/xops", impPath: "golang.org/x/crypto/ssh", wantOK: false},
		{name: "cmd_xops_test_allows_ssh", pkgPath: mod + "/cmd/xops", isTest: true, impPath: "golang.org/x/crypto/ssh", wantOK: true},
		{name: "mcpruntime_denies_thirdparty", pkgPath: mod + "/core/internal/mcpruntime", impPath: "example.com/thirdparty", wantOK: false},
		{name: "unknown_layer_denies_thirdparty", pkgPath: "example.com/rogue", impPath: "example.com/thirdparty", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := vetutil.ClassifyPackage(tc.pkgPath)
			reason, ok := checkImportAllowed(src, tc.isTest, tc.impPath)
			if ok != tc.wantOK {
				t.Fatalf("checkImportAllowed(%s, test=%v, %s) = (%q, %v), want %v", tc.pkgPath, tc.isTest, tc.impPath, reason, ok, tc.wantOK)
			}
		})
	}
}

func TestCheckStdlibImportFailClosedMatrix(t *testing.T) {
	mod := vetutil.ModulePrefix
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		// 全域黑名单与 reflect 隔离
		{name: "sys_denies_plugin", pkgPath: mod + "/internal/host/sys", impPath: "plugin", wantOK: false},
		{name: "sys_denies_runtime_cgo", pkgPath: mod + "/internal/host/sys", impPath: "runtime/cgo", wantOK: false},
		{name: "sys_denies_ioutil", pkgPath: mod + "/internal/host/sys", impPath: "io/ioutil", wantOK: false},
		{name: "sys_denies_net_rpc", pkgPath: mod + "/internal/host/sys", impPath: "net/rpc", wantOK: false},
		{name: "sys_denies_cgi", pkgPath: mod + "/internal/host/sys", impPath: "net/http/cgi", wantOK: false},
		{name: "sys_denies_fcgi", pkgPath: mod + "/internal/host/sys", impPath: "net/http/fcgi", wantOK: false},
		{name: "cmd_xops_denies_reflect", pkgPath: mod + "/cmd/xops", impPath: "reflect", wantOK: false},
		{name: "tools_allows_reflect", pkgPath: mod + "/tools/xopsvet/internal/vetutil", impPath: "reflect", wantOK: true},
		{name: "tools_denies_unsafe", pkgPath: mod + "/tools/xopsvet/internal/vetutil", impPath: "unsafe", wantOK: false},
		// unsafe / os/exec / syscall 最小授权
		{name: "vault_keychain_allows_unsafe", pkgPath: mod + "/internal/host/vault/keychain", impPath: "unsafe", wantOK: true},
		{name: "vault_wincred_allows_unsafe", pkgPath: mod + "/internal/host/vault/wincred", impPath: "unsafe", wantOK: true},
		{name: "vault_offline_denies_unsafe", pkgPath: mod + "/internal/host/vault/offline", impPath: "unsafe", wantOK: false},
		{name: "cmd_xops_denies_unsafe", pkgPath: mod + "/cmd/xops", impPath: "unsafe", wantOK: false},
		{name: "sshnet_mux_allows_syscall", pkgPath: mod + "/core/internal/sshnet/mux", impPath: "syscall", wantOK: true},
		{name: "sshnet_forward_denies_syscall", pkgPath: mod + "/core/internal/sshnet/forward", impPath: "syscall", wantOK: false},
		{name: "engine_prod_denies_os_exec", pkgPath: mod + "/core/engine", impPath: "os/exec", wantOK: false},
		{name: "engine_test_allows_os_exec", pkgPath: mod + "/core/engine", isTest: true, impPath: "os/exec", wantOK: true},
		{name: "entry_denies_os", pkgPath: mod + "/internal/entry/cli", impPath: "os", wantOK: false},
		// 迁移三层标准库隔离
		{name: "migrate_vault_allows_hkdf", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "crypto/hkdf", wantOK: true},
		{name: "migrate_vault_denies_os_prod", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "os", wantOK: false},
		{name: "migrate_vault_denies_net_prod", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "net", wantOK: false},
		{name: "migrate_vault_denies_net_test", pkgPath: mod + "/internal/migrate/legacyvault", isTest: true, impPath: "net", wantOK: false},
		{name: "migrate_vault_denies_os_exec_test", pkgPath: mod + "/internal/migrate/legacyvault", isTest: true, impPath: "os/exec", wantOK: false},
		{name: "migrate_vault_denies_log_prod", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "log/slog", wantOK: false},
		{name: "migrate_vault_denies_unsafe", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "unsafe", wantOK: false},
		{name: "migrate_vault_denies_syscall", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "syscall", wantOK: false},
		{name: "migrate_denies_net_prod", pkgPath: mod + "/internal/migrate/transform", impPath: "net/http", wantOK: false},
		{name: "migrate_denies_os_exec_test", pkgPath: mod + "/internal/migrate/transform", isTest: true, impPath: "os/exec", wantOK: false},
		{name: "migrate_denies_syscall", pkgPath: mod + "/internal/migrate/apply", impPath: "syscall", wantOK: false},
		{name: "cmd_migrate_allows_os_signal", pkgPath: mod + "/cmd/xops-migrate", impPath: "os/signal", wantOK: true},
		{name: "cmd_migrate_allows_syscall", pkgPath: mod + "/cmd/xops-migrate", impPath: "syscall", wantOK: true},
		{name: "cmd_migrate_prod_denies_os_exec", pkgPath: mod + "/cmd/xops-migrate", impPath: "os/exec", wantOK: false},
		{name: "cmd_migrate_test_allows_os_exec", pkgPath: mod + "/cmd/xops-migrate", isTest: true, impPath: "os/exec", wantOK: true},
		{name: "cmd_migrate_prod_denies_net", pkgPath: mod + "/cmd/xops-migrate", impPath: "net", wantOK: false},
		// 未知层 default Fail-Closed
		{name: "unknown_layer_denies_fmt", pkgPath: "example.com/rogue", impPath: "fmt", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := vetutil.ClassifyPackage(tc.pkgPath)
			reason, ok := checkImportAllowed(src, tc.isTest, tc.impPath)
			if ok != tc.wantOK {
				t.Fatalf("checkImportAllowed(%s, test=%v, %s) = (%q, %v), want %v", tc.pkgPath, tc.isTest, tc.impPath, reason, ok, tc.wantOK)
			}
		})
	}
}
