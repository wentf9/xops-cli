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
		{name: "osfs_allows_winpipe", pkgPath: mod + "/core/osfs", impPath: mod + "/core/osfs/internal/winpipe", wantOK: true},
		{name: "osfs_allows_unixipc", pkgPath: mod + "/core/osfs", impPath: mod + "/core/osfs/internal/unixipc", wantOK: true},
		{name: "osfs_allows_osfsutil", pkgPath: mod + "/core/osfs", impPath: mod + "/core/osfs/internal/osfsutil", wantOK: true},
		{name: "osfs_allows_xsys_unix", pkgPath: mod + "/core/osfs", impPath: "golang.org/x/sys/unix", wantOK: true},
		{name: "osfs_allows_xsys_windows", pkgPath: mod + "/core/osfs", impPath: "golang.org/x/sys/windows", wantOK: true},
		{name: "osfs_denies_plugin", pkgPath: mod + "/core/osfs", impPath: "plugin", wantOK: false},
		{name: "osfs_denies_runtime_cgo", pkgPath: mod + "/core/osfs", impPath: "runtime/cgo", wantOK: false},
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
		{name: "migrate_vault_allows_argon2", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "golang.org/x/crypto/argon2", wantOK: true},
		{name: "migrate_vault_allows_ssh", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "golang.org/x/crypto/ssh", wantOK: true},
		{name: "migrate_vault_denies_scrypt", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "golang.org/x/crypto/scrypt", wantOK: false},
		{name: "migrate_vault_denies_purego", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "github.com/ebitengine/purego", wantOK: false},
		{name: "migrate_vault_denies_dbus", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "github.com/godbus/dbus/v5", wantOK: false},
		{name: "migrate_vault_denies_yaml", pkgPath: mod + "/internal/migrate/legacyvault", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "migrate_allows_yaml", pkgPath: mod + "/internal/migrate/legacyschema", impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "migrate_xformutil_allows_yaml", pkgPath: mod + "/internal/migrate/transform/internal/xformutil", impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "migrate_transform_root_denies_yaml", pkgPath: mod + "/internal/migrate/transform", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "migrate_wizard_denies_yaml", pkgPath: mod + "/internal/migrate/wizard", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "migrate_apply_denies_yaml", pkgPath: mod + "/internal/migrate/apply", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "migrate_allows_ssh", pkgPath: mod + "/internal/migrate/transform", impPath: "golang.org/x/crypto/ssh", wantOK: true},
		{name: "migrate_denies_argon2", pkgPath: mod + "/internal/migrate/transform", impPath: "golang.org/x/crypto/argon2", wantOK: false},
		{name: "migrate_denies_bubbletea", pkgPath: mod + "/internal/migrate/wizard", impPath: "charm.land/bubbletea/v2", wantOK: false},
		{name: "cmd_migrate_prod_denies_yaml", pkgPath: mod + "/cmd/xops-migrate", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "cmd_migrate_prod_denies_ssh", pkgPath: mod + "/cmd/xops-migrate", impPath: "golang.org/x/crypto/ssh", wantOK: false},
		{name: "cmd_migrate_test_allows_yaml", pkgPath: mod + "/cmd/xops-migrate", isTest: true, impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "cmd_migrate_test_allows_ssh", pkgPath: mod + "/cmd/xops-migrate", isTest: true, impPath: "golang.org/x/crypto/ssh", wantOK: true},
		{name: "cmd_migrate_test_denies_purego", pkgPath: mod + "/cmd/xops-migrate", isTest: true, impPath: "github.com/ebitengine/purego", wantOK: false},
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
		{name: "sshnet_mux_allows_windows", pkgPath: mod + "/core/internal/sshnet/mux", impPath: "golang.org/x/sys/windows", wantOK: true},
		{name: "sshnet_forward_denies_windows", pkgPath: mod + "/core/internal/sshnet/forward", impPath: "golang.org/x/sys/windows", wantOK: false},
		{name: "host_yamlcodec_allows_yaml", pkgPath: mod + "/internal/host/store/yamlcodec", impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "host_audit_denies_yaml", pkgPath: mod + "/internal/host/audit", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "entry_tui_allows_bubbletea", pkgPath: mod + "/internal/entry/tui", impPath: "charm.land/bubbletea/v2", wantOK: true},
		{name: "entry_tui_allows_lipgloss", pkgPath: mod + "/internal/entry/tui", impPath: "charm.land/lipgloss/v2", wantOK: true},
		{name: "entry_tui_allows_colorprofile", pkgPath: mod + "/internal/entry/tui", impPath: "github.com/charmbracelet/colorprofile", wantOK: true},
		{name: "entry_tui_test_allows_colorprofile", pkgPath: mod + "/internal/entry/tui_test", isTest: true, impPath: "github.com/charmbracelet/colorprofile", wantOK: true},
		{name: "entry_tuiview_allows_colorprofile", pkgPath: mod + "/internal/entry/tui/internal/tuiview", impPath: "github.com/charmbracelet/colorprofile", wantOK: true},
		{name: "entry_tuiview_test_allows_colorprofile", pkgPath: mod + "/internal/entry/tui/internal/tuiview_test", isTest: true, impPath: "github.com/charmbracelet/colorprofile", wantOK: true},
		{name: "entry_tuitheme_allows_colorprofile", pkgPath: mod + "/internal/entry/tui/internal/tuitheme", impPath: "github.com/charmbracelet/colorprofile", wantOK: true},
		{name: "entry_cli_denies_colorprofile", pkgPath: mod + "/internal/entry/cli", impPath: "github.com/charmbracelet/colorprofile", wantOK: false},
		{name: "entry_sftpshell_denies_colorprofile", pkgPath: mod + "/internal/entry/sftpshell", impPath: "github.com/charmbracelet/colorprofile", wantOK: false},
		{name: "entry_cli_denies_bubbletea", pkgPath: mod + "/internal/entry/cli", impPath: "charm.land/bubbletea/v2", wantOK: false},
		{name: "entry_cmdops_denies_yaml", pkgPath: mod + "/internal/entry/cli/cmdops", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "entry_cmdops_opsfmt_denies_yaml", pkgPath: mod + "/internal/entry/cli/cmdops/internal/opsfmt", impPath: "go.yaml.in/yaml/v3", wantOK: false},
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
		{name: "sys_denies_plugin", pkgPath: mod + "/internal/host/sys", impPath: "plugin", wantOK: false},
		{name: "sys_denies_runtime_cgo", pkgPath: mod + "/internal/host/sys", impPath: "runtime/cgo", wantOK: false},
		{name: "sys_denies_ioutil", pkgPath: mod + "/internal/host/sys", impPath: "io/ioutil", wantOK: false},
		{name: "sys_denies_net_rpc", pkgPath: mod + "/internal/host/sys", impPath: "net/rpc", wantOK: false},
		{name: "sys_denies_cgi", pkgPath: mod + "/internal/host/sys", impPath: "net/http/cgi", wantOK: false},
		{name: "sys_denies_fcgi", pkgPath: mod + "/internal/host/sys", impPath: "net/http/fcgi", wantOK: false},
		{name: "cmd_xops_denies_reflect", pkgPath: mod + "/cmd/xops", impPath: "reflect", wantOK: false},
		{name: "tools_allows_reflect", pkgPath: mod + "/tools/xopsvet/internal/vetutil", impPath: "reflect", wantOK: true},
		{name: "tools_denies_unsafe", pkgPath: mod + "/tools/xopsvet/internal/vetutil", impPath: "unsafe", wantOK: false},
		{name: "vault_keychain_allows_unsafe", pkgPath: mod + "/internal/host/vault/keychain", impPath: "unsafe", wantOK: true},
		{name: "vault_wincred_allows_unsafe", pkgPath: mod + "/internal/host/vault/wincred", impPath: "unsafe", wantOK: true},
		{name: "vault_offline_denies_unsafe", pkgPath: mod + "/internal/host/vault/offline", impPath: "unsafe", wantOK: false},
		{name: "cmd_xops_denies_unsafe", pkgPath: mod + "/cmd/xops", impPath: "unsafe", wantOK: false},
		{name: "sshnet_mux_allows_syscall", pkgPath: mod + "/core/internal/sshnet/mux", impPath: "syscall", wantOK: true},
		{name: "sshnet_forward_denies_syscall", pkgPath: mod + "/core/internal/sshnet/forward", impPath: "syscall", wantOK: false},
		{name: "engine_prod_denies_os_exec", pkgPath: mod + "/core/engine", impPath: "os/exec", wantOK: false},
		{name: "engine_test_allows_os_exec", pkgPath: mod + "/core/engine", isTest: true, impPath: "os/exec", wantOK: true},
		{name: "entry_denies_os", pkgPath: mod + "/internal/entry/cli", impPath: "os", wantOK: false},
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

func TestCheckImportAllowedSharedLeafPathWireAndTextCodec(t *testing.T) {
	mod := vetutil.ModulePrefix
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		{name: "cliflag_allows_domain", pkgPath: mod + "/internal/cliflag", impPath: mod + "/core/domain/algebraic", wantOK: true},
		{name: "cliflag_allows_i18n", pkgPath: mod + "/internal/cliflag", impPath: mod + "/internal/i18n", wantOK: true},
		{name: "cliflag_allows_self_sub", pkgPath: mod + "/internal/cliflag", impPath: mod + "/internal/cliflag/internal/lex", wantOK: true},
		{name: "cliflag_allows_strings", pkgPath: mod + "/internal/cliflag", impPath: "strings", wantOK: true},
		{name: "cliflag_denies_buildinfo", pkgPath: mod + "/internal/cliflag", impPath: mod + "/internal/buildinfo", wantOK: false},
		{name: "cliflag_denies_runtime_debug", pkgPath: mod + "/internal/cliflag", impPath: "runtime/debug", wantOK: false},
		{name: "cliflag_denies_yaml", pkgPath: mod + "/internal/cliflag", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "cliflag_denies_os", pkgPath: mod + "/internal/cliflag", impPath: "os", wantOK: false},
		{name: "cliflag_denies_engine", pkgPath: mod + "/internal/cliflag", impPath: mod + "/core/engine", wantOK: false},
		{name: "cliflag_denies_entry", pkgPath: mod + "/internal/cliflag", impPath: mod + "/internal/entry/cli", wantOK: false},
		{name: "cliflag_denies_migrate", pkgPath: mod + "/internal/cliflag", impPath: mod + "/internal/migrate/apply", wantOK: false},
		{name: "playbookcodec_allows_yaml", pkgPath: mod + "/internal/playbookcodec", impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "playbookcodec_allows_json_v2", pkgPath: mod + "/internal/playbookcodec", impPath: "encoding/json/v2", wantOK: true},
		{name: "playbookcodec_denies_runtime_debug", pkgPath: mod + "/internal/playbookcodec", impPath: "runtime/debug", wantOK: false},
		{name: "buildinfo_allows_runtime_debug", pkgPath: mod + "/internal/buildinfo", impPath: "runtime/debug", wantOK: true},
		{name: "buildinfo_allows_runtime", pkgPath: mod + "/internal/buildinfo", impPath: "runtime", wantOK: true},
		{name: "buildinfo_denies_yaml", pkgPath: mod + "/internal/buildinfo", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "buildinfo_denies_os", pkgPath: mod + "/internal/buildinfo", impPath: "os", wantOK: false},
		{name: "entry_allows_cliflag", pkgPath: mod + "/internal/entry/cli", impPath: mod + "/internal/cliflag", wantOK: true},
		{name: "cmd_xops_allows_buildinfo", pkgPath: mod + "/cmd/xops", impPath: mod + "/internal/buildinfo", wantOK: true},
		{name: "cmd_migrate_allows_cliflag", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/internal/cliflag", wantOK: true},
		{name: "migrate_allows_playbookcodec", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/internal/playbookcodec", wantOK: true},
		{name: "host_allows_buildinfo", pkgPath: mod + "/internal/host/sys", impPath: mod + "/internal/buildinfo", wantOK: true},
		{name: "core_engine_denies_shared_leaf", pkgPath: mod + "/core/engine", impPath: mod + "/internal/buildinfo", wantOK: false},
		{name: "i18n_denies_shared_leaf", pkgPath: mod + "/internal/i18n", impPath: mod + "/internal/cliflag", wantOK: false},
		{name: "pathwire_allows_domain", pkgPath: mod + "/internal/host/pathwire", impPath: mod + "/core/domain/pathalg", wantOK: true},
		{name: "pathwire_allows_ports", pkgPath: mod + "/internal/host/pathwire", impPath: mod + "/core/ports", wantOK: true},
		{name: "pathwire_allows_osfs", pkgPath: mod + "/internal/host/pathwire", impPath: mod + "/core/osfs", wantOK: true},
		{name: "pathwire_allows_i18n", pkgPath: mod + "/internal/host/pathwire", impPath: mod + "/internal/i18n", wantOK: true},
		{name: "pathwire_denies_host_store", pkgPath: mod + "/internal/host/pathwire", impPath: mod + "/internal/host/store", wantOK: false},
		{name: "pathwire_denies_host_vault", pkgPath: mod + "/internal/host/pathwire", impPath: mod + "/internal/host/vault", wantOK: false},
		{name: "pathwire_denies_host_sys", pkgPath: mod + "/internal/host/pathwire", impPath: mod + "/internal/host/sys", wantOK: false},
		{name: "pathwire_denies_engine", pkgPath: mod + "/internal/host/pathwire", impPath: mod + "/core/engine", wantOK: false},
		{name: "pathwire_denies_migrate", pkgPath: mod + "/internal/host/pathwire", impPath: mod + "/internal/migrate/apply", wantOK: false},
		{name: "pathwire_denies_os", pkgPath: mod + "/internal/host/pathwire", impPath: "os", wantOK: false},
		{name: "pathwire_denies_yaml", pkgPath: mod + "/internal/host/pathwire", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "cmd_xops_allows_pathwire", pkgPath: mod + "/cmd/xops/internal/cmdwire", impPath: mod + "/internal/host/pathwire", wantOK: true},
		{name: "cmd_migrate_allows_pathwire", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/internal/host/pathwire", wantOK: true},
		{name: "migrate_apply_allows_pathwire", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/internal/host/pathwire", wantOK: true},
		{name: "migrate_transform_allows_pathwire", pkgPath: mod + "/internal/migrate/transform", impPath: mod + "/internal/host/pathwire", wantOK: true},
		{name: "entry_denies_pathwire", pkgPath: mod + "/internal/entry/cli", impPath: mod + "/internal/host/pathwire", wantOK: false},
		{name: "textcodec_allows_domain", pkgPath: mod + "/core/internal/foundation/textcodec", impPath: mod + "/core/domain/i18n", wantOK: true},
		{name: "textcodec_allows_simplifiedchinese", pkgPath: mod + "/core/internal/foundation/textcodec", impPath: "golang.org/x/text/encoding/simplifiedchinese", wantOK: true},
		{name: "textcodec_denies_other_ext", pkgPath: mod + "/core/internal/foundation/textcodec", impPath: "golang.org/x/text/encoding/japanese", wantOK: false},
		{name: "textcodec_denies_os", pkgPath: mod + "/core/internal/foundation/textcodec", impPath: "os", wantOK: false},
		{name: "textcodec_denies_ports", pkgPath: mod + "/core/internal/foundation/textcodec", impPath: mod + "/core/ports", wantOK: false},
		{name: "engine_allows_textcodec", pkgPath: mod + "/core/engine", impPath: mod + "/core/internal/foundation/textcodec", wantOK: true},
		{name: "mcpruntime_allows_textcodec", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec", impPath: mod + "/core/internal/foundation/textcodec", wantOK: true},
		{name: "usecase_allows_textcodec", pkgPath: mod + "/core/internal/usecase/session", impPath: mod + "/core/internal/foundation/textcodec", wantOK: true},
		{name: "domain_denies_textcodec", pkgPath: mod + "/core/domain/execution", impPath: mod + "/core/internal/foundation/textcodec", wantOK: false},
		{name: "engine_allows_mcpruntime_root", pkgPath: mod + "/core/engine", impPath: mod + "/core/internal/mcpruntime", wantOK: true},
		{name: "engineutil_allows_mcpruntime_root", pkgPath: mod + "/core/engine/internal/engineutil", impPath: mod + "/core/internal/mcpruntime", wantOK: true},
		{name: "engine_prod_denies_mcpruntime_tools", pkgPath: mod + "/core/engine", impPath: mod + "/core/internal/mcpruntime/tools", wantOK: false},
		{name: "engineutil_prod_denies_mcpruntime_wirecodec", pkgPath: mod + "/core/engine/internal/engineutil", impPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec", wantOK: false},
		{name: "engine_prod_denies_mcpruntime_protocol", pkgPath: mod + "/core/engine", impPath: mod + "/core/internal/mcpruntime/protocol", wantOK: false},
		{name: "engine_prod_denies_mcpruntime_internal", pkgPath: mod + "/core/engine", impPath: mod + "/core/internal/mcpruntime/internal/session", wantOK: false},
		{name: "engine_test_allows_mcpruntime_protocol", pkgPath: mod + "/core/engine", isTest: true, impPath: mod + "/core/internal/mcpruntime/protocol", wantOK: true},
		{name: "engine_test_allows_mcpruntime_tools", pkgPath: mod + "/core/engine", isTest: true, impPath: mod + "/core/internal/mcpruntime/tools", wantOK: true},
		{name: "engine_test_denies_mcpruntime_wirecodec", pkgPath: mod + "/core/engine", isTest: true, impPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec", wantOK: false},
		{name: "engine_test_denies_mcpruntime_internal", pkgPath: mod + "/core/engine", isTest: true, impPath: mod + "/core/internal/mcpruntime/internal/session", wantOK: false},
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

func TestCheckImportAllowedTermStyleMatrix(t *testing.T) {
	mod := vetutil.ModulePrefix
	tsPkg := mod + "/internal/termstyle"
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		{name: "termstyle_allows_bytes", pkgPath: tsPkg, impPath: "bytes", wantOK: true},
		{name: "termstyle_allows_errors", pkgPath: tsPkg, impPath: "errors", wantOK: true},
		{name: "termstyle_allows_fmt", pkgPath: tsPkg, impPath: "fmt", wantOK: true},
		{name: "termstyle_allows_hash", pkgPath: tsPkg, impPath: "hash", wantOK: true},
		{name: "termstyle_allows_hash_fnv", pkgPath: tsPkg, impPath: "hash/fnv", wantOK: true},
		{name: "termstyle_allows_io", pkgPath: tsPkg, impPath: "io", wantOK: true},
		{name: "termstyle_allows_slices", pkgPath: tsPkg, impPath: "slices", wantOK: true},
		{name: "termstyle_allows_strings", pkgPath: tsPkg, impPath: "strings", wantOK: true},
		{name: "termstyle_allows_unicode", pkgPath: tsPkg, impPath: "unicode", wantOK: true},
		{name: "termstyle_allows_unicode_utf8", pkgPath: tsPkg, impPath: "unicode/utf8", wantOK: true},
		{name: "termstyle_test_allows_testing", pkgPath: tsPkg + "_test", isTest: true, impPath: "testing", wantOK: true},
		{name: "termstyle_denies_os", pkgPath: tsPkg, impPath: "os", wantOK: false},
		{name: "termstyle_denies_os_exec", pkgPath: tsPkg, impPath: "os/exec", wantOK: false},
		{name: "termstyle_denies_syscall", pkgPath: tsPkg, impPath: "syscall", wantOK: false},
		{name: "termstyle_denies_unsafe", pkgPath: tsPkg, impPath: "unsafe", wantOK: false},
		{name: "termstyle_denies_reflect", pkgPath: tsPkg, impPath: "reflect", wantOK: false},
		{name: "termstyle_denies_embed", pkgPath: tsPkg, impPath: "embed", wantOK: false},
		{name: "termstyle_denies_time", pkgPath: tsPkg, impPath: "time", wantOK: false},
		{name: "termstyle_denies_net", pkgPath: tsPkg, impPath: "net", wantOK: false},
		{name: "termstyle_denies_net_http", pkgPath: tsPkg, impPath: "net/http", wantOK: false},
		{name: "termstyle_denies_filepath", pkgPath: tsPkg, impPath: "path/filepath", wantOK: false},
		{name: "termstyle_denies_sync", pkgPath: tsPkg, impPath: "sync", wantOK: false},
		{name: "termstyle_denies_runtime", pkgPath: tsPkg, impPath: "runtime", wantOK: false},
		{name: "termstyle_denies_context", pkgPath: tsPkg, impPath: "context", wantOK: false},
		{name: "termstyle_denies_io_fs", pkgPath: tsPkg, impPath: "io/fs", wantOK: false},
		{name: "termstyle_denies_log", pkgPath: tsPkg, impPath: "log", wantOK: false},
		{name: "termstyle_test_denies_os", pkgPath: tsPkg + "_test", isTest: true, impPath: "os", wantOK: false},
		{name: "termstyle_denies_thirdparty", pkgPath: tsPkg, impPath: "example.com/thirdparty", wantOK: false},
		{name: "termstyle_denies_yaml", pkgPath: tsPkg, impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "termstyle_denies_xsys_unix", pkgPath: tsPkg, impPath: "golang.org/x/sys/unix", wantOK: false},
		{name: "termstyle_denies_lipgloss", pkgPath: tsPkg, impPath: "charm.land/lipgloss/v2", wantOK: false},
		{name: "termstyle_denies_unicode_norm", pkgPath: tsPkg, impPath: "golang.org/x/text/unicode/norm", wantOK: false},
		{name: "termstyle_prod_denies_goleak", pkgPath: tsPkg, impPath: "go.uber.org/goleak", wantOK: false},
		{name: "termstyle_test_denies_thirdparty", pkgPath: tsPkg + "_test", isTest: true, impPath: "example.com/thirdparty", wantOK: false},
		{name: "termstyle_allows_domain_security", pkgPath: tsPkg, impPath: mod + "/core/domain/security", wantOK: true},
		{name: "termstyle_allows_domain_i18n", pkgPath: tsPkg, impPath: mod + "/core/domain/i18n", wantOK: true},
		{name: "termstyle_allows_self_subpkg", pkgPath: tsPkg, impPath: tsPkg + "/sub", wantOK: true},
		{name: "termstyle_ext_test_allows_self", pkgPath: tsPkg + "_test", isTest: true, impPath: tsPkg, wantOK: true},
		{name: "termstyle_denies_internal_i18n", pkgPath: tsPkg, impPath: mod + "/internal/i18n", wantOK: false},
		{name: "termstyle_denies_cliflag", pkgPath: tsPkg, impPath: mod + "/internal/cliflag", wantOK: false},
		{name: "termstyle_denies_entry", pkgPath: tsPkg, impPath: mod + "/internal/entry/cli", wantOK: false},
		{name: "termstyle_denies_host_sys", pkgPath: tsPkg, impPath: mod + "/internal/host/sys", wantOK: false},
		{name: "termstyle_denies_host_pathwire", pkgPath: tsPkg, impPath: mod + "/internal/host/pathwire", wantOK: false},
		{name: "termstyle_denies_migrate", pkgPath: tsPkg, impPath: mod + "/internal/migrate/apply", wantOK: false},
		{name: "termstyle_denies_cmd_xops", pkgPath: tsPkg, impPath: mod + "/cmd/xops", wantOK: false},
		{name: "termstyle_denies_ports", pkgPath: tsPkg, impPath: mod + "/core/ports", wantOK: false},
		{name: "termstyle_denies_events", pkgPath: tsPkg, impPath: mod + "/core/events", wantOK: false},
		{name: "termstyle_prod_denies_conc", pkgPath: tsPkg, impPath: mod + "/core/conc", wantOK: false},
		{name: "termstyle_denies_osfs", pkgPath: tsPkg, impPath: mod + "/core/osfs", wantOK: false},
		{name: "termstyle_denies_engine", pkgPath: tsPkg, impPath: mod + "/core/engine", wantOK: false},
		{name: "cliflag_allows_termstyle", pkgPath: mod + "/internal/cliflag", impPath: tsPkg, wantOK: true},
		{name: "buildinfo_allows_termstyle", pkgPath: mod + "/internal/buildinfo", impPath: tsPkg, wantOK: true},
		{name: "pathwire_allows_termstyle", pkgPath: mod + "/internal/host/pathwire", impPath: tsPkg, wantOK: true},
		{name: "host_sys_allows_termstyle", pkgPath: mod + "/internal/host/sys", impPath: tsPkg, wantOK: true},
		{name: "host_interact_allows_termstyle", pkgPath: mod + "/internal/host/sys/interact", impPath: tsPkg, wantOK: true},
		{name: "host_vault_allows_termstyle", pkgPath: mod + "/internal/host/vault", impPath: tsPkg, wantOK: true},
		{name: "host_store_allows_termstyle", pkgPath: mod + "/internal/host/store", impPath: tsPkg, wantOK: true},
		{name: "entry_cli_allows_termstyle", pkgPath: mod + "/internal/entry/cli", impPath: tsPkg, wantOK: true},
		{name: "entry_sftpshell_allows_termstyle", pkgPath: mod + "/internal/entry/sftpshell", impPath: tsPkg, wantOK: true},
		{name: "entry_tui_allows_termstyle", pkgPath: mod + "/internal/entry/tui", impPath: tsPkg, wantOK: true},
		{name: "cmd_xops_allows_termstyle", pkgPath: mod + "/cmd/xops", impPath: tsPkg, wantOK: true},
		{name: "migrate_allows_termstyle", pkgPath: mod + "/internal/migrate/wizard", impPath: tsPkg, wantOK: true},
		{name: "migrate_vault_allows_termstyle", pkgPath: mod + "/internal/migrate/legacyvault", impPath: tsPkg, wantOK: true},
		{name: "cmd_migrate_allows_termstyle", pkgPath: mod + "/cmd/xops-migrate", impPath: tsPkg, wantOK: true},
		{name: "core_domain_security_denies_termstyle", pkgPath: mod + "/core/domain/security", impPath: tsPkg, wantOK: false},
		{name: "core_domain_i18n_denies_termstyle", pkgPath: mod + "/core/domain/i18n", impPath: tsPkg, wantOK: false},
		{name: "core_ports_denies_termstyle", pkgPath: mod + "/core/ports", impPath: tsPkg, wantOK: false},
		{name: "core_ports_tck_denies_termstyle", pkgPath: mod + "/core/ports/tck", impPath: tsPkg, wantOK: false},
		{name: "core_events_denies_termstyle", pkgPath: mod + "/core/events", impPath: tsPkg, wantOK: false},
		{name: "core_osfs_denies_termstyle", pkgPath: mod + "/core/osfs", impPath: tsPkg, wantOK: false},
		{name: "core_conc_denies_termstyle", pkgPath: mod + "/core/conc", impPath: tsPkg, wantOK: false},
		{name: "core_foundation_actor_denies_termstyle", pkgPath: mod + "/core/internal/foundation/actor", impPath: tsPkg, wantOK: false},
		{name: "core_pool_denies_termstyle", pkgPath: mod + "/core/internal/pool", impPath: tsPkg, wantOK: false},
		{name: "core_gate_denies_termstyle", pkgPath: mod + "/core/internal/gate", impPath: tsPkg, wantOK: false},
		{name: "core_usecase_denies_termstyle", pkgPath: mod + "/core/internal/usecase/session", impPath: tsPkg, wantOK: false},
		{name: "core_mcpruntime_denies_termstyle", pkgPath: mod + "/core/internal/mcpruntime", impPath: tsPkg, wantOK: false},
		{name: "core_sshnet_denies_termstyle", pkgPath: mod + "/core/internal/sshnet/dial", impPath: tsPkg, wantOK: false},
		{name: "core_sim_denies_termstyle", pkgPath: mod + "/core/internal/sim", impPath: tsPkg, wantOK: false},
		{name: "core_engine_denies_termstyle", pkgPath: mod + "/core/engine", impPath: tsPkg, wantOK: false},
		{name: "core_engine_test_denies_termstyle", pkgPath: mod + "/core/engine", isTest: true, impPath: tsPkg, wantOK: false},
		{name: "internal_i18n_denies_termstyle", pkgPath: mod + "/internal/i18n", impPath: tsPkg, wantOK: false},
		{name: "internal_i18n_test_denies_termstyle", pkgPath: mod + "/internal/i18n", isTest: true, impPath: tsPkg, wantOK: false},
		{name: "tools_xopsvet_denies_termstyle", pkgPath: mod + "/tools/xopsvet/analyzers/archbound", impPath: tsPkg, wantOK: false},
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
