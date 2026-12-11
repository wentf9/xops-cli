package archbound

import (
	"go/ast"
	"go/token"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

func TestCheckImportAllowedDomainSubpackageStdlibAndNorm(t *testing.T) {
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		{
			name:    "domain_secret_allows_runtime_secret_prod",
			pkgPath: vetutil.ModulePrefix + "/core/domain/secret",
			impPath: "runtime/secret",
			wantOK:  true,
		},
		{
			name:    "domain_secret_allows_runtime_secret_test",
			pkgPath: vetutil.ModulePrefix + "/core/domain/secret_test",
			isTest:  true,
			impPath: "runtime/secret",
			wantOK:  true,
		},
		{
			name:    "domain_secret_allows_crypto_hmac_prod",
			pkgPath: vetutil.ModulePrefix + "/core/domain/secret",
			impPath: "crypto/hmac",
			wantOK:  true,
		},
		{
			name:    "domain_secret_allows_crypto_hmac_test",
			pkgPath: vetutil.ModulePrefix + "/core/domain/secret_test",
			isTest:  true,
			impPath: "crypto/hmac",
			wantOK:  true,
		},
		{
			name:    "domain_option_denies_crypto_hmac",
			pkgPath: vetutil.ModulePrefix + "/core/domain/option",
			impPath: "crypto/hmac",
			wantOK:  false,
		},
		{
			name:    "domain_other_denies_crypto_hmac",
			pkgPath: vetutil.ModulePrefix + "/core/domain/algebraic",
			impPath: "crypto/hmac",
			wantOK:  false,
		},
		{
			name:    "domain_i18n_denies_crypto_hmac",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n",
			impPath: "crypto/hmac",
			wantOK:  false,
		},
		{
			name:    "domain_secret_denies_crypto_sha1",
			pkgPath: vetutil.ModulePrefix + "/core/domain/secret",
			impPath: "crypto/sha1",
			wantOK:  false,
		},
		{
			name:    "domain_option_allows_crypto_sha1",
			pkgPath: vetutil.ModulePrefix + "/core/domain/option",
			impPath: "crypto/sha1",
			wantOK:  true,
		},
		{
			name:    "domain_option_denies_runtime_secret",
			pkgPath: vetutil.ModulePrefix + "/core/domain/option",
			impPath: "runtime/secret",
			wantOK:  false,
		},
		{
			name:    "domain_other_denies_runtime_secret_and_sha1",
			pkgPath: vetutil.ModulePrefix + "/core/domain/algebraic",
			impPath: "runtime/secret",
			wantOK:  false,
		},
		{
			name:    "domain_other_denies_crypto_sha1",
			pkgPath: vetutil.ModulePrefix + "/core/domain/algebraic",
			impPath: "crypto/sha1",
			wantOK:  false,
		},
		{
			name:    "domain_allows_unicode_norm",
			pkgPath: vetutil.ModulePrefix + "/core/domain/pathalg",
			impPath: "golang.org/x/text/unicode/norm",
			wantOK:  true,
		},
		{
			name:    "domain_test_denies_conc",
			pkgPath: vetutil.ModulePrefix + "/core/domain/pathalg",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  false,
		},
		{
			name:    "domain_test_denies_sim",
			pkgPath: vetutil.ModulePrefix + "/core/domain/pathalg",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/internal/sim",
			wantOK:  false,
		},
		{
			name:    "domain_test_denies_goleak",
			pkgPath: vetutil.ModulePrefix + "/core/domain/pathalg",
			isTest:  true,
			impPath: "go.uber.org/goleak",
			wantOK:  false,
		},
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

func TestCheckImportAllowedConcActorEngineAndLayers(t *testing.T) {
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		{
			name:    "conc_allows_runtime_debug_and_time",
			pkgPath: vetutil.ModulePrefix + "/core/conc",
			impPath: "runtime/debug",
			wantOK:  true,
		},
		{
			name:    "conc_denies_os",
			pkgPath: vetutil.ModulePrefix + "/core/conc",
			impPath: "os",
			wantOK:  false,
		},
		{
			name:    "conc_denies_math_rand_v2",
			pkgPath: vetutil.ModulePrefix + "/core/conc",
			impPath: "math/rand/v2",
			wantOK:  false,
		},
		{
			name:    "conc_denies_domain",
			pkgPath: vetutil.ModulePrefix + "/core/conc",
			impPath: vetutil.ModulePrefix + "/core/domain/algebraic",
			wantOK:  false,
		},
		{
			name:    "conc_test_allows_goleak",
			pkgPath: vetutil.ModulePrefix + "/core/conc",
			isTest:  true,
			impPath: "go.uber.org/goleak",
			wantOK:  true,
		},
		{
			name:    "conc_test_denies_sim",
			pkgPath: vetutil.ModulePrefix + "/core/conc",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/internal/sim",
			wantOK:  false,
		},
		{
			name:    "actor_prod_allows_runtime_debug",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/actor",
			impPath: "runtime/debug",
			wantOK:  true,
		},
		{
			name:    "actor_prod_denies_net",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/actor",
			impPath: "net",
			wantOK:  false,
		},
		{
			name:    "actor_prod_denies_reflect",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/actor",
			impPath: "reflect",
			wantOK:  false,
		},
		{
			name:    "actor_prod_denies_conc",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/actor",
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  false,
		},
		{
			name:    "actor_test_allows_conc",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/actor",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  true,
		},
		{
			name:    "actor_test_allows_sim",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/actor",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/internal/sim",
			wantOK:  true,
		},
		{
			name:    "engine_prod_denies_tck",
			pkgPath: vetutil.ModulePrefix + "/core/engine",
			impPath: vetutil.ModulePrefix + "/core/ports/tck",
			wantOK:  false,
		},
		{
			name:    "engine_prod_denies_sim",
			pkgPath: vetutil.ModulePrefix + "/core/engine",
			impPath: vetutil.ModulePrefix + "/core/internal/sim",
			wantOK:  false,
		},
		{
			name:    "engine_prod_allows_conc_and_sshnet_priv",
			pkgPath: vetutil.ModulePrefix + "/core/engine",
			impPath: vetutil.ModulePrefix + "/core/internal/sshnet/priv",
			wantOK:  true,
		},
		{
			name:    "engine_test_allows_sim",
			pkgPath: vetutil.ModulePrefix + "/core/engine",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/internal/sim",
			wantOK:  true,
		},
		{
			name:    "osfs_prod_denies_conc",
			pkgPath: vetutil.ModulePrefix + "/core/osfs",
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  false,
		},
		{
			name:    "osfs_test_allows_conc",
			pkgPath: vetutil.ModulePrefix + "/core/osfs",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  true,
		},
		{
			name:    "ports_prod_denies_conc",
			pkgPath: vetutil.ModulePrefix + "/core/ports",
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  false,
		},
		{
			name:    "events_prod_denies_conc",
			pkgPath: vetutil.ModulePrefix + "/core/events",
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  false,
		},
		{
			name:    "trace_prod_denies_conc",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/trace",
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  false,
		},
		{
			name:    "tck_allows_conc_and_goleak",
			pkgPath: vetutil.ModulePrefix + "/core/ports/tck",
			impPath: "go.uber.org/goleak",
			wantOK:  true,
		},
		{
			name:    "sshnet_priv_test_allows_tck",
			pkgPath: vetutil.ModulePrefix + "/core/internal/sshnet/priv",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/ports/tck",
			wantOK:  true,
		},
		{
			name:    "host_allows_conc",
			pkgPath: vetutil.ModulePrefix + "/internal/host/sys",
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  true,
		},
		{
			name:    "entry_allows_conc",
			pkgPath: vetutil.ModulePrefix + "/internal/entry/cli",
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  true,
		},
		{
			name:    "cmd_xops_allows_conc",
			pkgPath: vetutil.ModulePrefix + "/cmd/xops",
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  true,
		},
		{
			name:    "trace_prod_denies_crypto_rand",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/trace",
			impPath: "crypto/rand",
			wantOK:  false,
		},
		{
			name:    "trace_test_denies_crypto_rand",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/trace",
			isTest:  true,
			impPath: "crypto/rand",
			wantOK:  false,
		},
		{
			name:    "trace_prod_denies_actor",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/trace",
			impPath: vetutil.ModulePrefix + "/core/internal/foundation/actor",
			wantOK:  false,
		},
		{
			name:    "foundation_other_src_denied",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/rogue",
			impPath: "errors",
			wantOK:  false,
		},
		{
			name:    "foundation_other_dst_denied_from_engine",
			pkgPath: vetutil.ModulePrefix + "/core/engine",
			impPath: vetutil.ModulePrefix + "/core/internal/foundation/rogue",
			wantOK:  false,
		},
		{
			name:    "foundation_other_test_denied_sim",
			pkgPath: vetutil.ModulePrefix + "/core/internal/foundation/rogue",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/internal/sim",
			wantOK:  false,
		},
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

func TestCheckImportAllowedInternalI18n(t *testing.T) {
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		{name: "i18n_denies_embed", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "embed", wantOK: false},
		{name: "i18n_test_denies_embed", pkgPath: vetutil.ModulePrefix + "/internal/i18n", isTest: true, impPath: "embed", wantOK: false},
		{name: "i18n_allows_io_fs", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "io/fs", wantOK: true},
		{name: "i18n_allows_context", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "context", wantOK: true},
		{name: "i18n_allows_time", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "time", wantOK: true},
		{name: "i18n_allows_sync", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "sync", wantOK: true},
		{name: "i18n_denies_sync_atomic", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "sync/atomic", wantOK: false},
		{name: "i18n_denies_math", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "math", wantOK: false},
		{name: "i18n_denies_sort", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "sort", wantOK: false},
		{name: "i18n_denies_json_v2", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "encoding/json/v2", wantOK: false},
		{name: "i18n_denies_json_jsontext", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "encoding/json/jsontext", wantOK: false},
		{name: "i18n_prod_denies_yaml_v3", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "i18n_test_allows_yaml_v3", pkgPath: vetutil.ModulePrefix + "/internal/i18n", isTest: true, impPath: "go.yaml.in/yaml/v3", wantOK: true},
		{name: "i18n_denies_other_thirdparty", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "gopkg.in/yaml.v3", wantOK: false},
		{name: "i18n_denies_os", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "os", wantOK: false},
		{name: "i18n_denies_os_exec", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "os/exec", wantOK: false},
		{name: "i18n_denies_net", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "net", wantOK: false},
		{name: "i18n_denies_net_http", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "net/http", wantOK: false},
		{name: "i18n_denies_syscall", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "syscall", wantOK: false},
		{name: "i18n_denies_unsafe", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "unsafe", wantOK: false},
		{name: "i18n_denies_reflect", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "reflect", wantOK: false},
		{name: "i18n_denies_log", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "log", wantOK: false},
		{name: "i18n_denies_log_slog", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "log/slog", wantOK: false},
		{name: "i18n_denies_plugin", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "plugin", wantOK: false},
		{name: "i18n_denies_math_rand", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "math/rand", wantOK: false},
		{name: "i18n_denies_crypto_rand", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "crypto/rand", wantOK: false},
		{name: "i18n_denies_filepath", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "path/filepath", wantOK: false},
		{name: "i18n_denies_flag", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "flag", wantOK: false},
		{name: "i18n_denies_mime", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "mime", wantOK: false},
		{name: "i18n_allows_core_domain", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: vetutil.ModulePrefix + "/core/domain/i18n", wantOK: true},
		{name: "i18n_allows_core_conc", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: vetutil.ModulePrefix + "/core/conc", wantOK: true},
		{name: "i18n_allows_self_subpkg", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: vetutil.ModulePrefix + "/internal/i18n/sub", wantOK: true},
		{name: "i18n_denies_core_ports", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: vetutil.ModulePrefix + "/core/ports", wantOK: false},
		{name: "i18n_denies_core_engine", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: vetutil.ModulePrefix + "/core/engine", wantOK: false},
		{name: "i18n_denies_host_sys", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: vetutil.ModulePrefix + "/internal/host/sys", wantOK: false},
		{name: "i18n_denies_entry_cli", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: vetutil.ModulePrefix + "/internal/entry/cli", wantOK: false},
		{name: "i18n_test_allows_fstest", pkgPath: vetutil.ModulePrefix + "/internal/i18n", isTest: true, impPath: "testing/fstest", wantOK: true},
		{name: "i18n_test_allows_go_ast", pkgPath: vetutil.ModulePrefix + "/internal/i18n", isTest: true, impPath: "go/ast", wantOK: true},
		{name: "i18n_test_allows_go_parser", pkgPath: vetutil.ModulePrefix + "/internal/i18n", isTest: true, impPath: "go/parser", wantOK: true},
		{name: "i18n_test_allows_go_token", pkgPath: vetutil.ModulePrefix + "/internal/i18n", isTest: true, impPath: "go/token", wantOK: true},
		{name: "i18n_test_allows_os", pkgPath: vetutil.ModulePrefix + "/internal/i18n", isTest: true, impPath: "os", wantOK: true},
		{name: "i18n_prod_denies_go_parser", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: "go/parser", wantOK: false},
		{name: "i18n_subpkg_test_denies_os", pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf", isTest: true, impPath: "os", wantOK: false},
		{name: "core_domain_i18n_test_allows_go_ast", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", isTest: true, impPath: "go/ast", wantOK: true},
		{name: "core_domain_i18n_test_allows_go_parser", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", isTest: true, impPath: "go/parser", wantOK: true},
		{name: "core_domain_i18n_test_allows_go_token", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", isTest: true, impPath: "go/token", wantOK: true},
		{name: "core_domain_i18n_test_allows_os", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", isTest: true, impPath: "os", wantOK: true},
		{name: "core_domain_i18n_prod_denies_os", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", impPath: "os", wantOK: false},
		{name: "core_domain_i18n_prod_denies_go_parser", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", impPath: "go/parser", wantOK: false},
		{name: "core_domain_i18n_corecatalog_test_denies_os", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog", isTest: true, impPath: "os", wantOK: false},
		{name: "core_domain_other_test_denies_go_parser", pkgPath: vetutil.ModulePrefix + "/core/domain/algebraic", isTest: true, impPath: "go/parser", wantOK: false},
		{name: "core_domain_other_test_denies_os", pkgPath: vetutil.ModulePrefix + "/core/domain/algebraic", isTest: true, impPath: "os", wantOK: false},
		{name: "entry_allows_internal_i18n", pkgPath: vetutil.ModulePrefix + "/internal/entry/cli", impPath: vetutil.ModulePrefix + "/internal/i18n", wantOK: true},
		{name: "host_sys_allows_internal_i18n", pkgPath: vetutil.ModulePrefix + "/internal/host/sys/interact", impPath: vetutil.ModulePrefix + "/internal/i18n", wantOK: true},
		{name: "host_vault_allows_internal_i18n", pkgPath: vetutil.ModulePrefix + "/internal/host/vault", impPath: vetutil.ModulePrefix + "/internal/i18n", wantOK: true},
		{name: "host_other_allows_internal_i18n", pkgPath: vetutil.ModulePrefix + "/internal/host/store", impPath: vetutil.ModulePrefix + "/internal/i18n", wantOK: true},
		{name: "cmd_xops_allows_internal_i18n", pkgPath: vetutil.ModulePrefix + "/cmd/xops", impPath: vetutil.ModulePrefix + "/internal/i18n", wantOK: true},
		{name: "conc_denies_internal_i18n", pkgPath: vetutil.ModulePrefix + "/core/conc", impPath: vetutil.ModulePrefix + "/internal/i18n", wantOK: false},
		{name: "core_engine_denies_internal_i18n", pkgPath: vetutil.ModulePrefix + "/core/engine", impPath: vetutil.ModulePrefix + "/internal/i18n", wantOK: false},
		{name: "core_domain_denies_internal_i18n", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", impPath: vetutil.ModulePrefix + "/internal/i18n", wantOK: false},
		{
			name:    "core_domain_i18n_allows_internal_corecatalog",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n",
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog",
			wantOK:  true,
		},
		{name: "core_domain_i18n_allows_internal_textalg", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg", wantOK: true},
		{name: "core_domain_i18n_allows_internal_errchain", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/errchain", wantOK: true},
		{
			name:    "corecatalog_router_allows_shard",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog",
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/common",
			wantOK:  true,
		},
		{name: "corecatalog_router_denies_parent_i18n", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog", impPath: vetutil.ModulePrefix + "/core/domain/i18n", wantOK: false},
		{
			name:    "corecatalog_router_denies_textalg",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog",
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg",
			wantOK:  false,
		},
		{
			name:    "corecatalog_test_allows_self",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog",
			wantOK:  true,
		},
		{
			name:    "corecatalog_test_denies_parent_i18n",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/i18n",
			wantOK:  false,
		},
		{
			name:    "corecatalog_shard_denies_router",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/common",
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog",
			wantOK:  false,
		},
		{
			name:    "corecatalog_shard_denies_sibling_shard",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/common",
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/domain",
			wantOK:  false,
		},
		{
			name:    "corecatalog_shard_denies_parent_i18n",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/usecase",
			impPath: vetutil.ModulePrefix + "/core/domain/i18n",
			wantOK:  false,
		},
		{
			name:    "corecatalog_shard_test_allows_self",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/common_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/common",
			wantOK:  true,
		},
		{
			name:    "corecatalog_shard_test_denies_parent_i18n",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/common_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/i18n",
			wantOK:  false,
		},
		{name: "corecatalog_prod_allows_slices", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog", impPath: "slices", wantOK: true},
		{name: "corecatalog_prod_denies_strings", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog", impPath: "strings", wantOK: false},
		{name: "corecatalog_prod_denies_errors", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog", impPath: "errors", wantOK: false},
		{name: "corecatalog_prod_denies_fmt", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog", impPath: "fmt", wantOK: false},
		{name: "corecatalog_shard_prod_allows_slices", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/ports", impPath: "slices", wantOK: true},
		{name: "corecatalog_shard_prod_denies_embed", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/ports", impPath: "embed", wantOK: false},
		{name: "corecatalog_shard_prod_denies_context", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/runtime", impPath: "context", wantOK: false},
		{name: "corecatalog_shard_prod_denies_unicode_norm", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/domain", impPath: "golang.org/x/text/unicode/norm", wantOK: false},
		{name: "corecatalog_test_allows_strings", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog_test", isTest: true, impPath: "strings", wantOK: true},
		{name: "textalg_prod_allows_json_v2", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg", impPath: "encoding/json/v2", wantOK: true},
		{name: "textalg_prod_denies_parent_i18n", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg", impPath: vetutil.ModulePrefix + "/core/domain/i18n", wantOK: false},
		{
			name:    "textalg_prod_denies_errchain",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg",
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/errchain",
			wantOK:  false,
		},
		{name: "textalg_prod_denies_unicode_norm", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg", impPath: "golang.org/x/text/unicode/norm", wantOK: false},
		{
			name:    "textalg_test_allows_self",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg",
			wantOK:  true,
		},
		{
			name:    "textalg_test_denies_parent_i18n",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/i18n",
			wantOK:  false,
		},
		{name: "errchain_prod_allows_errors", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/errchain", impPath: "errors", wantOK: true},
		{name: "errchain_prod_denies_parent_i18n", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/errchain", impPath: vetutil.ModulePrefix + "/core/domain/i18n", wantOK: false},
		{
			name:    "errchain_test_allows_self",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/errchain_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/errchain",
			wantOK:  true,
		},
		{
			name:    "errchain_test_denies_parent_i18n",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/errchain_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/i18n",
			wantOK:  false,
		},
		{name: "internal_i18n_allows_internal_leaf", pkgPath: vetutil.ModulePrefix + "/internal/i18n", impPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf", wantOK: true},
		{name: "internal_i18n_internal_allows_slices", pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf", impPath: "slices", wantOK: true},
		{name: "internal_i18n_internal_denies_yaml", pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf", impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "internal_i18n_internal_denies_parent_internal_i18n", pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf", impPath: vetutil.ModulePrefix + "/internal/i18n", wantOK: false},
		{name: "internal_i18n_internal_denies_core_domain_i18n", pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf", impPath: vetutil.ModulePrefix + "/core/domain/i18n", wantOK: false},
		{name: "internal_i18n_internal_denies_core_conc", pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf", impPath: vetutil.ModulePrefix + "/core/conc", wantOK: false},
		{
			name:    "internal_i18n_internal_test_allows_self",
			pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf",
			wantOK:  true,
		},
		{
			name:    "internal_i18n_internal_test_denies_parent_internal_i18n",
			pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/internal/i18n",
			wantOK:  false,
		},
		{
			name:    "internal_i18n_internal_test_denies_core_domain_i18n",
			pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/i18n",
			wantOK:  false,
		},
		{
			name:    "internal_i18n_internal_test_denies_core_conc",
			pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/conc",
			wantOK:  false,
		},
		{name: "internal_i18n_internal_test_denies_yaml", pkgPath: vetutil.ModulePrefix + "/internal/i18n/internal/leaf_test", isTest: true, impPath: "go.yaml.in/yaml/v3", wantOK: false},
		{name: "core_domain_i18n_denies_sibling_algebraic", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n", impPath: vetutil.ModulePrefix + "/core/domain/algebraic", wantOK: false},
		{
			name:    "core_domain_i18n_subpkg_denies_sibling_algebraic",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog",
			impPath: vetutil.ModulePrefix + "/core/domain/algebraic",
			wantOK:  false,
		},
		{
			name:    "core_domain_i18n_test_denies_sibling_algebraic",
			pkgPath: vetutil.ModulePrefix + "/core/domain/i18n_test",
			isTest:  true,
			impPath: vetutil.ModulePrefix + "/core/domain/algebraic",
			wantOK:  false,
		},
		{name: "core_domain_i18n_test_allows_self", pkgPath: vetutil.ModulePrefix + "/core/domain/i18n_test", isTest: true, impPath: vetutil.ModulePrefix + "/core/domain/i18n", wantOK: true},
		{name: "core_domain_sibling_allows_core_domain_i18n", pkgPath: vetutil.ModulePrefix + "/core/domain/algebraic", impPath: vetutil.ModulePrefix + "/core/domain/i18n", wantOK: true},
		{name: "gate_reasonmsg_allows_core_domain_i18n", pkgPath: vetutil.ModulePrefix + "/core/internal/gate/internal/reasonmsg", impPath: vetutil.ModulePrefix + "/core/domain/i18n", wantOK: true},
		{name: "gate_reasonmsg_denies_pool", pkgPath: vetutil.ModulePrefix + "/core/internal/gate/internal/reasonmsg", impPath: vetutil.ModulePrefix + "/core/internal/pool", wantOK: false},
		{name: "gate_reasonmsg_denies_osfs", pkgPath: vetutil.ModulePrefix + "/core/internal/gate/internal/reasonmsg", impPath: vetutil.ModulePrefix + "/core/osfs", wantOK: false},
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
	if got := vetutil.ClassifyPackage(vetutil.ModulePrefix + "/core/internal/gate/internal/reasonmsg").Layer; got != vetutil.LayerCoreGate {
		t.Fatalf("gate/internal/reasonmsg Layer = %v, want %v", got, vetutil.LayerCoreGate)
	}
}

func TestCheckImportAllowedErrorsAndFmtInCoreLayers(t *testing.T) {
	mod := vetutil.ModulePrefix
	pkgs := []string{
		mod + "/core/domain/fsm",
		mod + "/core/domain/secret",
		mod + "/core/internal/foundation/actor",
		mod + "/core/internal/foundation/trace",
		mod + "/core/events",
		mod + "/core/osfs",
		mod + "/core/internal/pool",
		mod + "/core/internal/mcpruntime/protocol",
		mod + "/core/ports",
		mod + "/core/internal/gate",
	}
	for _, pkgPath := range pkgs {
		src := vetutil.ClassifyPackage(pkgPath)
		for _, impPath := range []string{"errors", "fmt"} {
			if reason, ok := checkImportAllowed(src, false, impPath); !ok {
				t.Errorf("checkImportAllowed(%s, prod, %q) = (%q, false), want true", pkgPath, impPath, reason)
			}
		}
	}
}

func TestCheckRestrictedNetCompositeLitRejectsUnkeyed(t *testing.T) {
	lit := &ast.CompositeLit{
		Elts: []ast.Expr{
			&ast.BasicLit{ValuePos: token.Pos(10), Kind: token.INT, Value: "1"},
		},
	}
	var got []string
	checkRestrictedNetCompositeLit(lit, "Dialer", func(_, _ token.Pos, msg string) {
		got = append(got, msg)
	})
	if len(got) != 1 || !strings.Contains(got[0], "无键位置字面量") {
		t.Fatalf("expected unkeyed composite lit diagnostic, got %v", got)
	}
}

func TestCheckImportAllowedMigrationIsolationMatrix(t *testing.T) {
	mod := vetutil.ModulePrefix
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		{name: "cmd_migrate_allows_domain", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/core/domain/inventory", wantOK: true},
		{name: "cmd_migrate_allows_ports", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/core/ports", wantOK: true},
		{name: "cmd_migrate_allows_osfs", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/core/osfs", wantOK: true},
		{name: "cmd_migrate_allows_conc", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/core/conc", wantOK: true},
		{name: "cmd_migrate_allows_i18n", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/internal/i18n", wantOK: true},
		{name: "cmd_migrate_allows_host_store", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/internal/host/store", wantOK: true},
		{name: "cmd_migrate_allows_host_vault", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/internal/host/vault/offline", wantOK: true},
		{name: "cmd_migrate_allows_host_sys", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/internal/host/sys", wantOK: true},
		{name: "cmd_migrate_allows_migrate", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/internal/migrate/wizard", wantOK: true},
		{name: "cmd_migrate_allows_legacyvault", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/internal/migrate/legacyvault", wantOK: true},
		{name: "cmd_migrate_allows_self_sub", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/cmd/xops-migrate/sub", wantOK: true},
		{name: "cmd_migrate_denies_engine", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/core/engine", wantOK: false},
		{name: "cmd_migrate_denies_events", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/core/events", wantOK: false},
		{name: "cmd_migrate_denies_entry", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/internal/entry/cli", wantOK: false},
		{name: "cmd_migrate_denies_cmd_xops", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/cmd/xops", wantOK: false},
		{name: "cmd_migrate_denies_tck", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/core/ports/tck", wantOK: false},
		{name: "cmd_migrate_denies_tools", pkgPath: mod + "/cmd/xops-migrate", impPath: mod + "/tools/xopsvet", wantOK: false},
		{name: "migrate_allows_domain", pkgPath: mod + "/internal/migrate/transform", impPath: mod + "/core/domain/secret", wantOK: true},
		{name: "migrate_allows_ports", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/core/ports", wantOK: true},
		{name: "migrate_allows_osfs", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/core/osfs", wantOK: true},
		{name: "migrate_allows_conc", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/core/conc", wantOK: true},
		{name: "migrate_allows_i18n", pkgPath: mod + "/internal/migrate/wizard", impPath: mod + "/internal/i18n", wantOK: true},
		{name: "migrate_allows_host_vault", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/internal/host/vault", wantOK: true},
		{name: "migrate_allows_sibling_migrate", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/internal/migrate/transform", wantOK: true},
		{name: "migrate_allows_legacyvault", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/internal/migrate/legacyvault", wantOK: true},
		{name: "migrate_denies_cmd_migrate", pkgPath: mod + "/internal/migrate/wizard", impPath: mod + "/cmd/xops-migrate", wantOK: false},
		{name: "migrate_denies_engine", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/core/engine", wantOK: false},
		{name: "migrate_denies_events", pkgPath: mod + "/internal/migrate/apply", impPath: mod + "/core/events", wantOK: false},
		{name: "migrate_denies_entry", pkgPath: mod + "/internal/migrate/wizard", impPath: mod + "/internal/entry/cli", wantOK: false},
		{name: "migrate_denies_cmd_xops", pkgPath: mod + "/internal/migrate/wizard", impPath: mod + "/cmd/xops", wantOK: false},
		{name: "legacyvault_allows_domain", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/core/domain/secret", wantOK: true},
		{name: "legacyvault_allows_ports", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/core/ports", wantOK: true},
		{name: "legacyvault_allows_osfs", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/core/osfs", wantOK: true},
		{name: "legacyvault_allows_conc", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/core/conc", wantOK: true},
		{name: "legacyvault_allows_i18n", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/internal/i18n", wantOK: true},
		{name: "legacyvault_allows_host_vault", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/internal/host/vault/wincred", wantOK: true},
		{name: "legacyvault_allows_self_sub", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/internal/migrate/legacyvault/format", wantOK: true},
		{name: "legacyvault_denies_migrate", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/internal/migrate/legacyschema", wantOK: false},
		{name: "legacyvault_denies_cmd_migrate", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/cmd/xops-migrate", wantOK: false},
		{name: "legacyvault_denies_engine", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/core/engine", wantOK: false},
		{name: "legacyvault_denies_entry", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/internal/entry/cli", wantOK: false},
		{name: "legacyvault_denies_cmd_xops", pkgPath: mod + "/internal/migrate/legacyvault", impPath: mod + "/cmd/xops", wantOK: false},
		{name: "cmd_xops_denies_migrate", pkgPath: mod + "/cmd/xops", impPath: mod + "/internal/migrate/transform", wantOK: false},
		{name: "cmd_xops_denies_legacyvault", pkgPath: mod + "/cmd/xops", impPath: mod + "/internal/migrate/legacyvault", wantOK: false},
		{name: "cmd_xops_denies_cmd_migrate", pkgPath: mod + "/cmd/xops", impPath: mod + "/cmd/xops-migrate", wantOK: false},
		{name: "entry_denies_migrate", pkgPath: mod + "/internal/entry/cli", impPath: mod + "/internal/migrate/transform", wantOK: false},
		{name: "entry_denies_legacyvault", pkgPath: mod + "/internal/entry/cli", impPath: mod + "/internal/migrate/legacyvault", wantOK: false},
		{name: "host_store_denies_migrate", pkgPath: mod + "/internal/host/store", impPath: mod + "/internal/migrate/legacyschema", wantOK: false},
		{name: "host_vault_denies_legacyvault", pkgPath: mod + "/internal/host/vault/offline", impPath: mod + "/internal/migrate/legacyvault", wantOK: false},
		{name: "host_sys_denies_migrate", pkgPath: mod + "/internal/host/sys", impPath: mod + "/internal/migrate", wantOK: false},
		{name: "i18n_denies_migrate", pkgPath: mod + "/internal/i18n", impPath: mod + "/internal/migrate", wantOK: false},
		{name: "core_engine_denies_migrate", pkgPath: mod + "/core/engine", impPath: mod + "/internal/migrate", wantOK: false},
		{name: "core_domain_denies_legacyvault", pkgPath: mod + "/core/domain/secret", impPath: mod + "/internal/migrate/legacyvault", wantOK: false},
		{name: "tools_denies_migrate", pkgPath: mod + "/tools/xopsvet", impPath: mod + "/internal/migrate", wantOK: false},
		{name: "cmd_xops_test_denies_migrate", pkgPath: mod + "/cmd/xops", isTest: true, impPath: mod + "/internal/migrate/transform", wantOK: false},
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

func TestCheckImportAllowedMCPWirecodecWhitelist(t *testing.T) {
	mod := vetutil.ModulePrefix
	const sc = "golang.org/x/text/encoding/simplifiedchinese"
	tests := []struct {
		name    string
		pkgPath string
		isTest  bool
		impPath string
		wantOK  bool
	}{
		{name: "wirecodec_prod_denies_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec", impPath: sc, wantOK: false},
		{name: "wirecodec_internal_test_allows_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec", isTest: true, impPath: sc, wantOK: true},
		{name: "wirecodec_ext_test_allows_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec_test", isTest: true, impPath: sc, wantOK: true},
		{name: "wirecodec_denies_other_encoding", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec", impPath: "golang.org/x/text/encoding/japanese", wantOK: false},
		{name: "wirecodec_denies_x_text_transform", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec", impPath: "golang.org/x/text/transform", wantOK: false},
		{name: "wirecodec_denies_arbitrary_thirdparty", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec", impPath: "example.com/thirdparty", wantOK: false},
		{name: "wirecodec_subpkg_denies_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/wirecodec/sub", impPath: sc, wantOK: false},
		{name: "toolutil_prod_denies_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/toolutil", impPath: sc, wantOK: false},
		{name: "toolutil_test_denies_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/toolutil_test", isTest: true, impPath: sc, wantOK: false},
		{name: "tools_prod_denies_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/tools", impPath: sc, wantOK: false},
		{name: "tools_test_denies_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/tools", isTest: true, impPath: sc, wantOK: false},
		{name: "nodeops_denies_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/tools/internal/nodeops", impPath: sc, wantOK: false},
		{name: "protocol_denies_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime/protocol", impPath: sc, wantOK: false},
		{name: "mcpruntime_denies_simplifiedchinese", pkgPath: mod + "/core/internal/mcpruntime", impPath: sc, wantOK: false},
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
