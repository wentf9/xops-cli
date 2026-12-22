//go:build e2e

package main_test

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

func TestUnifiedInitE2E_MissingConfigHardBlockAndMetaAllowlist(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "")
	iso := newBlankIsolatedOwnerOnlyEnv(t)
	env := mergeEnv(iso.env, map[string]string{
		"NO_COLOR":                 "1",
		"DBUS_SESSION_BUS_ADDRESS": "",
	})

	assertMissingConfigHardBlockMatrix(t, binPath, env, iso.xopsHome.String())
	assertMissingConfigMetaCommandsAllowed(t, binPath, env, iso.xopsHome.String())
	assertOptionalRunDirClean(t, iso.xopsHome.String())
}

func assertMissingConfigHardBlockMatrix(t *testing.T, binPath string, env []string, xopsHome string) {
	t.Helper()
	const sampleCSV = "name,host,port,user\nweb-01,192.0.2.10,22,ops\n"
	cases := []struct {
		name      string
		args      []string
		stdin     string
		checkJSON bool
	}{
		{"ssh", []string{"ssh", "user@127.0.0.1"}, "", true},
		{"hosts_list", []string{"hosts", "list"}, "", true},
		{"creds_status", []string{"creds", "status"}, "", true},
		{"doctor", []string{"doctor"}, "", true},
		{"audit_list", []string{"audit", "list"}, "", true},
		{"mcp", []string{"mcp"}, "", true},
		{"tui", []string{"tui"}, "", false},
		{"config_import_stdin", []string{"config", "import", "--format", "csv", "--stdin"}, sampleCSV, true},
	}

	for _, tc := range cases {
		t.Run("hard_block_"+tc.name, func(t *testing.T) {
			assertSingleMissingConfigHardBlock(t, binPath, env, tc.name, tc.args, tc.stdin, tc.checkJSON)
		})
	}

	cfgPath := filepath.Join(filepath.FromSlash(xopsHome), "config.yaml")
	if _, statErr := os.Stat(cfgPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("硬拦截矩阵执行后不得生成 config.yaml: statErr=%v", statErr)
	}
}

func assertSingleMissingConfigHardBlock(
	t *testing.T,
	binPath string,
	env []string,
	name string,
	args []string,
	stdin string,
	checkJSON bool,
) {
	t.Helper()
	enArgs := append([]string{"--lang", "en"}, args...)
	outEN, errEN, codeEN, err := runCompiledXops(binPath, env, strings.NewReader(stdin), enArgs...)
	if err != nil || codeEN != 1 || !strings.Contains(errEN, "xops init") {
		t.Fatalf("%s EN hard-block mismatch: code=%d err=%v stdout=%q stderr=%q", name, codeEN, err, outEN, errEN)
	}

	zhArgs := append([]string{"--lang", "zh"}, args...)
	outZH, errZH, codeZH, err := runCompiledXops(binPath, env, strings.NewReader(stdin), zhArgs...)
	if err != nil || codeZH != 1 || !strings.Contains(errZH, "xops init") || !strings.Contains(errZH, "未找到配置文件") {
		t.Fatalf("%s ZH hard-block mismatch: code=%d err=%v stdout=%q stderr=%q", name, codeZH, err, outZH, errZH)
	}

	if !checkJSON {
		return
	}
	jsonArgs := append(append([]string(nil), args...), "--json")
	outJSON, errJSON, codeJSON, err := runCompiledXops(binPath, env, strings.NewReader(stdin), jsonArgs...)
	if err != nil || codeJSON != 1 || errJSON != "" {
		t.Fatalf("%s --json hard-block mismatch: code=%d err=%v stdout=%q stderr=%q", name, codeJSON, err, outJSON, errJSON)
	}
	assertNotConfiguredJSON(t, name, outJSON)
}

func assertMissingConfigMetaCommandsAllowed(t *testing.T, binPath string, env []string, xopsHome string) {
	t.Helper()
	allowed := []struct {
		name    string
		args    []string
		wantOut string
	}{
		{"help", []string{"help"}, "init"},
		{"version", []string{"version"}, "xops version"},
		{"init_help", []string{"init", "--help"}, "--unlock"},
		{"ssh_help", []string{"ssh", "--help"}, "Usage"},
		{"config_schema_openssh", []string{"config", "schema", "--format", "openssh"}, "HostName"},
		{"config_formats", []string{"config", "formats"}, "openssh"},
		{"config_formats_json", []string{"config", "formats", "--json"}, `"formats":["csv","openssh","xlsx"]`},
	}
	for _, tc := range allowed {
		t.Run("meta_allowed_"+tc.name, func(t *testing.T) {
			stdout, stderr, code, err := runCompiledXops(binPath, env, nil, tc.args...)
			if err != nil || code != 0 || !strings.Contains(stdout, tc.wantOut) {
				t.Fatalf("%s 未初始化应成功: code=%d err=%v stdout=%q stderr=%q", tc.name, code, err, stdout, stderr)
			}
		})
	}
	cfgPath := filepath.Join(filepath.FromSlash(xopsHome), "config.yaml")
	if _, statErr := os.Stat(cfgPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("元命令执行后不得生成 config.yaml: statErr=%v", statErr)
	}
}

func TestUnifiedInitE2E_OneStepKeyFileForcePreserveAndNonInteractiveFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "")
	iso := newBlankIsolatedOwnerOnlyEnv(t)
	env := mergeEnv(iso.env, map[string]string{
		"NO_COLOR":                 "1",
		"DBUS_SESSION_BUS_ADDRESS": "",
	})
	xopsNative := filepath.FromSlash(iso.xopsHome.String())
	cfgPath := filepath.Join(xopsNative, "config.yaml")
	metaPath := filepath.Join(xopsNative, "vault", "vault.meta.json")
	keyPath := filepath.Join(xopsNative, "vault.key")

	assertNonInteractiveOfflineInitFailClosed(t, binPath, env, cfgPath, metaPath, keyPath)
	origMeta, origKey := assertOneStepKeyFileInitCreatesArtifacts(t, binPath, env, metaPath, keyPath)
	assertOneStepKeyFileForcePreserveAndConflict(t, binPath, env, metaPath, keyPath, origMeta, origKey)
	assertOptionalRunDirClean(t, iso.xopsHome.String())
}

func assertNonInteractiveOfflineInitFailClosed(t *testing.T, binPath string, env []string, cfgPath, metaPath, keyPath string) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXops(binPath, env, strings.NewReader(""), "init", "--store", "offline")
	if err != nil || code != 1 || !strings.Contains(stderr, "--unlock key_file") {
		t.Fatalf("非交互 init --store offline 缺 --unlock 应失败关闭: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertFilesAbsent(t, "noninteractive_no_unlock", cfgPath, metaPath, keyPath)

	stdout, stderr, code, err = runCompiledXops(binPath, env, strings.NewReader(""), "init", "--store", "offline", "--json")
	if err != nil || code != 1 || stderr != "" {
		t.Fatalf("init --store offline --json 缺 --unlock 应失败关闭且 stderr 为空: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertJSONErrorCode(t, "init_json_no_unlock", stdout, "interaction_unavailable")
	assertFilesAbsent(t, "noninteractive_json_no_unlock", cfgPath, metaPath, keyPath)

	stdout, stderr, code, err = runCompiledXops(binPath, env, strings.NewReader(""), "init", "--store", "offline", "--unlock", "passphrase", "--json")
	if err != nil || code != 1 || stderr != "" {
		t.Fatalf("非交互 passphrase init 应失败关闭: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertJSONErrorCode(t, "init_json_passphrase_noninteractive", stdout, "interaction_unavailable")
	assertFilesAbsent(t, "noninteractive_passphrase", cfgPath, metaPath, keyPath)
}

func assertOneStepKeyFileInitCreatesArtifacts(t *testing.T, binPath string, env []string, metaPath, keyPath string) ([]byte, []byte) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXops(binPath, env, strings.NewReader(""), "init", "--store", "offline", "--unlock", "key_file", "--json")
	if err != nil || code != 0 || stderr != "" {
		t.Fatalf("一步 key_file init 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	var res1 cli.ConfigInitResult
	if uErr := jsonv2.Unmarshal([]byte(stdout), &res1); uErr != nil || !res1.OK || !res1.VaultInitialized || !res1.KeyFileCreated ||
		res1.VaultAlreadyInitialized || res1.DefaultStore != "offline" || res1.StoreKind != "offline_aead" || res1.UnlockMode != "key_file" {
		t.Fatalf("一步 key_file init JSON 失配: err=%v res=%+v raw=%q", uErr, res1, stdout)
	}
	origMeta, err := os.ReadFile(metaPath)
	if err != nil || len(origMeta) == 0 {
		t.Fatalf("ReadFile(vault.meta.json): err=%v len=%d", err, len(origMeta))
	}
	origKey, err := os.ReadFile(keyPath)
	if err != nil || len(origKey) != offline.KeyFileBytes {
		t.Fatalf("ReadFile(vault.key): err=%v len=%d", err, len(origKey))
	}
	if runtime.GOOS != "windows" {
		info, sErr := os.Stat(keyPath)
		if sErr != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("vault.key 权限必须为 0600: err=%v mode=%o", sErr, info.Mode().Perm())
		}
	}
	return origMeta, origKey
}

func assertOneStepKeyFileForcePreserveAndConflict(
	t *testing.T,
	binPath string,
	env []string,
	metaPath, keyPath string,
	origMeta, origKey []byte,
) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXops(binPath, env, strings.NewReader(""), "init", "--store", "offline", "--unlock", "key_file", "--json")
	if err != nil || code != 1 || stderr != "" {
		t.Fatalf("重复 init 无 --force 应失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertJSONErrorCode(t, "repeat_init_no_force", stdout, "already_exists")

	stdout, stderr, code, err = runCompiledXops(binPath, env, strings.NewReader(""), "init", "--store", "offline", "--force", "--json")
	if err != nil || code != 0 || stderr != "" {
		t.Fatalf("init --force 保留已有库失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	var res2 cli.ConfigInitResult
	if uErr := jsonv2.Unmarshal([]byte(stdout), &res2); uErr != nil || !res2.OK || !res2.Overwritten ||
		res2.VaultInitialized || !res2.VaultAlreadyInitialized || res2.KeyFileCreated || res2.UnlockMode != "key_file" {
		t.Fatalf("init --force JSON 失配: err=%v res=%+v raw=%q", uErr, res2, stdout)
	}
	afterMeta, _ := os.ReadFile(metaPath)
	afterKey, _ := os.ReadFile(keyPath)
	if !bytes.Equal(origMeta, afterMeta) || !bytes.Equal(origKey, afterKey) {
		t.Fatal("init --force 绝不得修改已有 vault.meta.json 或 vault.key")
	}

	stdout, stderr, code, err = runCompiledXops(binPath, env, strings.NewReader(""), "init", "--store", "offline", "--force", "--unlock", "passphrase", "--json")
	if err != nil || code != 1 || stderr != "" {
		t.Fatalf("冲突 --unlock passphrase 应被拒绝: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if !strings.Contains(stdout, "rewrap") {
		t.Fatalf("冲突模式报错缺少 rewrap 引导: raw=%q", stdout)
	}
}

func assertOptionalRunDirClean(t *testing.T, xopsHome string) {
	t.Helper()
	runDir := filepath.Join(filepath.FromSlash(xopsHome), "run")
	entries, err := os.ReadDir(runDir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", runDir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("run 目录存在残留文件: %d", len(entries))
	}
}

func assertNotConfiguredJSON(t *testing.T, label, raw string) {
	t.Helper()
	var env struct {
		OK        bool   `json:"ok"`
		ExitCode  int    `json:"exit_code"`
		ErrorCode string `json:"error_code"`
		Error     string `json:"error"`
	}
	if err := jsonv2.Unmarshal([]byte(strings.TrimSpace(raw)), &env); err != nil {
		t.Fatalf("%s --json 非合法 JSON: err=%v raw=%q", label, err, raw)
	}
	if env.OK || env.ExitCode != 1 || env.ErrorCode != "not_configured" || !strings.Contains(env.Error, "xops init") {
		t.Fatalf("%s --json not_configured 信封失配: env=%+v raw=%q", label, env, raw)
	}
}

func assertJSONErrorCode(t *testing.T, label, raw, wantCode string) {
	t.Helper()
	var env struct {
		OK        bool   `json:"ok"`
		ErrorCode string `json:"error_code"`
	}
	if err := jsonv2.Unmarshal([]byte(strings.TrimSpace(raw)), &env); err != nil || env.OK || env.ErrorCode != wantCode {
		t.Fatalf("%s JSON error_code 失配: err=%v env=%+v want=%q raw=%q", label, err, env, wantCode, raw)
	}
}

func assertFilesAbsent(t *testing.T, label string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s 不得残留文件 %s: statErr=%v", label, p, err)
		}
	}
}
