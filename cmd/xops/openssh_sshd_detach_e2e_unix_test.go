//go:build unix

package main_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
)

func testRealOpenSSHDetachAndVault(t *testing.T, sb *realSSHDSandbox, binPath string) {
	t.Run("HandshakeProtocolV2_RejectsV1AndSSHConfigPath", func(t *testing.T) {
		assertMuxHandshakeProtocolV2(t)
	})
	t.Run("DashF_RemoteCommandAndSocketCleanup", func(t *testing.T) {
		assertDetachRemoteCommand(t, sb, binPath)
	})
	t.Run("DashF_ConfigOnlyLocalForward", func(t *testing.T) {
		assertDetachConfigOnlyForward(t, sb, binPath)
	})
	t.Run("ControlMasterAutoAndControlPersist_AutoDetach", func(t *testing.T) {
		assertControlPersistAutoDetach(t, sb, binPath)
	})
	t.Run("DashF_LockedOfflineVaultInteractivePTYDetach", func(t *testing.T) {
		assertDetachLockedOfflineVaultPTY(t, sb, binPath)
	})
	t.Run("DashF_AdHocRuleProfileLockedVaultPTYDetach", func(t *testing.T) {
		assertDetachAdHocRuleProfileVaultPTY(t, sb, binPath)
	})
}

// assertMuxHandshakeProtocolV2 校验脱离握手协议已升至 HandshakeVersion == 2，
// 严格拒载 v1 载荷与含废弃 ssh_config_path 字段的旧版载荷，同时验证合法 v2 载荷无损往返。
func assertMuxHandshakeProtocolV2(t *testing.T) {
	t.Helper()
	if muxdaemon.HandshakeVersion != 2 {
		t.Fatalf("ADR-021 脱离握手协议版本必须为 2，实际=%d", muxdaemon.HandshakeVersion)
	}
	if _, err := muxdaemon.UnmarshalHandshakeSpec([]byte(`{"version":1,"target_spec":"127.0.0.1"}`)); err == nil {
		t.Fatal("v1 握手载荷必须 fail-closed 拒载")
	}
	if _, err := muxdaemon.UnmarshalHandshakeSpec([]byte(`{"version":2,"target_spec":"127.0.0.1","ssh_config_path":"/tmp/old"}`)); err == nil {
		t.Fatal("包含已删除 ssh_config_path 的握手载荷必须 fail-closed 拒载")
	}
	raw, err := muxdaemon.MarshalHandshakeSpec(muxdaemon.HandshakeSpec{
		Version:           muxdaemon.HandshakeVersion,
		TargetSpec:        "127.0.0.1",
		MasterOnly:        true,
		InteractiveDetach: true,
	})
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec(v2): %v", err)
	}
	got, err := muxdaemon.UnmarshalHandshakeSpec(raw)
	if err != nil || got.Version != 2 || got.TargetSpec != "127.0.0.1" || !got.InteractiveDetach {
		t.Fatalf("UnmarshalHandshakeSpec(v2) 往返失配: got=%+v err=%v", got, err)
	}
}

func assertDetachRemoteCommand(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	marker := filepath.Join(t.TempDir(), "detach_cmd.marker")

	// xops ssh -f <host> <cmd>：认证成功后父进程立即以 0 退出，子进程在后台完成远端命令后自然退出，零握手套接字残留。
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"ssh", "-f", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", fmt.Sprintf("sleep 0.2 && echo detached-cmd-ok > %s", marker),
	)
	if err != nil || code != 0 {
		t.Fatalf("ssh -f <host> <cmd> 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	waitForFileContains(t, marker, "detached-cmd-ok", 10*time.Second)
	ensureNoHandshakeSocketsLeft(t, iso)
}

func assertDetachConfigOnlyForward(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	echoAddr := startTCPEchoServer(t)
	fwdAddr := reserveFreeLoopbackAddr(t)
	ctlSock := shortE2EMuxSocketPath(t, "cfgfwd.sock")

	cfgText := fmt.Sprintf(`Host cfgfwd
  HostName 127.0.0.1
  Port %s
  User %s
  IdentityFile %s
  IdentitiesOnly yes
  StrictHostKeyChecking yes
  UserKnownHostsFile %s
  ControlMaster yes
  ControlPath %s
  LocalForward %s %s
`, sb.port, sb.tools.username, sb.userKey, knownHosts, ctlSock, fwdAddr, echoAddr)
	cfgPath := writeRootFile(t, iso.sshDir, "cfgfwd_config", []byte(cfgText))
	impOut, impErr, impCode, err := runCompiledXops(binPath, iso.env, nil,
		"config", "import", "--format", "openssh", "--file", cfgPath,
	)
	if err != nil || impCode != 0 {
		t.Fatalf("离线导入 cfgfwd 配置失败: code=%d err=%v stdout=%q stderr=%q", impCode, err, impOut, impErr)
	}

	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"ssh", "-f", "-N", "cfgfwd",
	)
	if err != nil || code != 0 {
		t.Fatalf("配置级 LocalForward + ssh -f -N 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	t.Cleanup(func() {
		_, _, _, _ = runCompiledXops(binPath, iso.env, nil, "ssh", "-O", "exit", "cfgfwd")
	})

	waitForUnixSocket(t, ctlSock, 10*time.Second)
	assertTCPEchoRoundTrip(t, fwdAddr, "cfg-only-fwd-ok\n")
	ensureNoHandshakeSocketsLeft(t, iso)
}

func assertControlPersistAutoDetach(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	ctlSock := shortE2EMuxSocketPath(t, "persist.sock")

	cfgText := fmt.Sprintf(`Host persistbox
  HostName 127.0.0.1
  Port %s
  User %s
  IdentityFile %s
  IdentitiesOnly yes
  StrictHostKeyChecking yes
  UserKnownHostsFile %s
  ControlMaster auto
  ControlPath %s
  ControlPersist 30s
`, sb.port, sb.tools.username, sb.userKey, knownHosts, ctlSock)
	cfgPath := writeRootFile(t, iso.sshDir, "persist_config", []byte(cfgText))
	impOut, impErr, impCode, err := runCompiledXops(binPath, iso.env, nil,
		"config", "import", "--format", "openssh", "--file", cfgPath,
	)
	if err != nil || impCode != 0 {
		t.Fatalf("离线导入 persistbox 配置失败: code=%d err=%v stdout=%q stderr=%q", impCode, err, impOut, impErr)
	}

	// 1. 首次普通 xops ssh 命令触发 ControlMaster=auto + ControlPersist 自动后台拉起。
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"ssh", "persistbox", "echo persist-first-ok",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "persist-first-ok" {
		t.Fatalf("ControlMaster=auto+ControlPersist 首次命令失败: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
	t.Cleanup(func() {
		_, _, _, _ = runCompiledXops(binPath, iso.env, nil, "ssh", "-O", "exit", "persistbox")
	})

	// 2. 套接字保持存活，-O check 与二次复用均通过。
	waitForUnixSocket(t, ctlSock, 5*time.Second)
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "ssh", "-O", "check", "persistbox")
	if err != nil || code != 0 {
		t.Fatalf("ControlPersist 后台主控 -O check 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"ssh", "persistbox", "echo persist-reuse-ok",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "persist-reuse-ok" {
		t.Fatalf("ControlPersist 二次复用失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	ensureNoHandshakeSocketsLeft(t, iso)
}

func assertDetachLockedOfflineVaultPTY(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	ctlSock := shortE2EMuxSocketPath(t, "vaultd.sock")

	const masterPass = "VaultDetach!Master#2026"
	seedPassphraseOfflineVault(t, iso, "vault_detach", "off_detach", masterPass, "enc_key_pass", sb.encPass)

	// 计算加密私钥对应的 SHA256 指纹以满足 INV-F1 强绑定约束。
	encPubRaw := mustReadTrimmedFile(t, sb.encKey+".pub")
	encPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(encPubRaw))
	if err != nil {
		t.Fatalf("解析加密私钥公钥失败: %v", err)
	}
	encFP := ssh.FingerprintSHA256(encPub)

	cfgYAML := fmt.Sprintf(`version: 2
vault:
  default_store: off_detach
  stores:
    off_detach:
      kind: offline_aead
      path: vault_detach
      unlock: passphrase
      prompt_timeout: 15s
      unlock_timeout: 15s
policy:
  cli_default: direct_operator
options:
  strict_host_key_checking: "yes"
  user_known_hosts_files:
    state: set
    items:
      - %q
  identities_only: true
inventory:
  hosts:
    h_vault:
      address: 127.0.0.1
      port: %s
  identities:
    id_vault:
      user: %s
      auth:
        kind: private_key
        key_paths:
          - %q
        passphrase_ref:
          store: off_detach
          item: enc_key_pass
        key_fingerprint: %q
  nodes:
    vault_node:
      host: h_vault
      identity: id_vault
`, filepath.ToSlash(knownHosts), sb.port, sb.tools.username, filepath.ToSlash(sb.encKey), encFP)
	writeXopsConfigYAML(t, iso, cfgYAML)

	// 在真实 PTY 中执行 xops ssh -M -N -f -S <ctl> vault_node：
	// 子进程经 req.Stdin 透传交互提示解锁离线 Vault，使用 Vault 中口令解密 encKey 并认证真实 sshd，随后完成脱离！
	argv := []string{binPath, "ssh", "-M", "-N", "-f", "-S", ctlSock, "vault_node"}
	out, code := runInRealPTY(t, sb.tools.python3Bin, iso.env, 24, 80, "", 0, 0, ":", masterPass+"\n", argv)
	if code != 0 {
		t.Fatalf("锁定离线 Vault 交互式 PTY 脱离失败: code=%d output=%q", code, out)
	}
	t.Cleanup(func() {
		_, _, _, _ = runCompiledXops(binPath, iso.env, nil, "ssh", "-S", ctlSock, "-O", "exit", "vault_node")
	})

	waitForUnixSocket(t, ctlSock, 10*time.Second)
	stdout, stderr, checkCode, checkErr := runCompiledXops(binPath, iso.env, nil,
		"ssh", "-S", ctlSock, "vault_node", "echo vault-detach-reuse-ok",
	)
	if checkErr != nil || checkCode != 0 || strings.TrimSpace(stdout) != "vault-detach-reuse-ok" {
		t.Fatalf("锁定离线 Vault 脱离后的主控复用失败: code=%d err=%v stdout=%q stderr=%q",
			checkCode, checkErr, stdout, stderr)
	}
	ensureNoHandshakeSocketsLeft(t, iso)
}

// assertDetachAdHocRuleProfileVaultPTY 端到端实测 ADR-021 脱离后台握手命中顶层 adhoc_rules Profile 时的 Vault 凭据预解锁：
// 末跳目标 127.0.0.1 不在 nodes 中，由 adhoc_rules CIDR 命中 prof_adhoc_jump 并注入需锁定离线 Vault 解锁的托管跳板 bastion_vault，
// 验证 muxwire(AllowAdHocRules:true) 在脱离前台 PTY 前交互解锁离线库、经跳板登录真实 sshd 并建立可复用 ControlMaster。
func assertDetachAdHocRuleProfileVaultPTY(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	ctlSock := shortE2EMuxSocketPath(t, "adhocvd.sock")

	const masterPass = "VaultAdHocDetach!Master#2026"
	seedPassphraseOfflineVault(t, iso, "vault_adhoc", "off_adhoc", masterPass, "bastion_key_pass", sb.encPass)

	encPubRaw := mustReadTrimmedFile(t, sb.encKey+".pub")
	encPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(encPubRaw))
	if err != nil {
		t.Fatalf("解析加密私钥公钥失败: %v", err)
	}
	encFP := ssh.FingerprintSHA256(encPub)

	cfgYAML := fmt.Sprintf(`version: 2
vault:
  default_store: off_adhoc
  stores:
    off_adhoc:
      kind: offline_aead
      path: vault_adhoc
      unlock: passphrase
      prompt_timeout: 15s
      unlock_timeout: 15s
policy:
  cli_default: direct_operator
options:
  strict_host_key_checking: "yes"
  user_known_hosts_files:
    state: set
    items:
      - %q
  identities_only: true
adhoc_rules:
  - name: loopback-via-vault-bastion
    cidrs:
      - 127.0.0.1/32
    profile: prof_adhoc_jump
inventory:
  known_stores:
    - off_adhoc
  hosts:
    h_bastion:
      address: 127.0.0.1
      port: %s
  identities:
    id_bastion_vault:
      user: %s
      auth:
        kind: private_key
        key_paths:
          - %q
        passphrase_ref:
          store: off_adhoc
          item: bastion_key_pass
        key_fingerprint: %q
  profiles:
    prof_adhoc_jump:
      proxy:
        kind: jump
        hops:
          - bastion_vault
  nodes:
    bastion_vault:
      host: h_bastion
      identity: id_bastion_vault
`, filepath.ToSlash(knownHosts), sb.port, sb.tools.username, filepath.ToSlash(sb.encKey), encFP)
	writeXopsConfigYAML(t, iso, cfgYAML)

	argv := []string{
		binPath, "ssh", "-M", "-N", "-f", "-S", ctlSock,
		"-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"127.0.0.1",
	}
	out, code := runInRealPTY(t, sb.tools.python3Bin, iso.env, 24, 80, "", 0, 0, ":", masterPass+"\n", argv)
	if code != 0 {
		t.Fatalf("命中 AdHocRule Profile 锁定离线 Vault 交互式 PTY 脱离失败: code=%d output=%q", code, out)
	}
	t.Cleanup(func() {
		_, _, _, _ = runCompiledXops(binPath, iso.env, nil,
			"ssh", "-S", ctlSock, "-p", sb.port, "-l", sb.tools.username, "-O", "exit", "127.0.0.1",
		)
	})

	waitForUnixSocket(t, ctlSock, 10*time.Second)
	stdout, stderr, checkCode, checkErr := runCompiledXops(binPath, iso.env, nil,
		"ssh", "-S", ctlSock, "-p", sb.port, "-l", sb.tools.username, "127.0.0.1", "echo adhoc-vault-detach-ok",
	)
	if checkErr != nil || checkCode != 0 || strings.TrimSpace(stdout) != "adhoc-vault-detach-ok" {
		t.Fatalf("AdHocRule Profile Vault 预解锁脱离后的主控复用失败: code=%d err=%v stdout=%q stderr=%q",
			checkCode, checkErr, stdout, stderr)
	}
	ensureNoHandshakeSocketsLeft(t, iso)
}

func testRealOpenSSHTUNPrivilegeHonesty(t *testing.T, binPath string) {
	iso := newShortIsolatedEnv(t)
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"ssh", "-o", "Tunnel=point-to-point", "-o", "TunnelDevice=0:0", "-G", "127.0.0.1",
	)
	if err != nil || code != 0 {
		t.Fatalf("TUN 选项 ssh -G 展开失败: code=%d err=%v stderr=%q", code, err, stderr)
	}
	got := parseSSHConfigDump(stdout)
	if got["tunnel"] != "point-to-point" || got["tunneldevice"] != "0:0" {
		t.Fatalf("TUN 选项展开失配: tunnel=%q tunneldevice=%q", got["tunnel"], got["tunneldevice"])
	}
	if os.Geteuid() != 0 {
		t.Skip("当前测试进程为非特权用户（无 CAP_NET_ADMIN），跳过真实 /dev/net/tun 内核设备创建；TUN 选项策略已通过编译二进制实测，4B OpenBSD AF 帧与零合并流式协议已由单元测试、FuzzTUNFrame 与小窗口仿真全量覆盖")
	}
}
