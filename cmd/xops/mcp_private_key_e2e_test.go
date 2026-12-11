//go:build e2e

package main_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
)

func generateE2EKeyMaterial(t *testing.T, passphrase string) (ssh.Signer, []byte, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	sum := sha256.Sum256(signer.PublicKey().Marshal())
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	return signer, pem.EncodeToMemory(block), fp
}

func makeE2EUserCert(t *testing.T, userPub ssh.PublicKey) (*ssh.Certificate, []byte) {
	t.Helper()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(CA): %v", err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(CA): %v", err)
	}
	cert := &ssh.Certificate{
		Key:             userPub,
		CertType:        ssh.UserCert,
		KeyId:           "e2e-mcp-cert",
		ValidPrincipals: []string{"deploy"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	return cert, ssh.MarshalAuthorizedKey(cert)
}

type mcpToolRawResult struct {
	isErr bool
	body  map[string]any
}

func callMCPToolRaw(t *testing.T, sess *mcpStdioSession, name string, arguments map[string]any) mcpToolRawResult {
	t.Helper()
	resp := sess.callRPC("tools/call", map[string]any{"name": name, "arguments": arguments})
	resMap, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("tools/call(%s) 缺少 result: %+v", name, resp)
	}
	isErr, _ := resMap["isError"].(bool)
	content, _ := resMap["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("tools/call(%s) 空 content: %+v", name, resMap)
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	var out map[string]any
	if err := jsonv2.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("Unmarshal tool(%s) text: %v raw=%q", name, err, text)
	}
	return mcpToolRawResult{isErr: isErr, body: out}
}

func TestE2E_MCPConfiguredPrivateKeysAndSandboxIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-mcpkeys'")

	plainSigner, plainPEM, _ := generateE2EKeyMaterial(t, "")
	const encPass = "MCPEncKey!Vault#2026"
	encSigner, encPEM, encFP := generateE2EKeyMaterial(t, encPass)
	certSigner, certKeyPEM, _ := generateE2EKeyMaterial(t, "")
	certObj, certPubBytes := makeE2EUserCert(t, certSigner.PublicKey())
	unlistedSigner, unlistedPEM, _ := generateE2EKeyMaterial(t, "")

	srv := startFullE2ESSHServer(t, plainSigner.PublicKey(), encSigner.PublicKey(), certObj, unlistedSigner.PublicKey())
	srv.setTestHandlers(buildProbeAndBigExecHandler(), "")
	defer srv.Close()

	iso := newIsolatedOwnerOnlyEnv(t)
	iso.env = mergeEnv(iso.env, map[string]string{"SSH_AUTH_SOCK": ""})

	_ = writeRootFile(t, iso.sshDir, "id_ed25519", plainPEM)
	_ = writeRootFile(t, iso.sshDir, "id_enc_ed25519", encPEM)
	_ = writeRootFile(t, iso.sshDir, "id_cert_ed25519", certKeyPEM)
	if err := os.WriteFile(filepath.Join(filepath.FromSlash(iso.sshDir.String()), "id_cert_ed25519-cert.pub"), certPubBytes, 0o644); err != nil {
		t.Fatalf("WriteFile(cert.pub): %v", err)
	}
	unlistedPath := writeRootFile(t, iso.sshDir, "id_unlisted_ed25519", unlistedPEM)

	vaultKeyPath := seedCrossKeyFileVault(t, iso, "vault_mcp_pk", "pk_vault", "pk.key", map[string]string{
		"enc_key_pass": encPass,
	})
	transferRoot := filepath.Join(t.TempDir(), "mcp-xfer")
	artifactRoot := filepath.Join(t.TempDir(), "mcp-art")
	scopedFS := osfs.NewScopedRootFS()
	for _, d := range []string{transferRoot, artifactRoot} {
		ld, _ := pathalg.ParseLocalDir(d)
		if err := scopedFS.EnsureRoot(ld, 0o700); err != nil {
			t.Fatalf("EnsureRoot(%s): %v", d, err)
		}
	}

	portStr := srv.portString(t)
	cfgYAML := fmt.Sprintf(`version: 2
vault:
  default_store: pk_vault
  stores:
    pk_vault:
      kind: offline_aead
      path: vault_mcp_pk
      unlock: key_file
      key_file: %q
policy:
  mcp_default: strict_agent
  guardrail:
    approval_threshold: dangerous
options:
  strict_host_key_checking: accept-new
inventory:
  known_stores:
    - pk_vault
  hosts:
    h-loop:
      address: 127.0.0.1
      port: %s
  identities:
    id-plain:
      user: deploy
      auth:
        kind: private_key
        key_paths:
          - ~/.ssh/id_ed25519
    id-enc:
      user: deploy
      auth:
        kind: private_key
        key_paths:
          - ~/.ssh/id_enc_ed25519
        passphrase_ref:
          store: pk_vault
          item: enc_key_pass
        key_fingerprint: %q
    id-cert:
      user: deploy
      auth:
        kind: private_key
        key_paths:
          - ~/.ssh/id_cert_ed25519
  nodes:
    node-plain:
      host: h-loop
      identity: id-plain
    node-enc:
      host: h-loop
      identity: id-enc
    node-cert:
      host: h-loop
      identity: id-cert
`, filepath.ToSlash(vaultKeyPath), portStr, encFP)
	writeRootFile(t, iso.xopsHome, "config.yaml", []byte(cfgYAML))

	assertMCPTransferRootOverlappingSSHKeyRejected(t, binPath, iso)

	sess := startMCPStdioSession(t, binPath, iso.env,
		"--transfer-root", transferRoot,
		"--artifact-root", artifactRoot,
	)
	defer sess.Close()
	_ = sess.callRPC("initialize", map[string]any{
		"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "e2e-mcp-pk", "version": "1.0"},
	})

	assertMCPConfiguredPrivateKeyNodesExecOK(t, sess)
	assertMCPDynamicUnlistedKeyAndAdHocBlocked(t, sess, unlistedPath, portStr)
	assertMCPDoctorSkipsHostPrivateKeys(t, sess)
	sess.Close()

	if runtime.GOOS != "windows" {
		assertUnixWidePermAndSymlinkKeyBlockedInMCP(t, binPath, iso, transferRoot, artifactRoot)
	}
	assertNoRemainingLocks(t, iso.xopsHome)
}

func assertMCPTransferRootOverlappingSSHKeyRejected(t *testing.T, binPath string, iso isolatedTestEnv) {
	t.Helper()
	_, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"mcp", "--transport", "stdio", "--transfer-root", filepath.FromSlash(iso.sshDir.String()),
	)
	if err != nil || code == 0 || !strings.Contains(stderr, "must not reside inside") {
		t.Fatalf("transfer_root 覆盖已配置 SSH 私钥须启动期 fail-closed: code=%d err=%v stderr=%q", code, err, stderr)
	}
}

func assertMCPConfiguredPrivateKeyNodesExecOK(t *testing.T, sess *mcpStdioSession) {
	t.Helper()
	for _, tc := range []struct {
		node string
		cmd  string
	}{
		{"node-plain", "echo mcp-plain-ok"},
		{"node-enc", "echo mcp-enc-ok"},
		{"node-cert", "echo mcp-cert-ok"},
	} {
		out := sess.callTool("terminal_exec", map[string]any{
			"action": "exec", "target": tc.node, "command": tc.cmd,
		})
		if got := fmt.Sprint(out["stdout"]); !strings.Contains(got, "exec:"+tc.cmd) {
			t.Fatalf("MCP 节点 %s 执行失配: out=%+v", tc.node, out)
		}
	}
}

func assertMCPDynamicUnlistedKeyAndAdHocBlocked(t *testing.T, sess *mcpStdioSession, unlistedPath, portStr string) {
	t.Helper()
	_ = sess.callTool("nodes", map[string]any{
		"action": "create_identity",
		"identity": map[string]any{
			"id":   "id-evil",
			"user": "deploy",
			"auth": map[string]any{
				"kind":      "private_key",
				"key_paths": []string{filepath.ToSlash(unlistedPath)},
			},
		},
	})
	_ = sess.callTool("nodes", map[string]any{
		"action": "create_node",
		"node": map[string]any{
			"id":       "node-evil",
			"host":     "h-loop",
			"identity": "id-evil",
			"origin":   map[string]any{"kind": "managed"},
		},
	})
	evilRes := callMCPToolRaw(t, sess, "terminal_exec", map[string]any{
		"action": "exec", "target": "node-evil", "command": "echo should-fail",
	})
	if !evilRes.isErr || !strings.Contains(fmt.Sprint(evilRes.body["message"]), "startup-configured MCP key allowlist") {
		t.Fatalf("动态注入未预配置私钥必须被启动期白名单拒绝，实际 isErr=%v body=%+v", evilRes.isErr, evilRes.body)
	}

	adHocRes := callMCPToolRaw(t, sess, "terminal_exec", map[string]any{
		"action": "exec", "target": "ops@127.0.0.1:" + portStr, "command": "echo adhoc-should-fail",
	})
	if !adHocRes.isErr {
		t.Fatalf("MCP Ad-Hoc 目标不得借默认 ~/.ssh/id_ed25519 认证，实际放行=%+v", adHocRes.body)
	}
}

func assertMCPDoctorSkipsHostPrivateKeys(t *testing.T, sess *mcpStdioSession) {
	t.Helper()
	docOut := sess.callTool("nodes", map[string]any{
		"action": "doctor", "check_private_keys": true,
	})
	if healthy, _ := docOut["healthy"].(bool); !healthy {
		t.Fatalf("MCP doctor(check_private_keys=true) 期望 healthy=true: %+v", docOut)
	}
}

func assertUnixWidePermAndSymlinkKeyBlockedInMCP(t *testing.T, binPath string, iso isolatedTestEnv, transferRoot, artifactRoot string) {
	t.Helper()
	plainDisk := filepath.Join(filepath.FromSlash(iso.sshDir.String()), "id_ed25519")
	if err := os.Chmod(plainDisk, 0o644); err != nil {
		t.Fatalf("Chmod(0644): %v", err)
	}
	sessWide := startMCPStdioSession(t, binPath, iso.env, "--transfer-root", transferRoot, "--artifact-root", artifactRoot)
	_ = sessWide.callRPC("initialize", map[string]any{
		"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "e2e-mcp-wide", "version": "1.0"},
	})
	wideRes := callMCPToolRaw(t, sessWide, "terminal_exec", map[string]any{
		"action": "exec", "target": "node-plain", "command": "echo wide-fail",
	})
	sessWide.Close()
	if !wideRes.isErr {
		t.Fatalf("0644 宽权限已配置私钥在 MCP 下必须 fail-closed，实际放行=%+v", wideRes.body)
	}

	realCopy := filepath.Join(filepath.FromSlash(iso.sshDir.String()), "id_real_copy")
	rawKey, err := os.ReadFile(plainDisk)
	if err != nil {
		t.Fatalf("ReadFile(plainDisk): %v", err)
	}
	if err := os.WriteFile(realCopy, rawKey, 0o600); err != nil {
		t.Fatalf("WriteFile(realCopy): %v", err)
	}
	if err := os.Remove(plainDisk); err != nil {
		t.Fatalf("Remove(plainDisk): %v", err)
	}
	if err := os.Symlink(realCopy, plainDisk); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	sessSym := startMCPStdioSession(t, binPath, iso.env, "--transfer-root", transferRoot, "--artifact-root", artifactRoot)
	_ = sessSym.callRPC("initialize", map[string]any{
		"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "e2e-mcp-sym", "version": "1.0"},
	})
	symRes := callMCPToolRaw(t, sessSym, "terminal_exec", map[string]any{
		"action": "exec", "target": "node-plain", "command": "echo sym-fail",
	})
	sessSym.Close()
	if !symRes.isErr || fmt.Sprint(symRes.body["code"]) != "symlink_policy_denied" {
		t.Fatalf("符号链接私钥在 MCP 下必须返回 symlink_policy_denied，实际 isErr=%v body=%+v", symRes.isErr, symRes.body)
	}
}
