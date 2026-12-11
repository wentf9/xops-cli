//go:build e2e

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"
)

func TestRegress_CompiledBinaryShellAndSudoVaultE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := filepath.Join(t.TempDir(), "xops")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("编译 xops 二进制失败: %v\n%s", err, string(out))
	}

	homeDir, xopsHome := setupIsolatedRootEnv(t)
	clientKey, keyPEM := generateGracefulEd25519Key(t)
	keyPath := spWriteTestKey(t, homeDir, "id_bin", keyPEM)

	const binSecret = "CompiledBin!Sudo#Secret-3141"
	vaultFile := spSetupExternalHelperVault(t, xopsHome, map[string]string{
		"extvault/bin-sudo": binSecret,
	})
	t.Setenv(spVaultHelperModeEnv, "serve")
	t.Setenv(spVaultHelperFileEnv, vaultFile)

	shellSrv := startSPSSHServer(t, clientKey.PublicKey(), func(_ context.Context, ch ssh.Channel, rec spExecRecord) {
		handleDialectMatrixStub(ch, rec)
	})
	defer shellSrv.Close()
	shCmd := exec.Command(
		binPath, "exec", "-p", shellSrv.port, "-l", "deploy", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new",
		"--dialect", "posix", "--interpreter", "sh", "127.0.0.1", "--", "echo 'compiled ok'",
	)
	var shOut, shErr bytes.Buffer
	shCmd.Stdout, shCmd.Stderr = &shOut, &shErr
	if err := shCmd.Run(); err != nil || !strings.Contains(shOut.String(), "sh -c 'echo '\\''compiled ok'\\'''") {
		t.Fatalf("编译二进制 --dialect posix --interpreter sh 失败: err=%v stdout=%q stderr=%q", err, shOut.String(), shErr.String())
	}

	cfg := &spPrivEmulationCfg{expectedPass: binSecret}
	srv := startSPSSHServer(t, clientKey.PublicKey(), newSPPrivEmulationHandler(cfg))
	defer srv.Close()

	runCmd := exec.Command(
		binPath, "exec", "--json", "-p", srv.port, "-l", "deploy", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new",
		"--sudo", "--password-ref", "extvault/bin-sudo", "127.0.0.1", "--", "id",
	)
	var outBuf, errBuf bytes.Buffer
	runCmd.Stdout, runCmd.Stderr = &outBuf, &errBuf
	if err := runCmd.Run(); err != nil {
		t.Fatalf("编译二进制 --sudo 执行失败: err=%v stdout=%q stderr=%q", err, outBuf.String(), errBuf.String())
	}
	if !strings.Contains(outBuf.String(), `"ok":true`) || !strings.Contains(outBuf.String(), `uid=0(root) method=sudo`) {
		t.Fatalf("编译二进制 --sudo JSON 输出失配: %q", outBuf.String())
	}
	assertSecretNeverLeaked(t, binSecret, outBuf.String(), errBuf.String(), xopsHome)
}
