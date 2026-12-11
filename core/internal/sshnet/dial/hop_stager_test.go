package dial

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

type noopVerifiedHook struct{}

//xops:syncclosure
//xops:borrowed
func (noopVerifiedHook) OnVerifiedConnection(context.Context, ports.VerifiedConnectionMeta, *secret.SecretBox) error {
	return nil
}

type failingEntropy struct{}

func (failingEntropy) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

func TestHopSecretStager_WipeZerosKeyAndCiphertexts(t *testing.T) {
	stager := newHopSecretStager(noopVerifiedHook{}, rand.Reader)
	if stager == nil || !stager.keyReady {
		t.Fatalf("期望初始化就绪的 hopSecretStager，实际=%+v", stager)
	}
	if bytes.Equal(stager.key[:], make([]byte, hopStagerKeyBytes)) {
		t.Fatal("临时 AES-256 密钥不应全零")
	}

	stager.onAuthStepDispatch(0, 0)
	if err := secret.WithBytes([]byte("hunter2-secret"), func(box *secret.SecretBox) error {
		stager.stagePassword(box)
		return nil
	}); err != nil {
		t.Fatalf("WithBytes: %v", err)
	}

	entry := stager.entries[0]
	if entry == nil || len(entry.ciphertext) == 0 || len(entry.aad) == 0 {
		t.Fatalf("期望已暂存非空密文条目，实际=%+v", entry)
	}
	ctRef := entry.ciphertext
	aadRef := entry.aad
	if bytes.Contains(ctRef, []byte("hunter2")) {
		t.Fatal("暂存密文绝不能包含原始明文字节")
	}

	stager.Wipe()
	if !stager.wiped || stager.keyReady || stager.entries != nil {
		t.Fatalf("Wipe 后状态应永久清空: wiped=%v keyReady=%v entries=%v", stager.wiped, stager.keyReady, stager.entries)
	}
	if !bytes.Equal(stager.key[:], make([]byte, hopStagerKeyBytes)) {
		t.Fatal("Wipe 必须零化临时 AES-256 密钥")
	}
	if !bytes.Equal(ctRef, make([]byte, len(ctRef))) {
		t.Fatal("Wipe 必须零化暂存密文底层缓冲")
	}
	if !bytes.Equal(aadRef, make([]byte, len(aadRef))) {
		t.Fatal("Wipe 必须零化 AAD 底层缓冲")
	}
	if !bytes.Equal(entry.nonce[:], make([]byte, hopStagerNonceBytes)) {
		t.Fatal("Wipe 必须零化 nonce")
	}
	stager.Wipe()
	var nilStager *hopSecretStager
	nilStager.Wipe()
}

func TestHopSecretStager_EntropyFailureFailSafeAndDiscardFailedStep(t *testing.T) {
	stager := newHopSecretStager(noopVerifiedHook{}, failingEntropy{})
	if stager == nil || stager.keyReady {
		t.Fatalf("熵源故障时应构造降级 stager（keyReady=false），实际=%+v", stager)
	}
	stager.onAuthStepDispatch(0, 0)
	_ = secret.WithBytes([]byte("pw"), func(box *secret.SecretBox) error {
		stager.stagePassword(box)
		return nil
	})
	if len(stager.entries) != 0 {
		t.Fatalf("keyReady=false 时绝不应暂存任何条目，实际=%d", len(stager.entries))
	}
	stager.Wipe()

	s2 := newHopSecretStager(noopVerifiedHook{}, rand.Reader)
	defer s2.Wipe()
	fp := inventory.KeyFingerprintFromSHA256(sha256.Sum256([]byte("pub")))
	s2.onAuthStepDispatch(0, 0)
	_ = secret.WithBytes([]byte("wrong-key-pass"), func(box *secret.SecretBox) error {
		s2.StagePassphrase("~/.ssh/id_bad", fp, box)
		return nil
	})
	badEntry := s2.entries[0]
	badCT := badEntry.ciphertext
	s2.onAuthStepDispatch(1, 0)
	if _, exists := s2.entries[0]; exists {
		t.Fatal("失败步骤 0 的暂存密文应立即删除")
	}
	if !bytes.Equal(badCT, make([]byte, len(badCT))) {
		t.Fatal("失败步骤 0 的密文缓冲应立即清零")
	}
	_ = secret.WithBytes([]byte("good-key-pass"), func(box *secret.SecretBox) error {
		s2.StagePassphrase("~/.ssh/id_good", fp, box)
		return nil
	})
	s2.onAuthStepDispatch(2, 1)
	if len(s2.succeededSteps) != 1 || s2.succeededSteps[0] != 1 {
		t.Fatalf("部分成功步骤 1 应记入 succeededSteps，实际=%v", s2.succeededSteps)
	}
}

func TestIsStaticKIPasswordPrompt_Matrix(t *testing.T) {
	allowed := []struct {
		instr  string
		prompt string
	}{
		{"", "Password: "},
		{"", "ops@198.51.100.10's password: "},
		{"Welcome to prod-web-01", "Enter password:"},
		{"", "ops@spinnaker.internal's password: "},
		{"", "Login Passwd: "},
	}
	for _, tc := range allowed {
		if !isStaticKIPasswordPrompt(tc.instr, tc.prompt) {
			t.Fatalf("静态密码提示应放行: instr=%q prompt=%q", tc.instr, tc.prompt)
		}
	}

	rejected := []struct {
		instr  string
		prompt string
	}{
		{"", "Verification code: "},
		{"", "OTP: "},
		{"", "TOTP code: "},
		{"", "One-time password (OATH): "},
		{"Duo two-factor login", "Password: "},
		{"2FA authentication required", "Password: "},
		{"MFA challenge", "Password: "},
		{"", "Enter PASSCODE: "},
		{"", "Token: "},
		{"", "PIN: "},
		{"", "YubiKey touch or password: "},
		{"", "Enter new password: "},
		{"", "Confirm password: "},
		{"", "Current password: "},
		{"", "   "},
		{"", "Username: "},
	}
	for _, tc := range rejected {
		if isStaticKIPasswordPrompt(tc.instr, tc.prompt) {
			t.Fatalf("OTP/2FA/改密/非密码提示必须严格拦截: instr=%q prompt=%q", tc.instr, tc.prompt)
		}
	}
}

type zeroEntropy struct{}

func (zeroEntropy) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestHopSecretStager_RejectZeroKeyAndPreferSecretInMFAOrder(t *testing.T) {
	zeroStager := newHopSecretStager(noopVerifiedHook{}, zeroEntropy{})
	if zeroStager == nil || zeroStager.keyReady {
		t.Fatalf("全零熵源必须拒绝就绪（keyReady=false），实际=%+v", zeroStager)
	}
	zeroStager.onAuthStepDispatch(0, 0)
	_ = secret.WithBytes([]byte("pw-zero"), func(box *secret.SecretBox) error {
		zeroStager.stagePassword(box)
		return nil
	})
	if len(zeroStager.entries) != 0 {
		t.Fatalf("全零密钥降级时绝不得暂存任何条目，实际=%d", len(zeroStager.entries))
	}
	zeroStager.Wipe()

	mfa := newHopSecretStager(noopVerifiedHook{}, rand.Reader)
	defer mfa.Wipe()
	mfa.onAuthStepDispatch(0, 0)
	_ = secret.WithBytes([]byte("mfa-first-factor-pw"), func(box *secret.SecretBox) error {
		mfa.stagePassword(box)
		return nil
	})
	mfa.onAuthStepDispatch(1, 1)
	fp := inventory.KeyFingerprintFromSHA256(sha256.Sum256([]byte("second-factor-pubkey")))
	mfa.RecordSignedKeyPath("~/.ssh/id_ed25519", fp)

	winner, keyCopy, hasSecret := mfa.takeWinningEntry()
	defer clear(keyCopy[:])
	defer wipeStagedEntry(winner)
	if !hasSecret || winner == nil || winner.kind != ports.VerifiedAuthPassword {
		t.Fatalf("MFA password,publickey 应优先返回步骤 0 的已验密码密文: hasSecret=%v winner=%+v", hasSecret, winner)
	}

	noSec := newHopSecretStager(noopVerifiedHook{}, rand.Reader)
	defer noSec.Wipe()
	noSec.onAuthStepDispatch(0, 0)
	noSec.RecordSignedKeyPath("~/.ssh/id_plain", fp)
	w2, k2, has2 := noSec.takeWinningEntry()
	defer clear(k2[:])
	defer wipeStagedEntry(w2)
	if has2 || w2 == nil || w2.keyPath != "~/.ssh/id_plain" {
		t.Fatalf("无密步骤应回退返回最新无密条目: hasSecret=%v winner=%+v", has2, w2)
	}
}
