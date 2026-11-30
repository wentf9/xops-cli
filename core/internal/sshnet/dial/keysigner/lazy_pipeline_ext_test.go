package keysigner_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type noopInteraction struct{}

func (noopInteraction) CanInteract() bool { return true }
func (noopInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrInteractionUnavailable
}
func (noopInteraction) PromptApproval(context.Context, security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	return zero, ports.ErrInteractionUnavailable
}
func (noopInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", ports.ErrInteractionUnavailable
}

//xops:syncclosure
//xops:borrowed
func (noopInteraction) PromptSecret(context.Context, ports.SecretPromptRequest, func(*secret.SecretBox) error) error {
	return ports.ErrInteractionCanceled
}

type staticAgentPort struct {
	keys []ports.PublicKeyInfo
}

func (a *staticAgentPort) DialAgent(context.Context, algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (a *staticAgentPort) ListAgentKeys(context.Context, algebraic.Option[inventory.AgentSpec]) ([]ports.PublicKeyInfo, error) {
	return a.keys, nil
}
func (a *staticAgentPort) SignWithAgent(context.Context, algebraic.Option[inventory.AgentSpec], inventory.KeyFingerprint, string, []byte) (ports.Signature, error) {
	var zero ports.Signature
	return zero, ports.ErrUnsupported
}

func TestLazyPassphraseSigner_MultiAlgorithmAndCertPairing(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 零值与非法参数均须失败关闭。
	var zeroLazy keysigner.LazyPassphraseSigner
	if _, err := zeroLazy.Sign(rand.Reader, []byte("msg")); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("零值 LazyPassphraseSigner.Sign 须失败关闭，实际 %v", err)
	}
	var zeroLegacy keysigner.LegacyPEMLoader
	if _, err := zeroLegacy.LoadSigners(); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("零值 LegacyPEMLoader.LoadSigners 须失败关闭，实际 %v", err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	caPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(ca): %v", err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(ca): %v", err)
	}
	cert := &ssh.Certificate{
		Key:             rsaSigner.PublicKey(),
		CertType:        ssh.UserCert,
		KeyId:           "lazy-rsa-cert",
		ValidPrincipals: []string{"ops"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("SignCert: %v", err)
	}

	keyPath, err := pathalg.ParseLocalSourcePath(t.TempDir() + "/id_rsa")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	lazy, err := keysigner.NewLazyPassphraseSigner(keysigner.LazyPassphraseConfig{
		Ctx:             ctx,
		PubKey:          rsaSigner.PublicKey(),
		AdvertisedPubFP: keysigner.FingerprintOfSSHKey(rsaSigner.PublicKey()),
		KeyPath:         keyPath,
		ReadFS:          osfs.NewOperatorReadFS(),
		Interaction:     noopInteraction{},
	})
	if err != nil {
		t.Fatalf("NewLazyPassphraseSigner: %v", err)
	}
	// RSA 惰性签名器必须同时满足 ssh.AlgorithmSigner 与 ssh.MultiAlgorithmSigner，并通告 rsa-sha2-256 / rsa-sha2-512。
	algos := lazy.Algorithms()
	if !slices.Contains(algos, ssh.KeyAlgoRSASHA256) || !slices.Contains(algos, ssh.KeyAlgoRSASHA512) {
		t.Fatalf("RSA LazyPassphraseSigner 必须通告 rsa-sha2-256 与 rsa-sha2-512，实际 %v", algos)
	}
	// 与用户证书配对后保留 MultiAlgorithmSigner 算法列表（x/crypto/ssh NewCertSigner 继承底层 RSA SHA-2 签名算法）。
	certSigner := keysigner.AttachMatchingCert(lazy, []*ssh.Certificate{cert})
	if certSigner.PublicKey().Type() != ssh.CertAlgoRSAv01 {
		t.Fatalf("证书公钥类型应为 %s，实际 %s", ssh.CertAlgoRSAv01, certSigner.PublicKey().Type())
	}
	mas, ok := certSigner.(ssh.MultiAlgorithmSigner)
	if !ok {
		t.Fatal("AttachMatchingCert(lazy) 必须保留 ssh.MultiAlgorithmSigner")
	}
	certAlgos := mas.Algorithms()
	if !slices.Contains(certAlgos, ssh.KeyAlgoRSASHA256) || !slices.Contains(certAlgos, ssh.KeyAlgoRSASHA512) {
		t.Fatalf("证书配对后的 LazyPassphraseSigner 必须保留 RSA SHA-2 算法，实际 %v", certAlgos)
	}
}

func TestKeySigner_AgentIdentitiesOnlyFiltering(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	priv1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(1): %v", err)
	}
	priv2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(2): %v", err)
	}
	s1, err := ssh.NewSignerFromKey(priv1)
	if err != nil {
		t.Fatalf("NewSignerFromKey(1): %v", err)
	}
	s2, err := ssh.NewSignerFromKey(priv2)
	if err != nil {
		t.Fatalf("NewSignerFromKey(2): %v", err)
	}
	info1, err := keysigner.PublicKeyInfoFromSSH(s1.PublicKey())
	if err != nil {
		t.Fatalf("PublicKeyInfoFromSSH(1): %v", err)
	}
	info2, err := keysigner.PublicKeyInfoFromSSH(s2.PublicKey())
	if err != nil {
		t.Fatalf("PublicKeyInfoFromSSH(2): %v", err)
	}

	ks, err := keysigner.NewKeySigner(keysigner.Config{
		Agent: &staticAgentPort{keys: []ports.PublicKeyInfo{info1, info2}},
	})
	if err != nil {
		t.Fatalf("keysigner.New: %v", err)
	}
	// IdentitiesOnly=true 且空指纹集合须返回 ErrSignerUnavailable（绝不泄露全部代理密钥）。
	emptyOnly, err := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), nil, true)
	if err != nil {
		t.Fatalf("NewAuthAgentWithFilter(empty): %v", err)
	}
	if _, err := ks.ListPublicKeys(ctx, emptyOnly); !errors.Is(err, ports.ErrSignerUnavailable) {
		t.Fatalf("IdentitiesOnly=true 且允许指纹为空时须返回 ErrSignerUnavailable，实际 %v", err)
	}
	// IdentitiesOnly=true 且指定 info2 指纹时仅返回 info2。
	filteredAuth, err := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), []inventory.KeyFingerprint{info2.Fingerprint()}, true)
	if err != nil {
		t.Fatalf("NewAuthAgentWithFilter(info2): %v", err)
	}
	got, err := ks.ListPublicKeys(ctx, filteredAuth)
	if err != nil {
		t.Fatalf("ListPublicKeys(filtered): %v", err)
	}
	if len(got) != 1 || !got[0].Fingerprint().Equal(info2.Fingerprint()) {
		t.Fatalf("IdentitiesOnly 过滤结果不符: got=%v want=%s", got, info2.Fingerprint())
	}
}

type countingInteractionStub struct {
	prompts atomic.Int32
}

func (*countingInteractionStub) CanInteract() bool { return true }
func (*countingInteractionStub) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrInteractionUnavailable
}
func (*countingInteractionStub) PromptApproval(context.Context, security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	return zero, ports.ErrInteractionUnavailable
}
func (*countingInteractionStub) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", ports.ErrInteractionUnavailable
}

//xops:syncclosure
//xops:borrowed
func (c *countingInteractionStub) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, fn func(*secret.SecretBox) error) error {
	c.prompts.Add(1)
	return secret.WithBytes([]byte("wrong-pass"), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

// TestLazyPassphraseSigner_PreDecryptTOCTOU_EncryptedSwapZeroPrompts 覆盖评审 #52 [P1-5]：
// 当磁盘上的加密 OpenSSH 私钥在探测与签名之间被替换为另一把加密 OpenSSH 私钥时，
// 必须在弹窗提示口令前通过 PassphraseMissingError.PublicKey 立即识别 TOCTOU 失配并硬中止（0 次弹窗 + HardErr != nil）。
func TestLazyPassphraseSigner_PreDecryptTOCTOU_EncryptedSwapZeroPrompts(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	_, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(A): %v", err)
	}
	signerA, err := ssh.NewSignerFromKey(privA)
	if err != nil {
		t.Fatalf("NewSignerFromKey(A): %v", err)
	}
	_, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(B): %v", err)
	}
	encBlockB, err := ssh.MarshalPrivateKeyWithPassphrase(privB, "", []byte("pass-B"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase(B): %v", err)
	}
	encBytesB := pem.EncodeToMemory(encBlockB)

	dir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	dest, err := pathalg.ParseLocalRootedDest("id_ed25519")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	if err := rootFS.WithRoot(dir, func(root ports.RootHandle) error {
		return root.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(encBytesB)
			return wErr
		})
	}); err != nil {
		t.Fatalf("AtomicReplace: %v", err)
	}

	keyPath, err := pathalg.ParseLocalSourcePath(dir.String() + "/id_ed25519")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	ui := &countingInteractionStub{}
	lazy, err := keysigner.NewLazyPassphraseSigner(keysigner.LazyPassphraseConfig{
		Ctx:             ctx,
		PubKey:          signerA.PublicKey(),
		AdvertisedPubFP: keysigner.FingerprintOfSSHKey(signerA.PublicKey()),
		KeyPath:         keyPath,
		ReadFS:          osfs.NewOperatorReadFS(),
		Interaction:     ui,
	})
	if err != nil {
		t.Fatalf("NewLazyPassphraseSigner: %v", err)
	}
	if _, sErr := lazy.SignWithAlgorithm(rand.Reader, []byte("toctou-payload"), ssh.KeyAlgoED25519); !errors.Is(sErr, ports.ErrAuthFailed) {
		t.Fatalf("替换加密私钥须触发 ErrAuthFailed，实际 %v", sErr)
	}
	if ui.prompts.Load() != 0 {
		t.Fatalf("解密前 TOCTOU 校验须在弹窗前中止（期望 0 次弹窗），实际 %d 次", ui.prompts.Load())
	}
	if lazy.HardErr() == nil {
		t.Fatal("解密前 TOCTOU 失配必须置位 HardErr() 以阻断平滑回退")
	}
}

type capturingPassphraseStub struct {
	prompts  atomic.Int32
	pass     string
	lastReq  ports.SecretPromptRequest
	captured atomic.Bool
}

func (*capturingPassphraseStub) CanInteract() bool { return true }
func (*capturingPassphraseStub) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrInteractionUnavailable
}
func (*capturingPassphraseStub) PromptApproval(context.Context, security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	return zero, ports.ErrInteractionUnavailable
}
func (*capturingPassphraseStub) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", ports.ErrInteractionUnavailable
}

//xops:syncclosure
//xops:borrowed
func (c *capturingPassphraseStub) PromptSecret(_ context.Context, req ports.SecretPromptRequest, fn func(*secret.SecretBox) error) error {
	c.prompts.Add(1)
	c.lastReq = req
	c.captured.Store(true)
	return secret.WithBytes([]byte(c.pass), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func mustWriteLongEncryptedKey(t *testing.T, encBytes []byte) pathalg.LocalSourcePath {
	t.Helper()
	baseDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	relDir := "seg_01_alpha_beta_gamma/seg_02_delta_epsilon_zeta/seg_03_eta_theta_iota/seg_04_kappa_lambda"
	relKey := relDir + "/id_ed25519"
	dirDest, err := pathalg.ParseLocalRootedDest(relDir)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(dir): %v", err)
	}
	dest, err := pathalg.ParseLocalRootedDest(relKey)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	if err := rootFS.WithRoot(baseDir, func(root ports.RootHandle) error {
		if mErr := root.MkdirAll(dirDest, 0o700); mErr != nil {
			return mErr
		}
		return root.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(encBytes)
			return wErr
		})
	}); err != nil {
		t.Fatalf("写入长路径加密私钥失败: %v", err)
	}
	fullPath := baseDir.String() + "/" + relKey
	if len(fullPath) <= 140 {
		t.Fatalf("测试前置条件失败：密钥路径长度 %d 未超过 140B (%q)", len(fullPath), fullPath)
	}
	keyPath, err := pathalg.ParseLocalSourcePath(fullPath)
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	return keyPath
}

func mustGenEd25519Signer(t *testing.T, label string) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", label, err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(%s): %v", label, err)
	}
	return priv, signer
}

// TestLazyPassphraseSigner_LongKeyPathTOCTOUAndPrompt 回归验证超过 140 字节的真实长密钥路径：
//  1. 预解密 TOCTOU 校验必须在构造交互提示前执行，失配时 0 次弹窗且 HardErr() != nil；
//  2. 实际需要口令提示时，Subject 与路径显示文本自动按 UTF-8 边界有界裁剪（Subject <= 128B），
//     绝不因端口令牌长度上限触发 ErrInvalidArgument。
func TestLazyPassphraseSigner_LongKeyPathTOCTOUAndPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	_, signerA := mustGenEd25519Signer(t, "A")
	privB, signerB := mustGenEd25519Signer(t, "B")
	const passB = "long-path-pass-B"
	encBlockB, err := ssh.MarshalPrivateKeyWithPassphrase(privB, "", []byte(passB))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase(B): %v", err)
	}
	keyPath := mustWriteLongEncryptedKey(t, pem.EncodeToMemory(encBlockB))

	// 1. 长路径下发生加密私钥替换（TOCTOU）必须 0 次弹窗且置位 HardErr()。
	toctouUI := &countingInteractionStub{}
	lazyTOCTOU, err := keysigner.NewLazyPassphraseSigner(keysigner.LazyPassphraseConfig{
		Ctx:             ctx,
		PubKey:          signerA.PublicKey(),
		AdvertisedPubFP: keysigner.FingerprintOfSSHKey(signerA.PublicKey()),
		KeyPath:         keyPath,
		ReadFS:          osfs.NewOperatorReadFS(),
		Interaction:     toctouUI,
	})
	if err != nil {
		t.Fatalf("NewLazyPassphraseSigner(TOCTOU): %v", err)
	}
	if _, sErr := lazyTOCTOU.SignWithAlgorithm(rand.Reader, []byte("toctou-long"), ssh.KeyAlgoED25519); !errors.Is(sErr, ports.ErrAuthFailed) {
		t.Fatalf("长路径 TOCTOU 替换须返回 ErrAuthFailed，实际 %v", sErr)
	}
	if toctouUI.prompts.Load() != 0 || lazyTOCTOU.HardErr() == nil {
		t.Fatalf("长路径 TOCTOU 校验须 0 次弹窗且置位 HardErr(): prompts=%d hardErr=%v", toctouUI.prompts.Load(), lazyTOCTOU.HardErr())
	}

	// 2. 长路径下公钥一致且未指定 Subject 时，口令提示须成功裁剪 Subject <= 128B 并完成解密签名。
	okUI := &capturingPassphraseStub{pass: passB}
	lazyOK, err := keysigner.NewLazyPassphraseSigner(keysigner.LazyPassphraseConfig{
		Ctx:             ctx,
		PubKey:          signerB.PublicKey(),
		AdvertisedPubFP: keysigner.FingerprintOfSSHKey(signerB.PublicKey()),
		KeyPath:         keyPath,
		ReadFS:          osfs.NewOperatorReadFS(),
		Interaction:     okUI,
	})
	if err != nil {
		t.Fatalf("NewLazyPassphraseSigner(OK): %v", err)
	}
	sig, err := lazyOK.SignWithAlgorithm(rand.Reader, []byte("sign-long-path"), ssh.KeyAlgoED25519)
	if err != nil || sig == nil {
		t.Fatalf("长路径交互口令解密签名失败: sig=%v err=%v", sig, err)
	}
	if lazyOK.HardErr() != nil || okUI.prompts.Load() != 1 || !okUI.captured.Load() {
		t.Fatalf("长路径签名状态异常: hardErr=%v prompts=%d captured=%v", lazyOK.HardErr(), okUI.prompts.Load(), okUI.captured.Load())
	}
	subj := okUI.lastReq.Subject()
	if subj == "" || len(subj) > 128 || !strings.HasSuffix(subj, "id_ed25519") {
		t.Fatalf("裁剪后的 Subject 须非空、<= 128B 且保留末尾文件名: len=%d subject=%q", len(subj), subj)
	}
}

type staticEnvStub struct {
	vars map[string]string
	home string
}

func (e *staticEnvStub) LookupEnv(key string) (string, bool) {
	v, ok := e.vars[key]
	return v, ok
}
func (e *staticEnvStub) Environ() map[string]string { return e.vars }
func (e *staticEnvStub) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	return ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "host.local",
		LocalUser: "ops",
		HomeDir:   e.home,
	})
}

// TestResolveLocalFilePath_EnvExpansionAndNoCWDProbe 覆盖评审 #53 [P1-5]：
// 校验 ResolveLocalFilePath 正确展开 ${ENV} 与 % 令牌，未设置或畸形变量立即失败关闭，绝不解析为字面相对路径。
func TestResolveLocalFilePath_EnvExpansionAndNoCWDProbe(t *testing.T) {
	defer goleak.VerifyNone(t)
	env := &staticEnvStub{
		vars: map[string]string{"CERT_DIR": "/opt/ssh-certs", "NESTED": "${BAD}"},
		home: "/home/ops",
	}
	tc := option.TokenContext{RemoteUser: "alice", TargetHost: "srv.example", Port: 22}
	got, err := keysigner.ResolveLocalFilePath(env, tc, "${CERT_DIR}/%r-cert.pub")
	if err != nil {
		t.Fatalf("ResolveLocalFilePath(${CERT_DIR}): %v", err)
	}
	if got.String() != "/opt/ssh-certs/alice-cert.pub" {
		t.Fatalf("展开路径不符: got=%q want=%q", got.String(), "/opt/ssh-certs/alice-cert.pub")
	}
	for _, bad := range []string{"${UNSET_DIR}/id-cert.pub", "${UNCLOSED/id-cert.pub", "${}/id-cert.pub", "${NESTED}/id-cert.pub"} {
		if p, bErr := keysigner.ResolveLocalFilePath(env, tc, bad); !errors.Is(bErr, ports.ErrInvalidArgument) {
			t.Fatalf("模板 %q 须失败关闭返回 ErrInvalidArgument，实际 (%q, %v)", bad, p.String(), bErr)
		}
	}
	if _, nErr := keysigner.ResolveLocalFilePath(nil, tc, "${CERT_DIR}/id-cert.pub"); !errors.Is(nErr, ports.ErrInvalidArgument) {
		t.Fatalf("缺 EnvPort 时 ${ENV} 须返回 ErrInvalidArgument，实际 %v", nErr)
	}
}
