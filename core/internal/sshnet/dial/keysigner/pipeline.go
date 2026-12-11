package keysigner

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

type AgentKeyEntry struct {
	Pub    ssh.PublicKey
	FP     inventory.KeyFingerprint
	BaseFP inventory.KeyFingerprint
	IsCert bool
	Signer ssh.Signer
}

type PubkeyStep struct {
	Method  ssh.AuthMethod
	HardErr func() error
}

type UnifiedPubkeyInput struct {
	Ctx                    context.Context
	ReadFS                 ports.OperatorReadFS
	Vault                  ports.SecretVault
	Env                    ports.EnvPort
	Interaction            ports.InteractionPort
	TokenCtx               option.TokenContext
	Subject                string
	BatchMode              bool
	IdentitiesOnly         bool
	AgentFirst             bool
	PrivKeys               []*inventory.AuthPrivateKey
	TransportIdentityFiles option.PathList
	TransportCertFiles     option.PathList
	AgentEntries           []AgentKeyEntry
	AgentAllowedFPs        []inventory.KeyFingerprint
	PauseDeadline          func() func()
	OnDiag                 func(level uint8, msg string)
	PassphraseStager       PassphraseStager
	KeyObserver            VerifiedKeyObserver
}

type pubkeyPipelineState struct {
	in              UnifiedPubkeyInput
	certs           []*ssh.Certificate
	allowedFPs      map[string]bool
	agentIdx        agentIndex
	emittedFPs      map[string]bool
	eagerBuf        []ssh.Signer
	steps           []PubkeyStep
	lastUnavailable error
}

func BuildUnifiedPubkeySteps(in UnifiedPubkeyInput) ([]PubkeyStep, error) {
	st := &pubkeyPipelineState{
		in:         in,
		allowedFPs: make(map[string]bool, len(in.AgentAllowedFPs)+len(in.AgentEntries)),
		agentIdx:   indexAgentEntries(in.AgentEntries),
		emittedFPs: make(map[string]bool, len(in.AgentEntries)+4),
	}
	for _, fp := range in.AgentAllowedFPs {
		if fp.IsValid() {
			st.allowedFPs[fp.String()] = true
		}
	}
	if err := st.loadAllCertificates(); err != nil {
		return nil, err
	}
	if in.AgentFirst {
		st.appendAgentSigners(in.IdentitiesOnly, false)
	}
	for _, v := range in.PrivKeys {
		if err := st.processPrivateKeyAuth(v); err != nil {
			return nil, err
		}
	}
	if len(in.PrivKeys) == 0 && in.IdentitiesOnly && in.TransportIdentityFiles.IsSet() {
		if err := st.collectTransportIdentityFPs(); err != nil {
			return nil, err
		}
	}
	st.appendAgentSigners(in.IdentitiesOnly, true)
	st.flushEager()
	if len(st.steps) == 0 {
		if st.lastUnavailable != nil {
			return nil, st.lastUnavailable
		}
		return nil, domi18n.WrapS(ports.ErrAuthFailed, ports.ErrSignerUnavailable, domi18n.KeyKeySignerNoKeysFound)
	}
	return st.steps, nil
}

func (st *pubkeyPipelineState) emitDiag(level uint8, msg string) {
	if st.in.OnDiag != nil {
		st.in.OnDiag(level, msg)
	}
}

func (st *pubkeyPipelineState) processPrivateKeyAuth(v *inventory.AuthPrivateKey) error {
	if v.Passphrase().IsSome() {
		return st.processVaultBoundPrivateKey(v)
	}
	for _, kp := range v.KeyPaths().Slice() {
		if err := st.processUnboundIdentityPath(kp.String()); err != nil {
			return err
		}
	}
	return nil
}

func (st *pubkeyPipelineState) processVaultBoundPrivateKey(v *inventory.AuthPrivateKey) error {
	var rawSigners []ssh.Signer
	var rawPaths []string
	for _, kp := range v.KeyPaths().Slice() {
		s, err := LoadPrivateKeyFile(st.in.Ctx, st.in.ReadFS, st.in.Vault, st.in.Env, st.in.TokenCtx, kp, v.Passphrase())
		if err != nil {
			return err
		}
		rawSigners = append(rawSigners, s)
		rawPaths = append(rawPaths, kp.String())
	}
	if err := VerifyPassphraseBindingLoaded(rawSigners, v.Passphrase()); err != nil {
		return err
	}
	for i, s := range rawSigners {
		fp := FingerprintOfSSHKey(s.PublicKey())
		if fp.IsValid() {
			st.allowedFPs[fp.String()] = true
		}
		st.addEagerWithDiskCertsForPath(s, fp, "vault_local", rawPaths[i])
	}
	return nil
}

func (st *pubkeyPipelineState) processUnboundIdentityPath(rawPath string) error {
	srcPath, err := ResolveLocalFilePath(st.in.Env, st.in.TokenCtx, rawPath)
	if err != nil {
		return err
	}
	if strings.HasSuffix(rawPath, ".pub") {
		return st.processPubOnlyIdentity(rawPath, srcPath)
	}
	sidecarPub, err := st.probeSidecarPubKey(rawPath)
	if err != nil {
		return err
	}
	if sidecarPub != nil {
		fp := FingerprintOfSSHKey(sidecarPub)
		st.allowedFPs[fp.String()] = true
		if st.emitAgentMatchedForBaseFPWithPath(fp, "agent_matched", rawPath) {
			return nil
		}
	}
	return st.inspectAndAddUnboundPrivateKey(rawPath, srcPath, sidecarPub)
}

func (st *pubkeyPipelineState) processPubOnlyIdentity(rawPath string, srcPath pathalg.LocalSourcePath) error {
	pub, found, err := readAuthorizedPubKeyFile(st.in.Ctx, st.in.ReadFS, srcPath, rawPath)
	if err != nil || !found {
		return err
	}
	baseFP := FingerprintOfSSHKey(pub)
	if cert, isCert := pub.(*ssh.Certificate); isCert && cert.Key != nil {
		st.certs = append(st.certs, cert)
		baseFP = FingerprintOfSSHKey(cert.Key)
	}
	if baseFP.IsValid() {
		st.allowedFPs[baseFP.String()] = true
	}
	if pubFP := FingerprintOfSSHKey(pub); pubFP.IsValid() {
		st.allowedFPs[pubFP.String()] = true
	}
	if !st.emitAgentMatchedForBaseFP(baseFP, "agent_pub_only") {
		st.emitAgentCertsFallback(pub, baseFP, "agent_pub_only")
	}
	return nil
}

func (st *pubkeyPipelineState) probeSidecarPubKey(rawPath string) (ssh.PublicKey, error) {
	pubRaw := rawPath + ".pub"
	pubSrc, err := ResolveLocalFilePath(st.in.Env, st.in.TokenCtx, pubRaw)
	if err != nil {
		return nil, nil
	}
	pub, found, err := readAuthorizedPubKeyFile(st.in.Ctx, st.in.ReadFS, pubSrc, pubRaw)
	if err != nil || !found {
		return nil, err
	}
	if cert, isCert := pub.(*ssh.Certificate); isCert && cert.Key != nil {
		return cert.Key, nil
	}
	return pub, nil
}

func readAuthorizedPubKeyFile(ctx context.Context, readFS ports.OperatorReadFS, src pathalg.LocalSourcePath, display string) (ssh.PublicKey, bool, error) {
	raw, err := ReadBoundedFile(ctx, readFS, src, MaxCertFileBytes)
	if err != nil {
		if ctx.Err() == nil && errors.Is(err, ports.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerReadPubKeyFailed, domi18n.BoundStr("target", display))
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return nil, false, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParsePubKeyFailed)
	}
	return pub, true, nil
}

type unboundKeyInspect struct {
	signer       ssh.Signer
	needsPass    bool
	encryptedPub ssh.PublicKey
}

//xops:secretuse
func inspectUnboundKeyBytes(keyBytes []byte) (unboundKeyInspect, error) {
	s, err := ssh.ParsePrivateKey(keyBytes)
	if err == nil {
		return unboundKeyInspect{signer: s}, nil
	}
	var miss *ssh.PassphraseMissingError
	if errors.As(err, &miss) {
		return unboundKeyInspect{needsPass: true, encryptedPub: miss.PublicKey}, nil
	}
	return unboundKeyInspect{}, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParseKeyFailed)
}

func (st *pubkeyPipelineState) inspectAndAddUnboundPrivateKey(rawPath string, srcPath pathalg.LocalSourcePath, sidecarPub ssh.PublicKey) error {
	raw, err := ReadBoundedFile(st.in.Ctx, st.in.ReadFS, srcPath, MaxPrivateKeyFileBytes)
	if err != nil {
		if st.in.Ctx.Err() == nil && errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerReadKeyFailed, domi18n.BoundStr("target", rawPath))
	}
	var res unboundKeyInspect
	err = secret.WithBytes(raw, func(keyBox *secret.SecretBox) error {
		return keyBox.Use(func(keyBytes []byte) error {
			var iErr error
			res, iErr = inspectUnboundKeyBytes(keyBytes)
			return iErr
		})
	})
	if err != nil {
		return err
	}
	if !res.needsPass {
		return st.handleUnencryptedLocalKey(rawPath, res.signer)
	}
	pub := res.encryptedPub
	if pub == nil {
		pub = sidecarPub
	}
	return st.handleEncryptedUnboundKey(rawPath, srcPath, pub)
}

func (st *pubkeyPipelineState) handleUnencryptedLocalKey(rawPath string, signer ssh.Signer) error {
	fp := FingerprintOfSSHKey(signer.PublicKey())
	if fp.IsValid() {
		st.allowedFPs[fp.String()] = true
		if st.emitAgentMatchedForBaseFPWithPath(fp, "agent_matched", rawPath) {
			return nil
		}
	}
	st.addEagerWithDiskCertsForPath(signer, fp, "local_plain", rawPath)
	return nil
}

func (st *pubkeyPipelineState) handleEncryptedUnboundKey(rawPath string, srcPath pathalg.LocalSourcePath, pub ssh.PublicKey) error {
	if pub != nil {
		fp := FingerprintOfSSHKey(pub)
		if fp.IsValid() {
			st.allowedFPs[fp.String()] = true
			if st.emitAgentMatchedForBaseFPWithPath(fp, "agent_matched", rawPath) {
				return nil
			}
		}
	}
	if st.in.BatchMode || st.in.Interaction == nil || !ports.CanPromptSecret(st.in.Interaction) {
		st.emitDiag(2, "skipping unbound encrypted private key (BatchMode or non-interactive)")
		st.lastUnavailable = domi18n.WrapS(ports.ErrAuthFailed, ports.ErrSignerUnavailable, domi18n.KeyKeySignerPassphraseReq)
		return nil
	}
	if pub == nil {
		return st.addLegacyPEMStep(rawPath, srcPath)
	}
	return st.addLazyPassphraseStep(rawPath, srcPath, pub)
}

func (st *pubkeyPipelineState) addLazyPassphraseStep(rawPath string, srcPath pathalg.LocalSourcePath, pub ssh.PublicKey) error {
	fp := FingerprintOfSSHKey(pub)
	lazy, err := NewLazyPassphraseSigner(LazyPassphraseConfig{
		Ctx:              st.in.Ctx,
		PubKey:           pub,
		AdvertisedPubFP:  fp,
		KeyPath:          srcPath,
		DisplayPath:      rawPath,
		Subject:          st.in.Subject,
		ReadFS:           st.in.ReadFS,
		Interaction:      st.in.Interaction,
		PauseDeadline:    st.in.PauseDeadline,
		MaxAttempts:      DefaultLazyPassphraseRetries,
		OnDiag:           st.in.OnDiag,
		PassphraseStager: st.in.PassphraseStager,
	})
	if err != nil {
		return err
	}
	certs := st.matchingDiskCerts(fp)
	if len(certs) == 0 {
		st.appendLazyStep(lazy, lazy)
		return nil
	}
	attached := false
	for _, cert := range certs {
		if wrapped, wErr := ssh.NewCertSigner(cert, lazy); wErr == nil {
			st.appendLazyStep(lazy, wrapped)
			attached = true
		}
	}
	if !attached {
		st.appendLazyStep(lazy, lazy)
	}
	return nil
}

func (st *pubkeyPipelineState) appendLazyStep(lazy *LazyPassphraseSigner, offered ssh.Signer) {
	finalFP := FingerprintOfSSHKey(offered.PublicKey())
	if finalFP.IsValid() && st.emittedFPs[finalFP.String()] {
		return
	}
	if finalFP.IsValid() {
		st.emittedFPs[finalFP.String()] = true
	}
	st.flushEager()
	st.emitDiag(2, fmt.Sprintf("offering publickey %s (%s) source=lazy_passphrase", offered.PublicKey().Type(), finalFP))
	st.steps = append(st.steps, PubkeyStep{
		Method:  ssh.PublicKeys(offered),
		HardErr: lazy.HardErr,
	})
}

func (st *pubkeyPipelineState) addLegacyPEMStep(rawPath string, srcPath pathalg.LocalSourcePath) error {
	loader, err := NewLegacyPEMLoader(LegacyPEMConfig{
		Ctx:              st.in.Ctx,
		KeyPath:          srcPath,
		DisplayPath:      rawPath,
		Subject:          st.in.Subject,
		Certs:            st.certs,
		ReadFS:           st.in.ReadFS,
		Interaction:      st.in.Interaction,
		PauseDeadline:    st.in.PauseDeadline,
		MaxAttempts:      DefaultLazyPassphraseRetries,
		OnDiag:           st.in.OnDiag,
		PassphraseStager: st.in.PassphraseStager,
	})
	if err != nil {
		return err
	}
	st.flushEager()
	st.emitDiag(2, "deferring legacy encrypted PEM key to post-hostkey PublicKeysCallback")
	st.steps = append(st.steps, PubkeyStep{
		Method:  ssh.PublicKeysCallback(loader.LoadSigners),
		HardErr: loader.HardErr,
	})
	return nil
}

func (st *pubkeyPipelineState) addEagerSigner(s ssh.Signer, source string) {
	var zeroFP inventory.KeyFingerprint
	st.addEagerSignerForPath(s, source, "", zeroFP)
}

func (st *pubkeyPipelineState) addEagerSignerForPath(s ssh.Signer, source, keyPath string, baseFP inventory.KeyFingerprint) {
	if s == nil || s.PublicKey() == nil {
		return
	}
	fp := FingerprintOfSSHKey(s.PublicKey())
	if fp.IsValid() && st.emittedFPs[fp.String()] {
		return
	}
	if fp.IsValid() {
		st.emittedFPs[fp.String()] = true
	}
	if !baseFP.IsValid() {
		baseFP = fp
	}
	st.emitDiag(2, fmt.Sprintf("offering publickey %s (%s) source=%s", s.PublicKey().Type(), fp, source))
	st.eagerBuf = append(st.eagerBuf, wrapObservedSigner(s, keyPath, baseFP, st.in.KeyObserver))
}

func (st *pubkeyPipelineState) flushEager() {
	if len(st.eagerBuf) == 0 {
		return
	}
	batch := slices.Clone(st.eagerBuf)
	st.eagerBuf = st.eagerBuf[:0]
	st.steps = append(st.steps, PubkeyStep{Method: ssh.PublicKeys(batch...)})
}
