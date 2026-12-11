package dial

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	hopStagerKeyBytes   = 32
	hopStagerNonceBytes = 12
	hopStagerAADDomain  = "xops.dial.hop_stager.v1"
)

type stagedSecretEntry struct {
	kind       ports.VerifiedAuthKind
	keyPath    string
	keyFP      inventory.KeyFingerprint
	nonce      [hopStagerNonceBytes]byte
	aad        []byte
	ciphertext []byte
}

type hopSecretStager struct {
	mu             sync.Mutex
	entropy        io.Reader
	key            [hopStagerKeyBytes]byte
	keyReady       bool
	wiped          bool
	activeStep     int
	hasActiveStep  bool
	prevPartials   int
	succeededSteps []int
	entries        map[int]*stagedSecretEntry
	kiDisqualified map[int]bool
}

var (
	_ keysigner.PassphraseStager    = (*hopSecretStager)(nil)
	_ keysigner.VerifiedKeyObserver = (*hopSecretStager)(nil)
)

func newHopSecretStager(hook ports.VerifiedConnectionHook, entropy io.Reader) *hopSecretStager {
	if hook == nil {
		return nil
	}
	if entropy == nil {
		entropy = rand.Reader
	}
	st := &hopSecretStager{
		entropy:        entropy,
		entries:        make(map[int]*stagedSecretEntry),
		kiDisqualified: make(map[int]bool),
	}
	if _, err := io.ReadFull(entropy, st.key[:]); err == nil && st.key != ([hopStagerKeyBytes]byte{}) {
		st.keyReady = true
	} else {
		clear(st.key[:])
	}
	return st
}

func (s *hopSecretStager) Wipe() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wiped = true
	s.keyReady = false
	clear(s.key[:])
	for _, entry := range s.entries {
		wipeStagedEntry(entry)
	}
	clear(s.entries)
	s.entries = nil
	clear(s.kiDisqualified)
	s.kiDisqualified = nil
	s.succeededSteps = nil
}

func wipeStagedEntry(e *stagedSecretEntry) {
	if e == nil {
		return
	}
	clear(e.ciphertext)
	clear(e.nonce[:])
	clear(e.aad)
	e.ciphertext = nil
	e.aad = nil
}

// onAuthStepDispatch 依据 PartialSuccessMethods 增长判定前一步部分认证成功；未增长即视为被拒并清零其密文。
func (s *hopSecretStager) onAuthStepDispatch(stepID, partialCount int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wiped {
		return
	}
	if s.hasActiveStep {
		if partialCount > s.prevPartials {
			s.succeededSteps = append(s.succeededSteps, s.activeStep)
		} else {
			wipeStagedEntry(s.entries[s.activeStep])
			delete(s.entries, s.activeStep)
		}
	}
	s.prevPartials = partialCount
	s.activeStep = stepID
	s.hasActiveStep = true
}

func (s *hopSecretStager) stagePassword(
	//xops:borrowed
	box *secret.SecretBox,
) {
	var zeroFP inventory.KeyFingerprint
	s.stageCurrent(ports.VerifiedAuthPassword, "", zeroFP, box)
}

func (s *hopSecretStager) stageKIPassword(
	//xops:borrowed
	box *secret.SecretBox,
) {
	var zeroFP inventory.KeyFingerprint
	s.stageCurrent(ports.VerifiedAuthKeyboardInteractive, "", zeroFP, box)
}

//xops:syncclosure
//xops:borrowed
func (s *hopSecretStager) StagePassphrase(
	keyPath string,
	fp inventory.KeyFingerprint,
	//xops:borrowed
	passBox *secret.SecretBox,
) {
	if !fp.IsValid() {
		return
	}
	s.stageCurrent(ports.VerifiedAuthKeyPassphrase, keyPath, fp, passBox)
}

func (s *hopSecretStager) RecordSignedKeyPath(keyPath string, fp inventory.KeyFingerprint) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wiped || !s.hasActiveStep {
		return
	}
	if cur := s.entries[s.activeStep]; cur != nil && cur.kind.HasSecret() {
		return
	}
	if keyPath == "" && !fp.IsValid() {
		delete(s.entries, s.activeStep)
		return
	}
	s.entries[s.activeStep] = &stagedSecretEntry{
		kind:    ports.VerifiedAuthNone,
		keyPath: keyPath,
		keyFP:   fp,
	}
}

func (s *hopSecretStager) disqualifyCurrentKI() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wiped || !s.hasActiveStep {
		return
	}
	s.kiDisqualified[s.activeStep] = true
	wipeStagedEntry(s.entries[s.activeStep])
	delete(s.entries, s.activeStep)
}

func (s *hopSecretStager) stageCurrent(
	kind ports.VerifiedAuthKind,
	keyPath string,
	fp inventory.KeyFingerprint,
	//xops:borrowed
	box *secret.SecretBox,
) {
	if s == nil || box == nil || !box.IsValid() || box.Len() == 0 {
		return
	}
	stepID, keyCopy, ent, ok := s.snapshotStageContext()
	defer clear(keyCopy[:])
	if !ok {
		return
	}
	var nonce [hopStagerNonceBytes]byte
	if _, err := io.ReadFull(ent, nonce[:]); err != nil {
		return
	}
	block, err := aes.NewCipher(keyCopy[:])
	if err != nil {
		return
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return
	}
	aad := buildStageAAD(stepID, kind, keyPath, fp)
	var ct []byte
	if err := box.Use(func(plain []byte) error {
		ct = gcm.Seal(nil, nonce[:], plain, aad)
		return nil
	}); err != nil {
		clear(ct)
		return
	}
	s.storeEntry(stepID, &stagedSecretEntry{
		kind:       kind,
		keyPath:    keyPath,
		keyFP:      fp,
		nonce:      nonce,
		aad:        aad,
		ciphertext: ct,
	})
}

func (s *hopSecretStager) snapshotStageContext() (int, [hopStagerKeyBytes]byte, io.Reader, bool) {
	var keyCopy [hopStagerKeyBytes]byte
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wiped || !s.keyReady || !s.hasActiveStep || s.kiDisqualified[s.activeStep] {
		return 0, keyCopy, nil, false
	}
	copy(keyCopy[:], s.key[:])
	return s.activeStep, keyCopy, s.entropy, true
}

func (s *hopSecretStager) storeEntry(stepID int, entry *stagedSecretEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wiped || !s.keyReady || s.kiDisqualified[stepID] {
		wipeStagedEntry(entry)
		return
	}
	wipeStagedEntry(s.entries[stepID])
	s.entries[stepID] = entry
}

func (s *hopSecretStager) notifyVerified(
	ctx context.Context,
	hop plan.HopSpec,
	hostKeyVerified bool,
	hook ports.VerifiedConnectionHook,
	diagSink ports.DiagnosticSink,
) {
	if s == nil || hook == nil {
		return
	}
	entry, keyCopy, hasSecret := s.takeWinningEntry()
	defer clear(keyCopy[:])
	defer wipeStagedEntry(entry)

	meta := buildVerifiedMeta(hop, entry, hostKeyVerified)
	if !hasSecret {
		if err := hook.OnVerifiedConnection(ctx, meta, nil); err != nil {
			emitDiag(ctx, diagSink, 1, "sshnet.dial", hop.Endpoint().String(), "verified connection hook returned non-fatal error")
		}
		return
	}
	unsealAndNotify(ctx, hop.Endpoint().String(), meta, keyCopy[:], entry, hook, diagSink)
}

func (s *hopSecretStager) takeWinningEntry() (*stagedSecretEntry, [hopStagerKeyBytes]byte, bool) {
	var keyCopy [hopStagerKeyBytes]byte
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wiped {
		return nil, keyCopy, false
	}
	if s.hasActiveStep {
		s.succeededSteps = append(s.succeededSteps, s.activeStep)
		s.hasActiveStep = false
	}
	winner, winnerID, ok := s.selectWinningEntryLocked()
	if !ok {
		return nil, keyCopy, false
	}
	delete(s.entries, winnerID)
	if !winner.kind.HasSecret() || len(winner.ciphertext) == 0 {
		return winner, keyCopy, false
	}
	if !s.keyReady {
		wipeStagedEntry(winner)
		return nil, keyCopy, false
	}
	copy(keyCopy[:], s.key[:])
	return winner, keyCopy, true
}

func (s *hopSecretStager) selectWinningEntryLocked() (*stagedSecretEntry, int, bool) {
	var (
		fallback   *stagedSecretEntry
		fallbackID int
		hasFall    bool
	)
	for i := len(s.succeededSteps) - 1; i >= 0; i-- {
		stepID := s.succeededSteps[i]
		e := s.entries[stepID]
		if e == nil {
			continue
		}
		if e.kind.HasSecret() && len(e.ciphertext) > 0 {
			return e, stepID, true
		}
		if !hasFall {
			fallback, fallbackID, hasFall = e, stepID, true
		}
	}
	return fallback, fallbackID, hasFall
}

func buildVerifiedMeta(hop plan.HopSpec, entry *stagedSecretEntry, hostKeyVerified bool) ports.VerifiedConnectionMeta {
	meta := ports.VerifiedConnectionMeta{
		NodeID:          hop.NodeID(),
		Endpoint:        hop.Endpoint(),
		User:            hop.Username(),
		AuthKind:        ports.VerifiedAuthNone,
		IsAdHoc:         hop.Origin() == option.OriginAdHoc,
		HasSavedNode:    hop.Origin() == option.OriginManaged,
		HostKeyVerified: hostKeyVerified,
		BatchMode:       hop.Transport().BatchMode(),
	}
	if entry != nil {
		meta.AuthKind = entry.kind
		meta.KeyPath = entry.keyPath
		meta.KeyFingerprint = entry.keyFP
	}
	return meta
}

func unsealAndNotify(
	ctx context.Context,
	hostLabel string,
	meta ports.VerifiedConnectionMeta,
	key []byte,
	entry *stagedSecretEntry,
	hook ports.VerifiedConnectionHook,
	diagSink ports.DiagnosticSink,
) {
	block, err := aes.NewCipher(key)
	if err != nil {
		emitDiag(ctx, diagSink, 1, "sshnet.dial", hostLabel, "failed to initialize ephemeral cipher for verified hook")
		return
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		emitDiag(ctx, diagSink, 1, "sshnet.dial", hostLabel, "failed to initialize ephemeral AEAD for verified hook")
		return
	}
	raw, err := gcm.Open(nil, entry.nonce[:], entry.ciphertext, entry.aad)
	if err != nil {
		emitDiag(ctx, diagSink, 1, "sshnet.dial", hostLabel, "failed to unseal staged credential for verified hook")
		return
	}
	defer clear(raw)
	if err := secret.WithBytes(raw, func(verifiedBox *secret.SecretBox) error {
		return hook.OnVerifiedConnection(ctx, meta, verifiedBox)
	}); err != nil {
		emitDiag(ctx, diagSink, 1, "sshnet.dial", hostLabel, "verified connection hook returned non-fatal error")
	}
}

func buildStageAAD(stepID int, kind ports.VerifiedAuthKind, keyPath string, fp inventory.KeyFingerprint) []byte {
	fpStr := ""
	if fp.IsValid() {
		fpStr = fp.String()
	}
	aad := make([]byte, 0, len(hopStagerAADDomain)+len(keyPath)+len(fpStr)+24)
	aad = append(aad, hopStagerAADDomain...)
	aad = binary.AppendVarint(aad, int64(stepID))
	aad = append(aad, byte(kind))
	aad = appendLenPrefixed(aad, keyPath)
	aad = appendLenPrefixed(aad, fpStr)
	return aad
}

func appendLenPrefixed(dst []byte, s string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func isStaticKIPasswordPrompt(instruction, prompt string) bool {
	promptLow := strings.ToLower(strings.TrimSpace(prompt))
	if !strings.Contains(promptLow, "password") && !strings.Contains(promptLow, "passwd") {
		return false
	}
	combined := strings.ToLower(strings.TrimSpace(instruction)) + " " + promptLow
	if containsDisallowedKIPhrase(combined) {
		return false
	}
	tokens := strings.FieldsFunc(combined, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	return !slices.ContainsFunc(tokens, isDisallowedKIToken)
}

func containsDisallowedKIPhrase(combined string) bool {
	return slices.ContainsFunc([]string{
		"one-time", "one time", "two-factor", "two factor", "2-factor",
		"second factor", "new password", "current password", "old password", "s/key",
	}, func(phrase string) bool {
		return strings.Contains(combined, phrase)
	})
}

func isDisallowedKIToken(tok string) bool {
	switch tok {
	case "otp", "totp", "hotp", "oath", "onetime", "2fa", "mfa",
		"verification", "verify", "passcode", "code", "token", "authenticator",
		"duo", "yubikey", "fido", "u2f", "sms", "push", "pin", "securid", "skey",
		"challenge", "response", "dynamic", "temporary", "hardware",
		"retype", "confirm", "expired":
		return true
	default:
		return false
	}
}
