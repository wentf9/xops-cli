package sim

import (
	"bytes"
	"context"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	SimInventoryStore     = simports.InventoryStore
	SimJournalStore       = simports.JournalStore
	SimFormatImporter     = simports.FormatImporter
	SimFileFormatImporter = simports.FileFormatImporter
	SimKeySigner          = simports.KeySigner
	SimHostTrust          = simports.HostTrust
)

func NewSimInventoryStore(initial inventory.Graph) (*SimInventoryStore, error) {
	return simports.NewInventoryStore(initial)
}

func NewSimJournalStore() *SimJournalStore { return simports.NewJournalStore() }

func NewSimFormatImporter(format string) *SimFormatImporter {
	return simports.NewFormatImporter(format)
}

func NewSimFileFormatImporter(format string) *SimFileFormatImporter {
	return simports.NewFileFormatImporter(format)
}

func NewSimFileFormatImporterWithFS(format string, readFS *SimOperatorReadFS) *SimFileFormatImporter {
	return simports.NewFileFormatImporterWithFS(format, readFS)
}

func NewSimKeySigner(keys ...ports.PublicKeyInfo) *SimKeySigner {
	return simports.NewKeySigner(keys...)
}

func NewSimHostTrust() *SimHostTrust { return simports.NewHostTrust() }

//xops:opaque
//xops:failclosed
type SimInteractionPort struct {
	simBase
	interactive, askpassAvailable bool
	confirmVerdict                security.Verdict
	textReply                     string
	secretReply                   []byte
	lastSecretAllowAskpass        bool
	lastConfirmAllowAskpass       bool
}

func NewSimInteractionPort(interactive bool) *SimInteractionPort {
	return &SimInteractionPort{
		simBase: newSimBase(nil), interactive: interactive,
		confirmVerdict: security.VerdictAllow, textReply: "sim-text",
	}
}

func (i *SimInteractionPort) SetInteractive(en bool) { i.withLock(func() { i.interactive = en }) }
func (i *SimInteractionPort) SetAskpassAvailable(en bool) {
	i.withLock(func() { i.askpassAvailable = en })
}
func (i *SimInteractionPort) SetReplies(text string, secretBytes []byte) {
	i.withLock(func() { i.textReply, i.secretReply = text, bytes.Clone(secretBytes) })
}

func (i *SimInteractionPort) LastSecretAllowAskpass() bool {
	return withLockRet(&i.simBase, false, func() bool { return i.lastSecretAllowAskpass })
}
func (i *SimInteractionPort) LastConfirmAllowAskpass() bool {
	return withLockRet(&i.simBase, false, func() bool { return i.lastConfirmAllowAskpass })
}

func (i *SimInteractionPort) CanInteract() bool {
	return withLockRet(&i.simBase, false, func() bool { return i.interactive })
}

func (i *SimInteractionPort) CanPromptSecret() bool {
	return withLockRet(&i.simBase, false, func() bool { return i.interactive || i.askpassAvailable })
}

func (i *SimInteractionPort) checkUI(ctx context.Context, hasFn bool, op string, valid, allowAskpass bool) error {
	if err := i.checkFn(ctx, hasFn, op, valid); err != nil {
		return err
	}
	canServe := withLockRet(&i.simBase, false, func() bool {
		return i.interactive || (allowAskpass && i.askpassAvailable)
	})
	if !canServe {
		return ports.ErrInteractionUnavailable
	}
	return nil
}
func (i *SimInteractionPort) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	if err := i.checkUI(ctx, true, "ui.confirm", req.IsValid(), req.AllowAskpass()); err != nil {
		return security.VerdictDeny, err
	}
	return withLockRet(&i.simBase, security.VerdictDeny, func() security.Verdict {
		i.lastConfirmAllowAskpass = req.AllowAskpass()
		return i.confirmVerdict.Normalize()
	}), nil
}
func (i *SimInteractionPort) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	if err := i.checkUI(ctx, true, "ui.text", req.IsValid(), false); err != nil {
		return "", err
	}
	reply := withLockRet(&i.simBase, "", func() string { return i.textReply })
	if reply == "" && !req.AllowEmpty() {
		return "", ports.ErrInteractionCanceled
	}
	return reply, nil
}

//xops:syncclosure
//xops:borrowed
func (i *SimInteractionPort) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if err := i.checkUI(ctx, fn != nil, "ui.secret", req.IsValid(), req.AllowAskpass()); err != nil {
		return err
	}
	raw := withLockRet(&i.simBase, nil, func() []byte {
		i.lastSecretAllowAskpass = req.AllowAskpass()
		return bytes.Clone(i.secretReply)
	})
	if len(raw) == 0 && !req.AllowEmpty() {
		return ports.ErrInteractionCanceled
	}
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}
