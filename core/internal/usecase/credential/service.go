package credential

import (
	"context"
	"encoding/hex"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/creddoctor"
	"github.com/wentf9/xops-cli/core/ports"
)

type VaultUnlockConfigSyncer interface {
	SyncVaultUnlockMode(ctx context.Context, storeName string, mode ports.VaultUnlockMode, keyFilePath string) error
}

type AuditReconcileFunc = func(ctx context.Context) (ports.CrashReconcileReport, error)

type ServiceConfig struct {
	Gate                      gate.Authorizer
	Vault                     ports.SecretVault
	VaultControl              ports.VaultControlPort
	VaultControlRouter        ports.VaultControlRouter
	RequireExplicitVaultStore bool
	VaultUnlockConfigSyncer   VaultUnlockConfigSyncer
	VaultDefaultStoreSyncer   VaultDefaultStoreSyncer
	DefaultVaultStore         string
	Store                     ports.InventoryStore
	Interaction               ports.InteractionPort
	Clock                     ports.Clock
	Entropy                   ports.Entropy
	PendingRefs               PendingSecretRefProvider
	KnownStores               []string
	ScopedFS                  ports.ScopedRootFS
	PermissionTightener       ports.PermissionTightener
	KeySigner                 ports.KeySignerPort
	AuditReconcile            AuditReconcileFunc
	HomeDir                   algebraic.Option[pathalg.LocalDir]
	ConfigFile                algebraic.Option[pathalg.LocalRootedDest]
	VaultDirs                 []VaultDirSpec
	RunDir                    algebraic.Option[pathalg.LocalDir]
	AdHocRules                inventory.AdHocRuleSet
}

//xops:opaque
//xops:failclosed
type Service struct {
	gate                      gate.Authorizer
	vault                     ports.SecretVault
	vaultControl              ports.VaultControlPort
	vaultControlRouter        ports.VaultControlRouter
	requireExplicitVaultStore bool
	configSyncer              VaultUnlockConfigSyncer
	defaultStoreSyncer        VaultDefaultStoreSyncer
	defaultVaultStore         string
	store                     ports.InventoryStore
	interaction               ports.InteractionPort
	clock                     ports.Clock
	entropy                   ports.Entropy
	pendingRefs               PendingSecretRefProvider
	knownStores               []string
	hasKnownStores            bool
	scopedFS                  ports.ScopedRootFS
	tightener                 ports.PermissionTightener
	keySigner                 ports.KeySignerPort
	auditReconcile            AuditReconcileFunc
	homeDir                   algebraic.Option[pathalg.LocalDir]
	configFile                algebraic.Option[pathalg.LocalRootedDest]
	vaultDirs                 []VaultDirSpec
	runDir                    algebraic.Option[pathalg.LocalDir]
	adHocRules                inventory.AdHocRuleSet
	valid                     bool
}

func NewService(cfg ServiceConfig) (*Service, error) {
	if err := validateServiceRequiredDeps(cfg); err != nil {
		return nil, err
	}
	knownStores, err := NormalizeKnownStores(cfg.KnownStores, ErrInvalidConfig)
	if err != nil {
		return nil, err
	}
	vaultDirs, err := creddoctor.ValidateDoctorFixPaths(cfg.HomeDir, cfg.ConfigFile, cfg.RunDir, cfg.VaultDirs, ErrInvalidConfig)
	if err != nil {
		return nil, err
	}
	tightener := cfg.PermissionTightener
	if tightener == nil && cfg.ScopedFS != nil {
		if pt, ok := cfg.ScopedFS.(ports.PermissionTightener); ok {
			tightener = pt
		}
	}
	rules := cfg.AdHocRules
	if !rules.IsValid() {
		rules = inventory.EmptyAdHocRuleSet()
	}
	return &Service{
		gate:                      cfg.Gate,
		vault:                     cfg.Vault,
		vaultControl:              cfg.VaultControl,
		vaultControlRouter:        cfg.VaultControlRouter,
		requireExplicitVaultStore: cfg.RequireExplicitVaultStore,
		configSyncer:              cfg.VaultUnlockConfigSyncer,
		defaultStoreSyncer:        cfg.VaultDefaultStoreSyncer,
		defaultVaultStore:         strings.TrimSpace(cfg.DefaultVaultStore),
		store:                     cfg.Store,
		interaction:               cfg.Interaction,
		clock:                     cfg.Clock,
		entropy:                   cfg.Entropy,
		pendingRefs:               cfg.PendingRefs,
		knownStores:               knownStores,
		hasKnownStores:            cfg.KnownStores != nil,
		scopedFS:                  cfg.ScopedFS,
		tightener:                 tightener,
		keySigner:                 cfg.KeySigner,
		auditReconcile:            cfg.AuditReconcile,
		homeDir:                   cfg.HomeDir,
		configFile:                cfg.ConfigFile,
		vaultDirs:                 vaultDirs,
		runDir:                    cfg.RunDir,
		adHocRules:                rules,
		valid:                     true,
	}, nil
}

func validateServiceRequiredDeps(cfg ServiceConfig) error {
	switch {
	case cfg.Gate == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Gate"))
	case cfg.Vault == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Vault"))
	case cfg.Clock == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Clock"))
	case cfg.Entropy == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Entropy"))
	default:
		return nil
	}
}

func (s *Service) DefaultVaultStore() string {
	if s == nil || !s.valid {
		return ""
	}
	return s.defaultVaultStore
}

type StatusRequest struct {
	Store           string
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type VaultControlRequest struct {
	Store           string
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type InteractiveVaultControlRequest struct {
	Store           string
	Prompt          ports.SecretPromptRequest
	ConfirmPrompt   algebraic.Option[ports.SecretPromptRequest]
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type WithSecretRequest struct {
	Ref             secret.Ref
	NodeID          string
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

func (s *Service) Status(ctx context.Context, req StatusRequest) (ports.VaultStatus, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return algebraic.Zero[ports.VaultStatus](), err
	}
	var params map[string]string
	summary := "inspect vault status"
	if resolvedStore != "" {
		params = map[string]string{"store": resolvedStore}
		summary = "inspect vault status " + resolvedStore
	}
	gateReq, err := buildInspectGateRequest("vault_status", "", params, req.Risk.OrElse(security.RiskSafe), summary, req.Approver, req.OperationStream)
	if err != nil {
		return algebraic.Zero[ports.VaultStatus](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var out ports.VaultStatus
	err = gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		st, stErr := ctrl.Status(authCtx)
		if stErr != nil {
			return stErr
		}
		out = st
		return nil
	})
	if err != nil {
		return algebraic.Zero[ports.VaultStatus](), err
	}
	return out, nil
}

func (s *Service) Init(
	ctx context.Context,
	req VaultControlRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return err
	}
	if !pass.IsValid() {
		return ErrInvalidSecretBox
	}
	return s.runVaultControlMutation(ctx, "vault_init", resolvedStore, req, func(authCtx context.Context) error {
		return ctrl.Init(authCtx, pass)
	})
}

func (s *Service) InitFromBytes(ctx context.Context, req VaultControlRequest, raw []byte) error {
	return secret.WithBytes(raw, func(box *secret.SecretBox) error {
		return s.Init(ctx, req, box)
	})
}

func (s *Service) InitWithKeyFile(ctx context.Context, req VaultControlRequest) error {
	return s.runKeyFileControl(ctx, "vault_init", req, true)
}

func (s *Service) InitInteractive(ctx context.Context, req InteractiveVaultControlRequest) error {
	return s.runInteractiveVaultControl(ctx, "vault_init", req, true)
}

func (s *Service) Unlock(
	ctx context.Context,
	req VaultControlRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return err
	}
	if !pass.IsValid() {
		return ErrInvalidSecretBox
	}
	return s.runVaultControlMutation(ctx, "vault_unlock", resolvedStore, req, func(authCtx context.Context) error {
		return ctrl.Unlock(authCtx, pass)
	})
}

func (s *Service) UnlockFromBytes(ctx context.Context, req VaultControlRequest, raw []byte) error {
	return secret.WithBytes(raw, func(box *secret.SecretBox) error {
		return s.Unlock(ctx, req, box)
	})
}

func (s *Service) UnlockWithKeyFile(ctx context.Context, req VaultControlRequest) error {
	return s.runKeyFileControl(ctx, "vault_unlock", req, false)
}

func (s *Service) UnlockInteractive(ctx context.Context, req InteractiveVaultControlRequest) error {
	return s.runInteractiveVaultControl(ctx, "vault_unlock", req, false)
}

func (s *Service) Lock(ctx context.Context, req VaultControlRequest) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return err
	}
	return s.runVaultControlMutation(ctx, "vault_lock", resolvedStore, req, func(authCtx context.Context) error {
		return ctrl.Lock(authCtx)
	})
}

//xops:syncclosure
//xops:borrowed
func (s *Service) WithSecret(ctx context.Context, req WithSecretRequest, fn func(box *secret.SecretBox) error) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return err
	}
	if fn == nil {
		return ErrNilCallback
	}
	if !req.Ref.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Ref"))
	}
	summary := req.ScopeSummary
	if summary == "" {
		summary = "with secret " + req.Ref.String()
	}
	gateReq, err := buildInspectGateRequest(
		"vault_with_secret",
		req.NodeID,
		map[string]string{"secret_ref": req.Ref.String()},
		security.EnforceMinRisk(security.RiskModerate, req.Risk),
		summary,
		req.Approver,
		req.OperationStream,
	)
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		return s.vault.WithSecret(authCtx, req.Ref, func(box *secret.SecretBox) error {
			return fn(box)
		})
	})
}

//xops:syncclosure
//xops:borrowed
func (s *Service) WithPromptedSecret(ctx context.Context, prompt ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if err := s.validateInteractionCall(ctx, prompt); err != nil {
		return err
	}
	if fn == nil {
		return ErrNilCallback
	}
	gateReq, err := buildInspectGateRequest(
		"vault_prompt_secret",
		"",
		nil,
		security.RiskSafe,
		"prompt interactive secret",
		nil,
		nil,
	)
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		return s.interaction.PromptSecret(authCtx, prompt, func(box *secret.SecretBox) error {
			return fn(box)
		})
	})
}

func (s *Service) allocateRandomRef(storeID string) (secret.Ref, error) {
	var raw [randomSecretItemBytes]byte
	if _, err := io.ReadFull(s.entropy, raw[:]); err != nil {
		return algebraic.Zero[secret.Ref](), domi18n.WrapS(ports.ErrEntropyShortRead, err, domi18n.KeyUCCredGenItemFailed)
	}
	return secret.NewRef(storeID, "sec-"+hex.EncodeToString(raw[:]))
}

func (s *Service) collectPendingRefs(extra []inventory.PendingSecretRef) ([]inventory.PendingSecretRef, error) {
	var live []inventory.PendingSecretRef
	if s.pendingRefs != nil {
		live = s.pendingRefs.ActivePendingSecretRefs()
	}
	out := make([]inventory.PendingSecretRef, 0, len(live)+len(extra))
	for _, group := range [2][]inventory.PendingSecretRef{live, extra} {
		for _, p := range group {
			if !p.Ref.IsValid() {
				return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PendingSecretRef"))
			}
			out = append(out, p)
		}
	}
	return out, nil
}
