// Package credential 实现凭据库生命周期管理、引用安全回收与 Vault 密钥轮换用例服务。
package credential

import (
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
)

const (
	toolCredential        = "credential"
	randomSecretItemBytes = 16
	cleanupEffectTimeout  = 5 * time.Second
)

var (
	ErrNilContext                  = domi18n.Sentinel(domi18n.KeyUCCredNilContext)
	ErrNilCallback                 = domi18n.Sentinel(domi18n.KeyUCCredNilCallback)
	ErrInvalidConfig               = domi18n.Sentinel(domi18n.KeyUCCredInvalidConfig)
	ErrServiceNotInitialized       = domi18n.Sentinel(domi18n.KeyUCCredNotInitialized)
	ErrInvalidRequest              = credutil.ErrInvalidRequest
	ErrInvalidSecretBox            = domi18n.Sentinel(domi18n.KeyUCCredInvalidSecretBox)
	ErrVaultControlUnavailable     = domi18n.Sentinel(domi18n.KeyUCCredVaultCtrlUnavail)
	ErrStoreUnavailable            = domi18n.Sentinel(domi18n.KeyUCCredStoreUnavail)
	ErrInteractionUnavailable      = domi18n.Sentinel(domi18n.KeyUCCredInteractUnavail)
	ErrPassphraseConfirmMismatch   = domi18n.Sentinel(domi18n.KeyUCCredPassphraseDiff)
	ErrSecretStillReferenced       = domi18n.Sentinel(domi18n.KeyUCCredSecretReferenced)
	ErrSagaRolledBack              = domi18n.Sentinel(domi18n.KeyUCCredSagaRolledBack)
	ErrUncertainDurability         = domi18n.Sentinel(domi18n.KeyUCCredUncertainDurable)
	ErrSagaUncertain               = domi18n.Sentinel(domi18n.KeyUCCredSagaUncertain)
	ErrVaultMaintenanceUnavailable = domi18n.Sentinel(domi18n.KeyUCCredVaultMaintUnavail)
	ErrVaultConfigSyncFailed       = domi18n.Sentinel(domi18n.KeyUCCredVaultConfigSyncFailed)
	ErrDoctorFixUnavailable        = domi18n.Sentinel(domi18n.KeyUCCredDoctorFixUnavail)
)

type PendingSecretRefProvider interface {
	ActivePendingSecretRefs() []inventory.PendingSecretRef
}

type SecretReferencedError = opstream.SecretReferencedError

func newSecretReferencedError(ref secret.Ref, refs []inventory.SecretReference) *SecretReferencedError {
	return opstream.NewSecretReferencedErrorForRef(ErrSecretStillReferenced, ref, refs)
}
