package i18n

import (
	"errors"

	"github.com/wentf9/xops-cli/core/domain/i18n/internal/corecatalog"
)

const (
	KeyCommonNilContext      MessageID = "common.nil_context"
	KeyCommonNotInitialized  MessageID = "common.not_initialized"
	KeyCommonInvalidArgument MessageID = "common.invalid_argument"
	KeyCommonLimitExceeded   MessageID = "common.limit_exceeded"
	KeyCommonNilCallback     MessageID = "common.nil_callback"
	KeyCommonNotFound        MessageID = "common.not_found"
	KeyCommonAlreadyExists   MessageID = "common.already_exists"
	KeyCommonCanceled        MessageID = "common.canceled"
	KeyCommonTimeout         MessageID = "common.timeout"
	KeyCommonPermissionDeny  MessageID = "common.permission_denied"
	KeyCommonInternalError   MessageID = "common.internal_error"
	KeyCommonErrorJoin       MessageID = "common.error_join"

	KeyCommonFieldRequired      MessageID = "common.field_required"
	KeyCommonFieldInvalid       MessageID = "common.field_invalid"
	KeyCommonFieldValueInvalid  MessageID = "common.field_value_invalid"
	KeyCommonFieldEmpty         MessageID = "common.field_empty"
	KeyCommonFieldPositive      MessageID = "common.field_positive"
	KeyCommonFieldNegative      MessageID = "common.field_negative"
	KeyCommonFieldRange         MessageID = "common.field_range"
	KeyCommonFieldMaxExceeded   MessageID = "common.field_max_exceeded"
	KeyCommonFieldNil           MessageID = "common.field_nil"
	KeyCommonIndexInvalid       MessageID = "common.index_invalid"
	KeyCommonIndexValueInvalid  MessageID = "common.index_value_invalid"
	KeyCommonDuplicateItem      MessageID = "common.duplicate_item"
	KeyCommonMismatch           MessageID = "common.mismatch"
	KeyCommonStateForbidden     MessageID = "common.state_forbidden"
	KeyCommonUnknownValue       MessageID = "common.unknown_value"
	KeyCommonValueInvalid       MessageID = "common.value_invalid"
	KeyCommonOpFailed           MessageID = "common.op_failed"
	KeyCommonOpTargetFailed     MessageID = "common.op_target_failed"
	KeyCommonPathForbidden      MessageID = "common.path_forbidden"
	KeyCommonNotSupported       MessageID = "common.not_supported"
	KeyCommonMissingDep         MessageID = "common.missing_dep"
	KeyCommonComponentClosed    MessageID = "common.component_closed"
	KeyCommonCountLimit         MessageID = "common.count_limit"
	KeyCommonSizeLimit          MessageID = "common.size_limit"
	KeyCommonJSONNullForbidden  MessageID = "common.json_null_forbidden"
	KeyCommonJSONMissingField   MessageID = "common.json_missing_field"
	KeyCommonJSONVariantInvalid MessageID = "common.json_variant_invalid"
	KeyCommonMutuallyExclusive  MessageID = "common.mutually_exclusive"
	KeyCommonOneOfRequired      MessageID = "common.one_of_required"
	KeyCommonInvalidTextChars   MessageID = "common.invalid_text_chars"
	KeyCommonInvalidUTF8        MessageID = "common.invalid_utf8"
	KeyCommonBase64DecodeFailed MessageID = "common.base64_decode_failed"
	KeyCommonZeroEntropy        MessageID = "common.zero_entropy"
	KeyCommonPermInvalid        MessageID = "common.perm_invalid"
	KeyCommonEitherMissingDep   MessageID = "common.either_missing_dep"
	KeyCommonUnsupportedVariant MessageID = "common.unsupported_variant"
	KeyCommonIDGenFailed        MessageID = "common.id_gen_failed"
	KeyCommonPathTemplateFailed MessageID = "common.path_template_failed"
	keyCommonDetail             MessageID = "common.detail"
)

var (
	ErrInvalidLocale   = errors.New("i18n: invalid locale")
	ErrInvalidParam    = errors.New("i18n: invalid message parameter")
	ErrInvalidMessage  = errors.New("i18n: invalid message")
	ErrInvalidTemplate = errors.New("i18n: invalid message template")
	ErrNilReceiver     = errors.New("i18n: unmarshal target receiver must not be nil")
)

func CanonicalFallback(id MessageID) string {
	return corecatalog.Lookup(string(id))
}

func CoreKeys() []MessageID {
	raw := corecatalog.AllKeys()
	out := make([]MessageID, len(raw))
	for i, k := range raw {
		out[i] = MessageID(k)
	}
	return out
}
