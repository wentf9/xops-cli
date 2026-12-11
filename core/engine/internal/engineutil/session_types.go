package engineutil

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
)

type RequestTTYMode = option.RequestTTYMode

const (
	RequestTTYUnset RequestTTYMode = option.RequestTTYUnset
	RequestTTYAuto  RequestTTYMode = option.RequestTTYAuto
	RequestTTYYes   RequestTTYMode = option.RequestTTYYes
	RequestTTYNo    RequestTTYMode = option.RequestTTYNo
	RequestTTYForce RequestTTYMode = option.RequestTTYForce
)

func ParseRequestTTYMode(raw string) (RequestTTYMode, error) {
	m, err := option.ParseRequestTTYMode(raw)
	if err != nil {
		return RequestTTYUnset, domi18n.WrapSentinel(ErrInvalidRequestTTY, err)
	}
	return m, nil
}

func RequestTTYToSession(m RequestTTYMode) (ucsess.RequestTTYMode, error) {
	if !m.IsZero() && !m.IsValid() {
		return ucsess.RequestTTYUnset, domi18n.EF(ErrInvalidRequestTTY, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "RequestTTYMode"), domi18n.Uint64("value", uint64(m)))
	}
	return m, nil
}

func RequestTTYFromSession(m ucsess.RequestTTYMode) RequestTTYMode {
	if m.IsValid() {
		return m
	}
	return RequestTTYUnset
}
