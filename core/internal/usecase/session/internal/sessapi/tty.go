package sessapi

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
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
		return RequestTTYUnset, domi18n.WrapSentinel(sessplan.ErrInvalidRequestTTY, err)
	}
	return m, nil
}
