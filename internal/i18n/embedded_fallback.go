package i18n

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n/internal/compiledcatalog"
)

func rootFallback(id domi18n.MessageID) string {
	if id == domi18n.MessageIDInvalid {
		return ""
	}
	other, _, ok := compiledcatalog.LookupRootEn(string(id))
	if !ok {
		return ""
	}
	return other
}

func fallbackForID(id domi18n.MessageID) string {
	if text := rootFallback(id); text != "" {
		return text
	}
	return domi18n.CanonicalFallback(id)
}

func RootKeys() []domi18n.MessageID {
	raw := compiledcatalog.RootKeys()
	out := make([]domi18n.MessageID, len(raw))
	for i, k := range raw {
		out[i] = domi18n.MessageID(k)
	}
	return out
}
