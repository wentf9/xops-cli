package sys

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

func DetectLocale(env ports.EnvPort) domi18n.Locale {
	return detectLocaleWithOS(env, detectOSLocaleTag)
}

func detectLocaleWithOS(env ports.EnvPort, osTag func() string) domi18n.Locale {
	if env == nil {
		return domi18n.LocaleEn
	}
	xopsLang := lookupEnvValue(env, "XOPS_LANG")
	lcAll := lookupEnvValue(env, "LC_ALL")
	lcMessages := lookupEnvValue(env, "LC_MESSAGES")
	lang := lookupEnvValue(env, "LANG")

	var hostTag string
	if osTag != nil && allBlankStrings(xopsLang, lcAll, lcMessages, lang) {
		hostTag = osTag()
	}
	return domi18n.ResolveLocale(xopsLang, lcAll, lcMessages, lang, hostTag)
}

func lookupEnvValue(env ports.EnvPort, key string) string {
	val, ok := env.LookupEnv(key)
	if !ok {
		return ""
	}
	return val
}

func allBlankStrings(vals ...string) bool {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return false
		}
	}
	return true
}
