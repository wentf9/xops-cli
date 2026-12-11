package i18n

import (
	"embed"
	"sync"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const KeyRootErr domi18n.MessageID = "root.err"

func Sentinel(id domi18n.MessageID) error { return nil }

var ErrRoot = Sentinel(KeyRootErr)
var ErrRootInvalid = Sentinel(domi18n.MessageIDInvalid) // want "禁止声明可变包级 var"
var ErrRootWrongDomain = Sentinel(domi18n.KeyCoreErr)   // want "禁止声明可变包级 var"

//go:embed locales.txt
var localeFiles embed.FS // want "禁止声明可变包级 var"

//go:embed locales.txt
var ExportedEmbed embed.FS // want "禁止声明可变包级 var"

var loadEmbeddedEnglish = sync.OnceValue(func() map[string]string { return map[string]string{} }) // want "禁止声明可变包级 var"
var badOnceValues = sync.OnceValues(func() (int, error) { return 0, nil })                        // want "禁止声明可变包级 var"

func useVars() {
	_ = localeFiles
	_ = ExportedEmbed
	_ = loadEmbeddedEnglish()
	_, _ = badOnceValues()
}
