package i18n

import (
	"embed"
	"sync"
)

//go:embed locales.txt
var testEmbed embed.FS // want "禁止声明可变包级 var"

var testOnceCache = sync.OnceValue(func() int { return 1 }) // want "禁止声明可变包级 var"

func useTestEmbed() {
	_ = testEmbed
	_ = testOnceCache()
}
