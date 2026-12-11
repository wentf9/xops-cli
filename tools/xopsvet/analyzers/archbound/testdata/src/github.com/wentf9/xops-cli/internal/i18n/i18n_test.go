package i18n

import (
	"embed" // want "internal/i18n 禁止导入非纯内存/非白名单标准库"

	"go.yaml.in/yaml/v3"
)

func touchYAMLTest() {
	var _ embed.FS
	var _ yaml.Node
}
