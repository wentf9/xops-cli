package cmdops

import (
	"go.yaml.in/yaml/v3" // want "archbound: 当前架构层禁止导入外部第三方包"
)

func BadYAML() yaml.Node { return yaml.Node{} }
