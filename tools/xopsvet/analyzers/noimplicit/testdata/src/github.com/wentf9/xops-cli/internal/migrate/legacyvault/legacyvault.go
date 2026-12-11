package legacyvault

//xops:buildvar
var illegalBuildVar = "no" // want "禁止声明可变包级 var"

// LayerMigrateVault 虽在明文白名单内，但严格排除 //nolint: 特权。
//
//nolint:errcheck // want "白名单包外禁止使用行内 //nolint"
func ReadLegacy() {
	_ = illegalBuildVar
}
