// Package assetresolve 为 cmdasset 与 assetfmt 提供无环、无状态的“先解析目标再构造实体”别名归一、
// 共享实体防污染校验与探测内联覆盖检测辅助。
//
// 核心架构边界（LayerEntry）：
//   - 仅依赖标准库、core/domain/**、core/engine、internal/entry/cli/clikit 与 internal/i18n；
//   - 严禁导入 internal/host/**、core/osfs、core/ports 或回指 cmdasset / assetfmt；
//   - 全包零 init()、零可变包级 var、零裸 go、零 os.Exit、零 //nolint:。
package assetresolve
