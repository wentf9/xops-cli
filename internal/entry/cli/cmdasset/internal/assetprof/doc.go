// Package assetprof 为 cmdasset 提供无环、无状态的资产身份认证、节点内联建档与模板参数解析、
// 校验及领域草稿构造辅助（ADR-021 Phase 0 容量预拆叶包，并为 Phase 4 的 hosts profiles CRUD、
// hosts set-default-identity 与 hosts quick-add 提供独立承接边界）。
//
// 核心架构与安全边界（LayerEntry）：
//   - 仅依赖纯内存标准库、core/domain/**、core/engine、internal/entry/cli/{cliflag,clikit,clispec}、
//     internal/entry/cli/cmdasset/internal/{assetfmt,assetresolve} 与 internal/i18n；
//   - 严禁导入 go.yaml.in/yaml/v3、internal/host/**、core/osfs、core/ports 或回指 cmdasset；
//   - 全包零 init()、零可变包级 var、零裸 go、零 os.Exit、零 //nolint:。
package assetprof
