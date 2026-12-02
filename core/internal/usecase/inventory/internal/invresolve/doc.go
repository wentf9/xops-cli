// Package invresolve 为 core/internal/usecase/inventory 提供无环内部叶包：
//   - 规范化哨兵错误与结构化引用保护错误（AssetReferencedError / SecretReferencedError / AmbiguousTargetError）；
//   - 托管资产解析索引（含 Profiles / DefaultIdentity 组合水化）、AdHocRules -> Profile 匹配与 INV-E2 凭据作用域校验；
//   - 共享只读 DNS 探测预算（DNSBudget）与无锁脱敏诊断发射（EmitDiag）；
//   - 单跳零明文封闭 AuthMethod 编译（含 B1 IdentitiesOnly 过滤 Agent）与 % / ${ENV} 单遍路径模板展开；
//   - 资产切片增删改、6 位置凭据引用提取、MCP 沙箱只读流导入器剥离包装及 Bundle/Remember/Challenge 辅助。
//
// 本包严禁反向导入父包 core/internal/usecase/inventory，亦不持有门控或持久化存储状态。
package invresolve
