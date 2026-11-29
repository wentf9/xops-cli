// Package invresolve 为 core/internal/usecase/inventory 提供无环内部叶包：
//   - 规范化哨兵错误与结构化引用保护错误（AssetReferencedError / SecretReferencedError）；
//   - OpenSSH / 托管资产解析索引、Tier1/Tier4 候选端点、来源与跳板前缀构造；
//   - ADR-019 E1 两轮 DNS 规范化（5s 跨跳共享预算、8 跳 CNAME 防环与冻结端点组装）及无锁 C3 诊断发射；
//   - 单跳零明文封闭 AuthMethod 编译（含 B1 IdentitiesOnly 过滤 Agent）与 % / ${ENV} 单遍路径模板展开；
//   - 跨命名空间可达 OpenSSH 闭包过滤、资产切片增删改、凭据引用提取与导入 DAG 对账。
//
// 本包严禁反向导入父包 core/internal/usecase/inventory，亦不持有门控或持久化存储状态。
package invresolve
