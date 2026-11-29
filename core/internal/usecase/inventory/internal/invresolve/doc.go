// Package invresolve 为 core/internal/usecase/inventory 提供无环纯计算内部叶包：
//   - 规范化哨兵错误与结构化引用保护错误（AssetReferencedError / SecretReferencedError）；
//   - OpenSSH / 托管资产解析索引、Tier1/Tier4 候选端点、来源与跳板前缀构造；
//   - 单跳零明文封闭 AuthMethod 编译与 % / ${ENV} 单遍路径模板展开；
//   - 跨命名空间可达 OpenSSH 闭包过滤、资产切片增删改、凭据引用提取与导入 DAG 对账。
//
// 本包严禁反向导入父包 core/internal/usecase/inventory，亦不持有门控、存储或并发状态。
package invresolve
