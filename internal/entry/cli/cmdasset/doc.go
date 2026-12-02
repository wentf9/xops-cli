// Package cmdasset 实现 XOps v2 的资产目录、凭据库管理与统一配置导入命令族
// （`hosts` / `inventory` / `creds` / `vault` / `config import`）。
//
// 核心架构与安全不变量：
//   - 100% 零 v1 迁移/兼容代码：配置导入严格经 core/engine 的统一 FormatImporter / ImportBundle 扩展入口调度；
//   - 零明文口令入参：凭据库 init/unlock 与加密私钥 enroll-key 均通过 core/engine 的交互式
//     InteractionPort.PromptSecret 借用闭包执行，绝不在命令行参数或 JSON 输出中暴露任何明文；
//   - 删除资产或凭据遇反向引用 / 5 位置凭据引用拒绝时，经 engine.ExtractReferenceConflict 结构化呈现冲突详情；
//   - 共享的无状态参数解析、领域值构造与结果格式化辅助下沉至无环内部子包 internal/assetfmt，
//     先解析目标再构造实体辅助下沉至 internal/assetresolve，
//     资产身份/认证/节点草稿与复用模板参数构造下沉至 internal/assetprof；
//   - 全包 0 init()、0 可变包级 var、0 裸 go、0 os.Exit、0 internal/host/** 或 core/osfs 导入、0 //nolint:。
package cmdasset
