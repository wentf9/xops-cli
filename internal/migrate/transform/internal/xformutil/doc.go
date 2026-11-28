// Package xformutil 为 internal/migrate/transform 提供无状态纯函数辅助原语：
// 涵盖确定性 ASCII 标识符规范化与冲突消歧、ProxyJump 跳板链主机重写、
// 旧 Playbook 静态模板扫描与安全变量展开，以及 XOps v2 Playbook YAML 编码模型。
//
// 本包归属 LayerMigrate，严守零副作用、零明文机密消费、零告警抑制指令与零 path/filepath 约束。
package xformutil
