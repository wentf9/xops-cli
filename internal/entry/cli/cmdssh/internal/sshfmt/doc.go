// Package sshfmt 为 cmdssh 提供无环、纯展示层的输出渲染、流式分块消费与生命周期错误回报辅助。
//
// 职责边界：
//   - 仅承担活跃会话/转发公告、ControlMaster 控制回执渲染、单机/批量命令结果与流式输出渲染、
//     以及清理/后置错误输出等纯格式化展示职责，零业务编排逻辑、零状态持有；
//   - 作为 internal/entry/cli/cmdssh 的无环叶包，严禁反向导入 cmdssh，亦不引入外部第三方依赖或 OS 底层原语；
//   - 为后续 OpenSSH 兼容输出（-G 策略展开渲染、-v 诊断写入、conninfo/channels 视图与本地化 ~? 帮助）预留内聚落位。
package sshfmt
