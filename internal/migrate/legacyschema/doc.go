// Package legacyschema 提供 XOps 旧基线（feat/openssh-compatibility）Schema v2 配置
// （xops_config.yaml）与旧版 Playbook YAML 的只读 DTO 解析器及旧版 Schema v1 拒载检测器。
//
// 架构边界与安全不变量（ADR-018，归属 LayerMigrate）：
//   - 100% 只读无写副作用：DetectLegacySchemaV1 仅经 ports.ScopedRootFS 执行文件名级 Lstat，
//     严禁打开旧文件、严禁写盘、严禁在旧目录产生 .lock 旁路锁文件；
//   - 严格拒载旧 Schema v1：缺失 schema_version、schema_version < 2、存在 secret.key 或
//     xops_passwords.json 均 fail-closed 返回 ErrLegacySchemaV1Unsupported，引导先经旧版升级；
//   - 零明文机密落地：严禁 Schema v2 配置中夹带历史明文字段（password/passphrase/su_pwd/
//     totp_secret/otp_secret/answer/secret/token/bearer_token），命中即刻失败关闭；
//   - 保真原始旧标识符与不兼容项：保留原始未规范化 ID、缺失 key_fingerprint 的 passphrase_ref、
//     无 login_password_ref 的 password 身份、6 态 sudo_mode、全部 57 项 ssh_options（含 5 项
//     canonicalize_*）、未知字段清单与未展开的 Playbook {{ ... }} 模板原文，供下游 transform
//     执行确定性重映射与 7 类残余不兼容项诊断。
package legacyschema
