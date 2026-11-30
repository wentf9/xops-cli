// Package creddoctor 提供供 core/internal/usecase/credential 内部复用的只读凭据诊断原语：
// 诊断严重级别 DoctorSeverity、双轨诊断发现 DoctorFinding、共享 Vault 状态与凭据探活检查规格/结果，
// 以及单库/多库 VaultControl 状态巡检、权威存储白名单核验与 SecretVault.WithSecret 零明文探活算法。
// 父包 credential 以类型别名与薄转发函数对外暴露全部符号，保持 credential 公开 API 100% 不变；
// 本包零状态、零副作用（仅调用端口只读方法），严禁触碰任何明文。
package creddoctor
