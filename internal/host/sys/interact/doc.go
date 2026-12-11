// Package interact 提供本机终端与 SSH_ASKPASS 的交互确认、高风险审批与无回显机密采集适配器。
package interact

const (
	maxPromptLineBytes    = 4096
	maxInteractTitleBytes = 128
	maxInteractBodyBytes  = 512
)
