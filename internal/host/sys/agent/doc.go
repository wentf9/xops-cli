// Package agent 实现跨平台本机 SSH Agent 出站适配器（ports.SSHAgentPort）。
package agent

const (
	envSSHAuthSock       = "SSH_AUTH_SOCK"
	agentKeywordDefault  = "default"
	agentKeywordNone     = "none"
	maxAgentCommentBytes = 256
)
