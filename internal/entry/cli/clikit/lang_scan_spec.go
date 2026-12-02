package clikit

// 本文件声明预扫描状态机（lang_scan.go）所依赖的各子命令带值短/长选项元数据表。
// 采用零导入、纯 switch 谓词实现（零可变包级 var），便于与各子命令真实解析器保持单点对齐并开展一致性表驱动测试。

func isValueTakingShortFlag(cmd string, ch byte) bool {
	switch cmd {
	case "ssh":
		return isSSHShortValue(ch)
	case "exec":
		return isCommonSSHShortValue(ch) || ch == 'S'
	case "hosts", "host", "inventory", "hosts:probe", "playbook", "play":
		return isCommonSSHShortValue(ch)
	case "tunnel", "forward":
		return isCommonSSHShortValue(ch) || ch == 'L' || ch == 'R' || ch == 'D' || ch == 'w'
	case "mux":
		return isCommonSSHShortValue(ch) || ch == 'S' || ch == 'L' || ch == 'R' || ch == 'D' || ch == 'w'
	case "scp":
		return ch == 'P' || ch == 'l' || ch == 'i' || ch == 'J' || ch == 'o' || ch == 'F' || ch == 'c' || ch == 'I'
	case "sftp":
		return ch == 'P' || isCommonSSHShortValue(ch)
	case "config", "tui", "mcp", "creds", "cred", "vault", "audit":
		return ch == 'F'
	default:
		return false
	}
}

func isCommonSSHShortValue(ch byte) bool {
	switch ch {
	case 'p', 'l', 'i', 'J', 'o', 'F', 'c':
		return true
	default:
		return false
	}
}

func isSSHShortValue(ch byte) bool {
	if isCommonSSHShortValue(ch) {
		return true
	}
	switch ch {
	case 'L', 'R', 'D', 'O', 'S', 'W', 'w', 'e':
		return true
	default:
		return false
	}
}

func isValueTakingLongFlag(cmd, name string) bool {
	if name == "policy" || name == "ssh-config" || name == "dns-server" {
		return true
	}
	switch cmd {
	case "ssh":
		return name == "tun-mode" || name == "alias" || isPrivilegeValueLongFlag(name)
	case "tunnel", "forward":
		return name == "tun-mode"
	case "mux":
		return name == "socket" || name == "tun-mode" || name == "detached-handshake"
	case "exec":
		return isExecValueLongFlag(name)
	case "scp":
		return isSCPValueLongFlag(name)
	case "sftp":
		return isSFTPValueLongFlag(name)
	case "hosts:probe":
		return name != "privilege" && isHostsValueLongFlag(name)
	case "hosts", "host", "inventory":
		return isHostsValueLongFlag(name)
	case "creds", "cred", "vault":
		return isVaultValueLongFlag(name)
	case "config", "playbook", "play", "doctor", "audit", "mcp", "tui":
		return isOpsOrConfigValueLongFlag(cmd, name)
	default:
		return false
	}
}

func isPrivilegeValueLongFlag(name string) bool {
	switch name {
	case "privilege", "privilege-prompt-pattern", "privilege-user", "sudo-user",
		"privilege-password-ref", "password-ref", "privilege-timeout":
		return true
	default:
		return false
	}
}

func isExecValueLongFlag(name string) bool {
	if isPrivilegeValueLongFlag(name) {
		return true
	}
	switch name {
	case "nodes", "tags", "target", "targets", "exclude-nodes", "exclude-tags",
		"concurrency", "out-dir", "max-output-bytes", "timeout",
		"dialect", "interpreter", "login", "workdir", "env", "shell":
		return true
	default:
		return false
	}
}

func isSCPValueLongFlag(name string) bool {
	if isPrivilegeValueLongFlag(name) {
		return true
	}
	switch name {
	case "symlink-policy", "local-root", "perm", "chunk-size",
		"concurrency", "max-files", "max-bytes", "expected-digest",
		"nodes", "tags", "target", "targets", "exclude-nodes", "exclude-tags",
		"sftp-server", "src-privilege", "dst-privilege", "ifile", "alias":
		return true
	default:
		return false
	}
}

func isSFTPValueLongFlag(name string) bool {
	if isPrivilegeValueLongFlag(name) {
		return true
	}
	switch name {
	case "dir", "max-bytes", "perm", "local-root", "file", "symlink-policy", "old", "new",
		"sftp-server", "chunk-size", "concurrency", "max-files", "expected-digest", "alias":
		return true
	default:
		return false
	}
}

func isHostsValueLongFlag(name string) bool {
	switch name {
	case "kind", "tag", "tags", "nodes", "exclude-nodes", "exclude-tags",
		"concurrency", "timeout", "ref", "store", "id", "new-id", "address", "endpoint",
		"alias", "aliases", "desc", "description", "expected-revision",
		"user", "auth-kind", "password-ref", "key-path", "cert-path",
		"passphrase-ref", "key-fingerprint", "agent-spec",
		"host", "identity", "jump", "proxy-jump", "proxy-command",
		"dialect", "interpreter", "login", "priv-password-ref",
		"privilege", "privilege-prompt-pattern":
		return true
	default:
		return false
	}
}

func isVaultValueLongFlag(name string) bool {
	switch name {
	case "id", "identity-id", "user", "ref", "new-ref", "store",
		"desc", "description", "tag", "tags", "expected-revision",
		"node", "node-id", "key", "key-path", "cert", "cert-path", "fingerprint",
		"mode", "key-file", "kdf-time", "kdf-memory", "kdf-threads", "expected-generation",
		"dest", "src", "issuer", "account", "algorithm", "digits", "period",
		"name", "pattern", "instruction-pattern", "rule-kind", "secret-ref",
		"command", "arg", "timeout":
		return true
	default:
		return false
	}
}

func isOpsOrConfigValueLongFlag(cmd, name string) bool {
	switch cmd {
	case "config":
		return name == "format" || name == "file" || name == "source-name" || name == "expected-revision" || name == "symlink-policy"
	case "playbook", "play":
		return isPlaybookValueLongFlag(name)
	case "doctor":
		return name == "scope" || name == "store" || name == "class" || name == "expected-revision"
	case "audit":
		return name == "limit" || name == "phase" || name == "outcome" || name == "node" || name == "op-id" || name == "trace-id"
	case "mcp":
		return isMCPValueLongFlag(name)
	case "tui":
		return name == "node" || name == "refresh"
	default:
		return false
	}
}

func isMCPValueLongFlag(name string) bool {
	switch name {
	case "transport", "listen", "public-url", "token-ref", "token-file", "token-env",
		"transfer-root", "artifact-root", "allowed-origin", "allowed-host",
		"header-timeout", "shutdown-timeout", "max-sessions", "max-tracked-handles",
		"max-message-bytes", "http-chunk-size", "max-auth-concurrency":
		return true
	default:
		return false
	}
}

func isPlaybookValueLongFlag(name string) bool {
	switch name {
	case "file", "target", "targets", "concurrency", "timeout", "var",
		"scoped-root", "symlink-policy", "dialect", "interpreter", "login",
		"privilege", "privilege-prompt-pattern", "privilege-user", "privilege-password-ref":
		return true
	default:
		return false
	}
}
