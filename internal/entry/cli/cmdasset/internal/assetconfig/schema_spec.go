package assetconfig

type ConfigCSVColumnSpec struct {
	Name        string   `json:"name"`
	Aliases     []string `json:"aliases,omitzero"`
	Required    bool     `json:"required"`
	Type        string   `json:"type"`
	Default     string   `json:"default,omitzero"`
	MultiValue  bool     `json:"multi_value,omitzero"`
	Delimiter   string   `json:"delimiter,omitzero"`
	Description string   `json:"description"`
}

func ConfigCSVSchemaDescriptor() map[string]any {
	return map[string]any{
		"ok":                    true,
		"format":                "csv",
		"header_case_sensitive": false,
		"comment_prefix":        "#",
		"multi_value_delimiter": ";",
		"headerless_columns":    []string{"alias", "address", "port", "user"},
		"columns": []ConfigCSVColumnSpec{
			{
				Name:        "name",
				Aliases:     []string{"alias", "id", "node", "node_id"},
				Required:    true,
				Type:        "string",
				Description: "Unique node identifier / primary alias",
			},
			{
				Name:        "host",
				Aliases:     []string{"address", "hostname"},
				Required:    true,
				Type:        "string",
				Description: "Target hostname, IPv4, or IPv6 address",
			},
			{
				Name:        "user",
				Aliases:     []string{"username"},
				Required:    true,
				Type:        "string",
				Description: "SSH login username",
			},
			{
				Name:        "port",
				Required:    false,
				Type:        "integer",
				Default:     "22",
				Description: "SSH port number (1..65535)",
			},
			{
				Name:        "key_path",
				Aliases:     []string{"key_paths", "identity_file"},
				Required:    false,
				Type:        "string",
				MultiValue:  true,
				Delimiter:   ";",
				Description: "Private key file paths separated by ';'; empty uses SSH agent",
			},
			{
				Name:        "cert_path",
				Aliases:     []string{"cert_paths", "certificate_file"},
				Required:    false,
				Type:        "string",
				MultiValue:  true,
				Delimiter:   ";",
				Description: "SSH certificate file paths separated by ';'; requires key_path",
			},
			{
				Name:        "proxy_jump",
				Aliases:     []string{"jump"},
				Required:    false,
				Type:        "string",
				Description: "Comma-separated ProxyJump chain (e.g. bastion or hop1,hop2)",
			},
			{
				Name:        "aliases",
				Required:    false,
				Type:        "string",
				MultiValue:  true,
				Delimiter:   ";",
				Description: "Additional node aliases separated by ';'",
			},
			{
				Name:        "tags",
				Required:    false,
				Type:        "string",
				MultiValue:  true,
				Delimiter:   ";",
				Description: "Node tags separated by ';'",
			},
			{
				Name:        "description",
				Aliases:     []string{"desc"},
				Required:    false,
				Type:        "string",
				Description: "Human-readable node description",
			},
		},
		"forbidden_columns": []string{
			"password", "passwd", "pass", "passphrase", "secret", "token",
			"private_key", "key_content", "totp_secret", "sudo_password", "privilege_password",
		},
		"example": "name,host,port,user,key_path,tags,aliases\n" +
			"web-01,192.0.2.10,22,deploy,~/.ssh/id_ed25519,prod;web,web;app1\n" +
			"db-01,192.0.2.20,2222,ops,,prod;db,primary-db\n",
	}
}

func ConfigOpenSSHSchemaDescriptor() map[string]any {
	return map[string]any{
		"ok":     true,
		"format": "openssh",
		"key_directives": []map[string]any{
			{"directive": "Host", "required": true, "description": "Non-wildcard host pattern used as node ID (bare IPs remap to ssh-<8hex>)"},
			{"directive": "HostName", "required": false, "description": "Target hostname or IP (defaults to Host when resolvable)"},
			{"directive": "User", "required": false, "description": "SSH login username (falls back to local user when omitted)"},
			{"directive": "Port", "required": false, "default": "22", "description": "SSH port (1..65535)"},
			{
				"directive": "IdentityFile", "required": false,
				"description": "Private key file path (repeatable; empty defaults to SSH agent, " +
					"or interactive password prompt when PubkeyAuthentication no or IdentityAgent none " +
					"and PasswordAuthentication is not no)",
			},
			{"directive": "CertificateFile", "required": false, "description": "SSH certificate file path (requires IdentityFile)"},
			{
				"directive": "PubkeyAuthentication", "required": false,
				"description": "When set to no without IdentityFile (and PasswordAuthentication is not no), " +
					"imports as interactive password prompt",
			},
			{
				"directive": "IdentityAgent", "required": false,
				"description": "SSH agent socket path or none (none without IdentityFile and " +
					"with PasswordAuthentication not no selects interactive password prompt)",
			},
			{"directive": "PasswordAuthentication", "required": false, "description": "Set to no to prevent interactive password-prompt fallback when no IdentityFile is configured"},
			{"directive": "ProxyJump", "required": false, "description": "Jump host chain (remapped bare-IP aliases are cascaded automatically)"},
			{"directive": "ProxyCommand", "required": false, "description": "Custom proxy command"},
			{"directive": "Include", "required": false, "description": "Expanded from local files when --follow-includes is passed"},
		},
		"notes": []string{
			"Wildcard-only Host patterns (e.g. Host *) provide inherited defaults and do not create nodes.",
			"Bare IP Host entries are deterministically remapped to ssh-<8hex> node IDs.",
			"When no literal IdentityFile is configured, setting PubkeyAuthentication no or IdentityAgent none " +
				"(unless PasswordAuthentication no) imports interactive password-prompt auth without storing any secret; " +
				"otherwise SSH agent auth is selected.",
			"Use --follow-includes with a local file to expand Include directives.",
			"Plaintext passwords are never stored; use 'xops creds' to enroll secrets in the vault.",
		},
		"example": "Host web-01\n" +
			"  HostName 192.0.2.10\n" +
			"  User deploy\n" +
			"  Port 22\n" +
			"  IdentityFile ~/.ssh/id_ed25519\n",
	}
}
