package assetconfig

import "github.com/wentf9/xops-cli/internal/i18n"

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

func tableColumnSpecs() []ConfigCSVColumnSpec {
	return []ConfigCSVColumnSpec{
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasName),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasName),
			Required:    false,
			Type:        "string",
			Description: "Unique node identifier / primary alias (auto-derived from host with a warning when omitted in headered mode)",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasHost),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasHost),
			Required:    true,
			Type:        "string",
			Description: "Target hostname, IPv4, IPv6, or host:port (port extracted when port column is empty)",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasUser),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasUser),
			Required:    false,
			Type:        "string",
			Description: "SSH login username (optional when identity, profiles, --identity, --profile, --default-user, or default_identity supplies it)",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasPort),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasPort),
			Required:    false,
			Type:        "integer",
			Default:     "22",
			Description: "SSH port number (1..65535; accepts integer float tail like 22.0)",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasAuthKind),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasAuthKind),
			Required:    false,
			Type:        "string",
			Description: "Row authentication mode: agent | password_prompt | private_key | password (password requires password_ref)",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasIdentity),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasIdentity),
			Required:    false,
			Type:        "string",
			Description: "Existing inventory identity ID to reuse (cannot be combined with explicit row auth columns)",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasProfiles),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasProfiles),
			Required:    false,
			Type:        "string",
			MultiValue:  true,
			Delimiter:   "; or ,",
			Description: "Mounted profile IDs separated by ';' or ',' (up to 8; profile identity takes precedence over row fallback user)",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasPasswordRef),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasPasswordRef),
			Required:    false,
			Type:        "string",
			Description: "Vault secret reference (<store>/<item>) for password auth; never a plaintext password",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasKeyPath),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasKeyPath),
			Required:    false,
			Type:        "string",
			MultiValue:  true,
			Delimiter:   ";",
			Description: "Private key file paths separated by ';'; empty uses SSH agent",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasCertPath),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasCertPath),
			Required:    false,
			Type:        "string",
			MultiValue:  true,
			Delimiter:   ";",
			Description: "SSH certificate file paths separated by ';'; requires key_path",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasProxyJump),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasProxyJump),
			Required:    false,
			Type:        "string",
			Description: "Comma-separated ProxyJump chain (e.g. bastion or hop1,hop2)",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasAliases),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasAliases),
			Required:    false,
			Type:        "string",
			MultiValue:  true,
			Delimiter:   ";",
			Description: "Additional node aliases separated by ';'",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasTags),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasTags),
			Required:    false,
			Type:        "string",
			MultiValue:  true,
			Delimiter:   "; or ,",
			Description: "Node tags separated by ';' or ','",
		},
		{
			Name:        i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasDescription),
			Aliases:     i18n.TableColumnAliases(i18n.KeyHostStoreTableAliasDescription),
			Required:    false,
			Type:        "string",
			Description: "Human-readable node description",
		},
	}
}

func ConfigCSVSchemaDescriptor() map[string]any {
	return map[string]any{
		"ok":                    true,
		"format":                "csv",
		"header_case_sensitive": false,
		"comment_prefix":        "#",
		"multi_value_delimiter": ";",
		"headerless_columns":    []string{"alias", "host", "port", "user"},
		"columns":               tableColumnSpecs(),
		"forbidden_columns":     i18n.TableAllForbiddenColumns(),
		"example": "name,host,port,user,key_path,tags,aliases\n" +
			"web-01,192.0.2.10,22,deploy,~/.ssh/id_ed25519,prod;web,web;app1\n" +
			"db-01,192.0.2.20,2222,ops,,prod;db,primary-db\n",
	}
}

func ConfigXLSXSchemaDescriptor() map[string]any {
	return map[string]any{
		"ok":                    true,
		"format":                "xlsx",
		"header_case_sensitive": false,
		"multi_value_delimiter": ";",
		"headerless_columns":    []string{"alias", "host", "port", "user"},
		"columns":               tableColumnSpecs(),
		"forbidden_columns":     i18n.TableAllForbiddenColumns(),
		"sheet_selector":        "--sheet <name|1-based-index> (defaults to sheet 1; warns when multiple non-empty sheets exist)",
		"limits": map[string]any{
			"max_zip_entries": 256,
			"max_entry_bytes": 32 << 20,
			"max_total_bytes": 64 << 20,
			"max_rows":        10000,
			"max_columns":     128,
		},
		"example": "name,host,port,user,profiles,auth_kind,tags\n" +
			"web-01,192.0.2.10,22,,prod-pw,,prod;web\n" +
			"db-01,192.0.2.20,2222,ops,,password_prompt,prod;db\n",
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
