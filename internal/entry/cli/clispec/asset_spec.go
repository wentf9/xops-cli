package clispec

import "github.com/wentf9/xops-cli/internal/entry/cli/cliflag"

// Hosts 返回 `xops hosts`（别名 `host`/`inventory`）多级资产命令树静态规格：
// 覆盖全部 2 级动作与别名（含 ls/show/create-*）及 3 级 `profiles`（别名 `profile`）子树，
// 精准区分 `probe` 的布尔 `--privilege` 与 `add-node`/`update-node`/`profiles add|update` 的带值 `--privilege`，
// 并为 `resolve` 与 `probe` 补齐 8 项 OpenSSH 长别名（R-M1/R-M10）。
func Hosts() cliflag.CommandSpec {
	hostUpsert := hostUpsertFlagDefs()
	identUpsert := identityUpsertFlagDefs()
	nodeUpsert := nodeUpsertFlagDefs()
	assetDel := assetDeleteFlagDefs()
	return parentCmd("hosts", []string{"host", "inventory"},
		leafCmd("list", []string{"ls"}, valFlag("kind"), valFlag("tag")),
		leafCmd("get", []string{"show"}, valFlag("kind")),
		leafCmd("resolve", nil, cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs(),
			[]cliflag.FlagDef{boolFlag("resolve-dns"), boolFlag("no-dns")},
		)...),
		leafCmd("probe", nil, cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs(),
			cliflag.SelectorFlagDefs(false),
			[]cliflag.FlagDef{
				boolFlag("privilege"),
				boolFlag("save"),
				valFlag("concurrency"),
				valFlag("timeout"),
			},
		)...),
		leafCmd("validate-dag", nil),
		leafCmd("check-secret-refs", nil, valFlag("ref"), valFlag("store")),
		leafCmd("quick-add", nil, quickAddFlagDefs()...),
		leafCmd("set-default-identity", nil, boolFlag("clear"), valFlag("expected-revision")),
		leafCmd("add-host", []string{"create-host"}, hostUpsert...),
		leafCmd("update-host", nil, hostUpsert...),
		leafCmd("delete-host", nil, assetDel...),
		leafCmd("add-identity", []string{"create-identity"}, identUpsert...),
		leafCmd("update-identity", nil, identUpsert...),
		leafCmd("delete-identity", nil, assetDel...),
		leafCmd("add-node", []string{"create-node"}, nodeUpsert...),
		leafCmd("update-node", nil, nodeUpsert...),
		leafCmd("rename-node", nil,
			boolFlag("keep-alias"),
			boolFlag("cascade-refs"),
			boolFlag("strict-policy-drift"),
			valFlag("expected-revision"),
		),
		leafCmd("delete-node", nil, assetDel...),
		HostsProfiles(),
	)
}

// HostsProfiles 返回 `xops hosts profiles`（别名 `profile`）三级子命令树静态规格（R-M1/R-M10）。
func HostsProfiles() cliflag.CommandSpec {
	profUpsert := profileUpsertFlagDefs()
	assetDel := assetDeleteFlagDefs()
	return parentCmd("profiles", []string{"profile"},
		leafCmd("list", []string{"ls"}, valFlag("tag")),
		leafCmd("get", []string{"show"}),
		leafCmd("add", []string{"create"}, profUpsert...),
		leafCmd("update", nil, profUpsert...),
		leafCmd("delete", []string{"rm"}, assetDel...),
	)
}

// Vault 返回 `xops creds`（别名 `cred`/`vault`）凭据库命令树静态规格：
// 完整登记全部 21 个动作词（20 个规范子命令含 `delete`/`rm`），父节点显式设 AllowCommon: true（R-M1/R-M10）。
func Vault() cliflag.CommandSpec {
	storeOnly := []cliflag.FlagDef{valFlag("store")}
	return parentCmd("creds", []string{"cred", "vault"},
		leafCmd("status", nil, storeOnly...),
		leafCmd("init", nil, storeOnly...),
		leafCmd("unlock", nil, storeOnly...),
		leafCmd("lock", nil, storeOnly...),
		leafCmd("doctor", nil, boolFlag("skip-probe")),
		leafCmd("refs", nil),
		leafCmd("delete", []string{"rm"}),
		leafCmd("gc", nil),
		leafCmd("enroll-key", nil,
			boolFlag("replace"),
			valFlag("id", "identity-id"),
			valFlag("user"),
			valFlag("key", "key-path"),
			valFlag("cert", "cert-path"),
			valFlag("store"),
			valFlag("fingerprint"),
			valFlag("desc", "description"),
			valFlag("tag", "tags"),
			valFlag("expected-revision"),
		),
		leafCmd("enroll-password", nil,
			boolFlag("replace"),
			valFlag("id", "identity-id"),
			valFlag("user"),
			valFlag("ref"),
			valFlag("store"),
			valFlag("desc", "description"),
			valFlag("tag", "tags"),
			valFlag("expected-revision"),
		),
		leafCmd("set-node-privilege", nil,
			valFlag("node", "node-id"),
			valFlag("ref"),
			valFlag("store"),
			valFlag("expected-revision"),
		),
		leafCmd("rotate", nil,
			valFlag("new-ref"),
			valFlag("store"),
			valFlag("expected-revision"),
		),
		leafCmd("inspect", nil, storeOnly...),
		leafCmd("rewrap", nil,
			valFlag("store"),
			valFlag("mode"),
			valFlag("key-file"),
			valFlag("kdf-time"),
			valFlag("kdf-memory"),
			valFlag("kdf-threads"),
		),
		leafCmd("reencrypt", nil,
			boolFlag("dry-run"),
			valFlag("store"),
			valFlag("expected-generation"),
		),
		leafCmd("clone", nil,
			boolFlag("overwrite"),
			valFlag("store"),
			valFlag("dest"),
		),
		leafCmd("restore", nil,
			boolFlag("force"),
			valFlag("store"),
			valFlag("src"),
		),
		leafCmd("prune", nil,
			boolFlag("dry-run"),
			valFlag("store"),
		),
		leafCmd("enroll-totp", nil, vaultEnrollTOTPFlagDefs()...),
		leafCmd("enroll-challenge", nil, vaultEnrollChallengeFlagDefs()...),
	)
}

// Config 返回 `xops config` 命令树静态规格（`formats` 与 `import`，父节点显式设 AllowCommon: true，R-M10）。
func Config() cliflag.CommandSpec {
	return parentCmd("config", nil,
		leafCmd("formats", nil),
		leafCmd("import", nil,
			boolFlag("plan"),
			boolFlag("dry-run"),
			boolFlag("follow-includes"),
			boolFlag("sync"),
			boolFlag("prune"),
			boolFlag("stdin"),
			valFlag("format"),
			valFlag("file"),
			valFlag("source-name"),
			valFlag("sync-source"),
			valFlag("expected-revision"),
			valFlag("symlink-policy"),
		),
	)
}

func authMethodFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		valFlag("auth-kind"),
		valFlag("password-ref"),
		valFlag("key-path"),
		valFlag("cert-path"),
		valFlag("passphrase-ref"),
		valFlag("key-fingerprint"),
		valFlag("agent-spec"),
	}
}

func assetDeleteFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		valFlag("expected-revision"),
		boolFlag("delete-unused-secrets"),
		boolFlag("require-unreferenced"),
	}
}

func hostUpsertFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		boolFlag("sync-node-ids"),
		valFlag("id"),
		valFlag("address", "endpoint"),
		valFlag("alias", "aliases"),
		valFlag("desc", "description"),
		valFlag("tag", "tags"),
		valFlag("expected-revision"),
	}
}

func identityUpsertFlagDefs() []cliflag.FlagDef {
	return cliflag.ConcatFlags(
		[]cliflag.FlagDef{
			boolFlag("gc-old-secrets"),
			boolFlag("sync-node-ids"),
			valFlag("id"),
			valFlag("user"),
			valFlag("desc", "description"),
			valFlag("tag", "tags"),
			valFlag("expected-revision"),
		},
		authMethodFlagDefs(),
	)
}

func quickAddFlagDefs() []cliflag.FlagDef {
	return cliflag.ConcatFlags(
		[]cliflag.FlagDef{
			boolFlag("verify"),
			valFlag("id", "name"),
			valFlag("identity"),
			valFlag("profile", "profiles"),
			valFlag("tag", "tags"),
			valFlag("alias", "aliases"),
			valFlag("desc", "description"),
			valFlag("expected-revision"),
		},
		authMethodFlagDefs(),
	)
}

func profileUpsertFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		boolFlag("gc-old-secrets"),
		boolFlag("privilege-non-interactive"),
		valFlag("id"),
		valFlag("identity"),
		valFlag("jump", "proxy-jump"),
		valFlag("proxy-command"),
		valFlag("dialect"),
		valFlag("interpreter"),
		valFlag("login"),
		valFlag("privilege"),
		valFlag("privilege-prompt-pattern"),
		valFlag("priv-password-ref"),
		valFlag("tag", "tags"),
		valFlag("desc", "description"),
		valFlag("expected-revision"),
	}
}

func nodeUpsertFlagDefs() []cliflag.FlagDef {
	return cliflag.ConcatFlags(
		profileUpsertFlagDefs(),
		[]cliflag.FlagDef{
			boolFlag("verify"),
			boolFlag("sync-id"),
			boolFlag("keep-alias"),
			boolFlag("cascade-refs"),
			boolFlag("strict-policy-drift"),
			valFlag("new-id"),
			valFlag("host"),
			valFlag("profile", "profiles"),
			valFlag("alias", "aliases"),
			valFlag("address", "endpoint"),
			valFlag("user"),
		},
		authMethodFlagDefs(),
	)
}

func vaultEnrollTOTPFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		boolFlag("replace"),
		valFlag("id", "identity-id"),
		valFlag("ref", "new-ref"),
		valFlag("store"),
		valFlag("issuer"),
		valFlag("account"),
		valFlag("algorithm"),
		valFlag("digits"),
		valFlag("period"),
		valFlag("name"),
		valFlag("pattern"),
		valFlag("instruction-pattern"),
		valFlag("expected-revision"),
	}
}

func vaultEnrollChallengeFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		boolFlag("replace"),
		boolFlag("gc-old-secrets"),
		valFlag("id", "identity-id"),
		valFlag("rule-kind"),
		valFlag("name"),
		valFlag("pattern"),
		valFlag("instruction-pattern"),
		valFlag("secret-ref", "ref"),
		valFlag("command"),
		valFlag("arg"),
		valFlag("timeout"),
		valFlag("expected-revision"),
	}
}
