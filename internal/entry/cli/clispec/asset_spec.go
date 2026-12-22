package clispec

import "github.com/wentf9/xops-cli/internal/cliflag"

func Hosts() cliflag.CommandSpec {
	return parentCmd("hosts", []string{"host", "inventory"},
		leafCmd("list", []string{"ls"}, boolFlag("wide"), valFlag("kind"), valFlag("tag")),
		leafCmd("get", []string{"show"}, valFlag("kind")),
		leafCmd("add", nil, quickAddFlagDefs()...),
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
		leafCmd("default-identity", nil, boolFlag("clear"), valFlag("expected-revision")),
		HostsNode(),
		HostsHost(),
		HostsIdentity(),
		HostsProfile(),
	)
}

func HostsNode() cliflag.CommandSpec {
	nodeUpsert := nodeUpsertFlagDefs()
	assetDel := assetDeleteFlagDefs()
	return parentCmd("node", []string{"nodes"},
		leafCmd("list", []string{"ls"}, boolFlag("wide"), valFlag("tag")),
		leafCmd("get", []string{"show"}),
		leafCmd("add", []string{"create"}, nodeUpsert...),
		leafCmd("update", nil, nodeUpsert...),
		leafCmd("rename", nil,
			boolFlag("keep-alias"),
			boolFlag("cascade-refs"),
			boolFlag("strict-policy-drift"),
			valFlag("expected-revision"),
		),
		leafCmd("delete", []string{"rm"}, assetDel...),
	)
}

func HostsHost() cliflag.CommandSpec {
	hostUpsert := hostUpsertFlagDefs()
	assetDel := assetDeleteFlagDefs()
	return parentCmd("host", []string{"hosts"},
		leafCmd("list", []string{"ls"}, boolFlag("wide"), valFlag("tag")),
		leafCmd("get", []string{"show"}),
		leafCmd("add", []string{"create"}, hostUpsert...),
		leafCmd("update", nil, hostUpsert...),
		leafCmd("delete", []string{"rm"}, assetDel...),
	)
}

func HostsIdentity() cliflag.CommandSpec {
	identUpsert := identityUpsertFlagDefs()
	assetDel := assetDeleteFlagDefs()
	return parentCmd("identity", []string{"identities"},
		leafCmd("list", []string{"ls"}, boolFlag("wide"), valFlag("tag")),
		leafCmd("get", []string{"show"}),
		leafCmd("add", []string{"create"}, identUpsert...),
		leafCmd("update", nil, identUpsert...),
		leafCmd("delete", []string{"rm"}, assetDel...),
	)
}

func HostsProfile() cliflag.CommandSpec {
	profUpsert := profileUpsertFlagDefs()
	assetDel := assetDeleteFlagDefs()
	return parentCmd("profile", []string{"profiles"},
		leafCmd("list", []string{"ls"}, boolFlag("wide"), valFlag("tag")),
		leafCmd("get", []string{"show"}),
		leafCmd("add", []string{"create"}, profUpsert...),
		leafCmd("update", nil, profUpsert...),
		leafCmd("delete", []string{"rm"}, assetDel...),
		leafCmd("attach", nil,
			valFlag("tag", "tags"),
			valFlag("nodes"),
			boolFlag("clear-identity"),
			boolFlag("dry-run"),
			valFlag("expected-revision"),
		),
		leafCmd("detach", nil,
			valFlag("tag", "tags"),
			valFlag("nodes"),
			boolFlag("dry-run"),
			valFlag("expected-revision"),
		),
	)
}

func HostsProfiles() cliflag.CommandSpec {
	return HostsProfile()
}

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
			valFlag("node", "node-id"),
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
		leafCmd("migrate", nil,
			valFlag("from"),
			valFlag("to"),
			boolFlag("delete-source"),
			boolFlag("set-default"),
			boolFlag("dry-run"),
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

func Init() cliflag.CommandSpec {
	return leafCmd("init", nil, configInitFlagDefs()...)
}

func configInitFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		boolFlag("force"),
		valFlag("store"),
		valFlag("unlock"),
		valFlag("key-file"),
	}
}

func Config() cliflag.CommandSpec {
	return parentCmd("config", nil,
		leafCmd("init", nil, configInitFlagDefs()...),
		leafCmd("formats", nil),
		leafCmd("schema", nil, valFlag("format")),
		leafCmd("import", nil,
			boolFlag("plan"),
			boolFlag("dry-run"),
			boolFlag("follow-includes"),
			boolFlag("sync"),
			boolFlag("prune"),
			boolFlag("stdin"),
			boolFlag("ignore-unknown-columns"),
			boolFlag("enroll-passwords"),
			valFlag("store"),
			valFlag("format"),
			valFlag("file"),
			valFlag("source-name"),
			valFlag("sync-source"),
			valFlag("column-map"),
			valFlag("profile", "profiles"),
			valFlag("identity"),
			valFlag("auth-kind"),
			valFlag("default-user"),
			valFlag("sheet"),
			valFlag("expected-revision"),
			valFlag("symlink-policy"),
		),
	)
}

func authMethodFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		valFlag("auth-kind"),
		valFlag("password-ref"),
		valFlag("store"),
		boolFlag("prompt-only"),
		boolFlag("enroll"),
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
			valFlag("user"),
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
