package i18n

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n/internal/compiledcatalog"
)

func splitAliasCSV(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func lookupRawAliasList(locale domi18n.Locale, id domi18n.MessageID) []string {
	var raw string
	switch locale {
	case domi18n.LocaleEn:
		raw, _, _ = compiledcatalog.LookupRootEn(string(id))
	case domi18n.LocaleZh:
		raw, _, _ = compiledcatalog.LookupZh(string(id))
	}
	return splitAliasCSV(raw)
}

func TableColumnCanonical(id domi18n.MessageID) string {
	en := lookupRawAliasList(domi18n.LocaleEn, id)
	if len(en) == 0 {
		return ""
	}
	return en[0]
}

func TableColumnAliases(id domi18n.MessageID) []string {
	en := lookupRawAliasList(domi18n.LocaleEn, id)
	zh := lookupRawAliasList(domi18n.LocaleZh, id)
	var out []string
	if len(en) > 1 {
		out = append(out, en[1:]...)
	}
	return append(out, zh...)
}

func TableColumnAllNames(id domi18n.MessageID) []string {
	en := lookupRawAliasList(domi18n.LocaleEn, id)
	zh := lookupRawAliasList(domi18n.LocaleZh, id)
	out := make([]string, 0, len(en)+len(zh))
	out = append(out, en...)
	return append(out, zh...)
}

func TableForbiddenPasswordColumns() []string {
	return TableColumnAllNames(KeyHostStoreTableAliasForbiddenPassword)
}

func TableForbiddenAlwaysColumns() []string {
	return TableColumnAllNames(KeyHostStoreTableAliasForbiddenAlways)
}

func TableAllForbiddenColumns() []string {
	pw := TableForbiddenPasswordColumns()
	always := TableForbiddenAlwaysColumns()
	out := make([]string, 0, len(pw)+len(always))
	out = append(out, pw...)
	return append(out, always...)
}

func TableAllKnownHeaderNames() []string {
	ids := []domi18n.MessageID{
		KeyHostStoreTableAliasName,
		KeyHostStoreTableAliasHost,
		KeyHostStoreTableAliasPort,
		KeyHostStoreTableAliasUser,
		KeyHostStoreTableAliasAuthKind,
		KeyHostStoreTableAliasIdentity,
		KeyHostStoreTableAliasProfiles,
		KeyHostStoreTableAliasPasswordRef,
		KeyHostStoreTableAliasKeyPath,
		KeyHostStoreTableAliasCertPath,
		KeyHostStoreTableAliasProxyJump,
		KeyHostStoreTableAliasAliases,
		KeyHostStoreTableAliasTags,
		KeyHostStoreTableAliasDescription,
		KeyHostStoreTableAliasForbiddenPassword,
		KeyHostStoreTableAliasForbiddenAlways,
	}
	var out []string
	for _, id := range ids {
		out = append(out, TableColumnAllNames(id)...)
	}
	return out
}
