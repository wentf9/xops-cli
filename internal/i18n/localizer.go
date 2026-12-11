package i18n

import (
	"strconv"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const maxCatalogRenderDepth = 8

//xops:opaque
//xops:failclosed
type Localizer struct {
	catalog *Catalog
	locale  domi18n.Locale
	valid   bool
}

func DefaultLocalizer() (*Localizer, error) {
	cat, err := LoadCatalog()
	if err != nil {
		return nil, err
	}
	return cat.For(domi18n.LocaleEn), nil
}

func (l *Localizer) IsValid() bool {
	return l != nil && l.valid && l.catalog != nil && l.catalog.IsValid() && l.locale.IsValid()
}

func (l *Localizer) Locale() domi18n.Locale {
	if !l.IsValid() {
		return domi18n.LocaleInvalid
	}
	return l.locale
}

func (l *Localizer) Catalog() *Catalog {
	if !l.IsValid() {
		return nil
	}
	return l.catalog
}

func (l *Localizer) WithLocale(locale domi18n.Locale) *Localizer {
	if !l.IsValid() {
		return &Localizer{}
	}
	return l.catalog.For(locale)
}

func (l *Localizer) T(id domi18n.MessageID, params ...domi18n.Param) string {
	return l.renderByID(id, false, 0, params, 0)
}

func (l *Localizer) TPlural(id domi18n.MessageID, count int64, params ...domi18n.Param) string {
	return l.renderByID(id, true, count, params, 0)
}

func (l *Localizer) Render(msg domi18n.Message) string {
	return l.renderMessage(msg, 0)
}

func (l *Localizer) renderByID(id domi18n.MessageID, hasCount bool, count int64, params []domi18n.Param, depth int) string {
	if !id.IsValid() {
		return ""
	}
	if !l.IsValid() {
		return string(id)
	}
	tmpl, ok := l.lookupTemplate(id, hasCount, count)
	if !ok {
		tmpl = fallbackForID(id)
	}
	if tmpl == "" {
		return string(id)
	}
	return l.formatWithParams(tmpl, hasCount, count, params, depth)
}

func (l *Localizer) renderMessage(msg domi18n.Message, depth int) string {
	if !msg.IsValid() {
		return ""
	}
	if !l.IsValid() || depth > maxCatalogRenderDepth {
		return msg.Canonical()
	}
	count, hasCount := msg.Count()
	tmpl, ok := l.lookupTemplate(msg.ID(), hasCount, count)
	if !ok {
		return msg.Canonical()
	}
	return l.formatWithParams(tmpl, hasCount, count, msg.Params(), depth)
}

func (l *Localizer) lookupTemplate(id domi18n.MessageID, hasCount bool, count int64) (string, bool) {
	if !l.IsValid() {
		return "", false
	}
	entry, ok := l.catalog.lookupEntry(l.locale, id)
	if !ok {
		return "", false
	}
	if hasCount && count == 1 && entry.One != "" {
		return entry.One, true
	}
	return entry.Other, true
}

func (l *Localizer) formatWithParams(tmpl string, hasCount bool, count int64, params []domi18n.Param, depth int) string {
	return domi18n.FormatTemplate(tmpl, func(key string) (string, bool) {
		for _, p := range params {
			if p.IsValid() && p.Key() == key {
				return l.formatParamValue(p, depth), true
			}
		}
		if key == "count" && hasCount {
			return strconv.FormatInt(count, 10), true
		}
		return "", false
	})
}

func (l *Localizer) formatParamValue(p domi18n.Param, depth int) string {
	if p.Kind() == domi18n.ParamKindMessage {
		if nested, ok := p.MessageVal(); ok {
			return l.renderMessage(nested, depth+1)
		}
	}
	return p.FormatCanonical()
}
