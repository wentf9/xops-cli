// Package i18n 提供纯数据国际化消息值对象与延迟本地化结构化错误原语。
package i18n

import (
	"encoding"
	jsonv2 "encoding/json/v2"
)

var (
	_ encoding.TextAppender    = LocaleInvalid
	_ encoding.TextMarshaler   = LocaleInvalid
	_ encoding.TextUnmarshaler = (*Locale)(nil)
	_ jsonv2.MarshalerTo       = Param{}
	_ jsonv2.UnmarshalerFrom   = (*Param)(nil)
	_ jsonv2.MarshalerTo       = Message{}
	_ jsonv2.UnmarshalerFrom   = (*Message)(nil)
	_ error                    = (*Error)(nil)
	_ LocalizableNode          = (*Error)(nil)
)
