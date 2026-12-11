// Package cleanmarkers 测试正常英文词汇、URL、标识符与引号内的零误报。
package cleanmarkers

// Normal English prose:
// This is a hack to work around kernel quirk on older Linux.
// Nothing left to do here after cleanup.
// Avoid a HACK by using strong types instead.
// Follow the HACKING guide for style rules.
//
// Substring identifiers from real codebase:
// AutoDoasNoPassRebuildAndVerifiedHookGuard handles sudo/doas fallback.
// styleDoctorFixMessage formats doctor fix status.
// run.XXXXXX template, hacked input, xxxx buffer, TODOList, foo_TODO: bar, my-FIXME: baz.
//
// URLs containing marker-like segments:
// See https://example.com/TODO:123 and http://host.local/FIXME/item
// Wrapped in parens (https://example.com/HACK:1) or （https://example.com/XXX:2）.
//
// Quoted literal references and slash-joined prose:
// Rejects "TODO:" prefix and `FIXME:` marker in release templates.
// 检查规则覆盖 TODO/FIXME/HACK/XXX 注释标记。
//
// Tracked issue `TODO(#<digits>)` references are explicitly allowed:
// TODO(#123): follow up after upstream release
// TODO(#42)：中文冒号追踪待办
// TODO(#9) tracked without colon
// TODO(#7)
// Note: (TODO(#88): inline tracked issue)
/* TODO(#99): block tracked issue */
func Clean() string {
	return "TODO: FIXME: HACK: XXX:"
}
