// Package markers 测试禁止残留待办与临时修复注释标记（正例）。
package markers

// TODO: cleanup temporary branch // want `codebudget: 禁止残留 TODO 注释标记`
// TODO：支持中文冒号 // want `codebudget: 禁止残留 TODO 注释标记`
// TODO(alice): remove after migration // want `codebudget: 禁止残留 TODO 注释标记`
// TODO（bob）：中文括号归属 // want `codebudget: 禁止残留 TODO 注释标记`
// TODO(#): empty issue digits // want `codebudget: 禁止残留 TODO 注释标记`
// TODO(#abc): non-numeric issue // want `codebudget: 禁止残留 TODO 注释标记`
// TODO(#123abc): trailing letters in issue // want `codebudget: 禁止残留 TODO 注释标记`
// TODO(123): missing hash prefix // want `codebudget: 禁止残留 TODO 注释标记`
// TODO(#123 unclosed paren // want `codebudget: 禁止残留 TODO 注释标记`
// FIXME: race condition on close // want `codebudget: 禁止残留 FIXME 注释标记`
// FIXME(issue-42): check bounds // want `codebudget: 禁止残留 FIXME 注释标记`
// FIXME(#123): tracked fixme still forbidden // want `codebudget: 禁止残留 FIXME 注释标记`
// HACK: platform workaround // want `codebudget: 禁止残留 HACK 注释标记`
// HACK(windows): handle path // want `codebudget: 禁止残留 HACK 注释标记`
// HACK(#123): tracked hack still forbidden // want `codebudget: 禁止残留 HACK 注释标记`
// XXX: subtle invariant // want `codebudget: 禁止残留 XXX 注释标记`
// XXX(sec): verify digest // want `codebudget: 禁止残留 XXX 注释标记`
// XXX(#123): tracked xxx still forbidden // want `codebudget: 禁止残留 XXX 注释标记`
// todo: lowercase marker // want `codebudget: 禁止残留 TODO 注释标记`
// fixme: lowercase marker // want `codebudget: 禁止残留 FIXME 注释标记`
// hack: lowercase marker // want `codebudget: 禁止残留 HACK 注释标记`
// xxx: lowercase marker // want `codebudget: 禁止残留 XXX 注释标记`
// TODO bare line-start marker // want `codebudget: 禁止残留 TODO 注释标记`
// FIXME // want `codebudget: 禁止残留 FIXME 注释标记`
// HACK - dash separator // want `codebudget: 禁止残留 HACK 注释标记`
// XXX // want `codebudget: 禁止残留 XXX 注释标记`
// Note: (TODO: inline paren) // want `codebudget: 禁止残留 TODO 注释标记`
// Note: [FIXME: inline bracket] // want `codebudget: 禁止残留 FIXME 注释标记`
// 说明：（HACK：中文括号内联） // want `codebudget: 禁止残留 HACK 注释标记`
/* TODO: single-line block comment */ // want `codebudget: 禁止残留 TODO 注释标记`
func F() {
	_ = 1 /* XXX */ // want `codebudget: 禁止残留 XXX 注释标记`
	_ = "TODO: string literal is not a comment"
}
