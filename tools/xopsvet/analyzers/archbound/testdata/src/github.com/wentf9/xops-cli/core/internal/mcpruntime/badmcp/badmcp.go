package badmcp

import (
	"github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type Ok struct {
	Root     ports.ScopedRootFS
	Approver ports.ApprovalPort
}

type BadHolderOpFS struct { // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
	Read ports.OperatorReadFS // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
}

type BadHolderUI struct { // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
	UI ports.InteractionPort // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
}

type BadHolderCap struct { // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
	Cap ports.SecretPromptCapable // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
}

type AliasFS = ports.OperatorReadFS       // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
type AliasUI = ports.InteractionPort      // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
type AliasCap = ports.SecretPromptCapable // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"

func BadParam(fs ports.OperatorReadFS) { // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
	_ = fs // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
}

func BadUIParamReturn(ui ports.InteractionPort) ports.InteractionPort { // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
	_ = ui.CanInteract() // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
	return ui            // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
}

func BadCapParamReturn(capUI ports.SecretPromptCapable) ports.SecretPromptCapable { // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
	_ = capUI.CanPromptSecret() // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
	return capUI                // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
}

func BadAssert(v any) {
	_ = v.(ports.OperatorReadFS)      // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
	_ = v.(ports.InteractionPort)     // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
	_ = v.(ports.SecretPromptCapable) // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
}

func BadInferred(fn func() ports.OperatorReadFS) { // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
	x := fn()                      // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
	_ = x                          // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
	_ = fn().WithOperatorRead("x") // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
}

func BadUISelection(uiFn func() ports.InteractionPort) { // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
	_ = uiFn().CanInteract() // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
}

func BadCapSelection(capFn func() ports.SecretPromptCapable) { // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
	_ = capFn().CanPromptSecret() // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
}

// 跨包未引用别名与签名声明亦须由 info.Defs(*types.TypeName/*types.Func) 静态截获。
type UnusedCrossPkgUI = session.UIAlias   // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
type UnusedCrossPkgCap = session.CapAlias // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"

func UnusedCrossPkgUIFn(session.UIAlias)   {} // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
func UnusedCrossPkgCapFn(session.CapAlias) {} // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"

func consumeAny(any) {}

func BadHiddenLeak() any {
	consumeAny(session.LeakOpFS()) // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
	return session.LeakOpFS()      // want "core/internal/mcpruntime 物理禁止引用 ports.OperatorReadFS"
}

func BadHiddenUILeak() any {
	_ = session.LeakInteraction().CanInteract() // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
	consumeAny(session.LeakInteraction())       // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
	return session.LeakInteraction()            // want "core/internal/mcpruntime 物理禁止引用 ports.InteractionPort"
}

func BadHiddenCapLeak() any {
	_ = session.LeakSecretCapable().CanPromptSecret() // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
	consumeAny(session.LeakSecretCapable())           // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
	return session.LeakSecretCapable()                // want "core/internal/mcpruntime 物理禁止引用 ports.SecretPromptCapable"
}
