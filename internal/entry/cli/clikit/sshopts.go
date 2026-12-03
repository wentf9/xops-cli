package clikit

import (
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit/internal/optkit"
)

// ApplyCommonSSHOccurrence 按单个 cliflag.Occurrence 单趟回放 8 项通用 OpenSSH 标志（R-M4）。
func ApplyCommonSSHOccurrence(occ cliflag.Occurrence, layer *option.OptionLayer) (bool, error) {
	return optkit.ApplyCommonSSHOccurrence(occ, layer)
}

// ApplyCommonSSHShortOption 解析各远程命令共用的 OpenSSH 短选项（-p/-l/-i/-J/-o/-c/-4/-6）。
func ApplyCommonSSHShortOption(cur *FlagCursor, flagChar byte, remainder string, layer *option.OptionLayer) (handled, consumedRest bool, err error) {
	return optkit.ApplyCommonSSHShortOption(cur, flagChar, remainder, layer)
}

// ApplyOptionKV 使用 core/domain/option 严格解析单条 OpenSSH 键值指令并按序折叠入 Tier-1 选项层。
func ApplyOptionKV(layer *option.OptionLayer, key, val, flagLabel string) error {
	return optkit.ApplyOptionKV(layer, key, val, flagLabel)
}

// ApplyIdentityFile 直接经 option.ParsePathListEntries 构造并累加入 Tier-1。
func ApplyIdentityFile(layer *option.OptionLayer, val string) error {
	return optkit.ApplyIdentityFile(layer, val)
}

// ApplyRawOption 严格经 option.ParseOption 解析 `-o Key=Value` 指令并折叠入 Tier-1。
func ApplyRawOption(layer *option.OptionLayer, directive string) error {
	return optkit.ApplyRawOption(layer, directive)
}

// ParseForwardFlagSpec 按 OpenSSH `-L` / `-R` / `-D` 语法解析强类型 engine.ForwardSpec。
func ParseForwardFlagSpec(dir engine.ForwardDirection, raw string) (engine.ForwardSpec, error) {
	return optkit.ParseForwardFlagSpec(dir, raw)
}

// ParseTUNForwardSpec 解析 OpenSSH `-w local_tun[:remote_tun]` 规格为强类型 ForwardTUN ForwardSpec。
func ParseTUNForwardSpec(mode engine.TUNMode, raw string) (engine.ForwardSpec, error) {
	return optkit.ParseTUNForwardSpec(mode, raw)
}
