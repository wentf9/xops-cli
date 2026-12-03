package assetfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// VaultRewrapParsed 保存 `creds rewrap` 解析后的通用标志与强类型交互重写请求。
type VaultRewrapParsed struct {
	Common clikit.CommonFlags
	Req    engine.InteractiveVaultRewrapRequest
}

// ParseVaultRewrapArgs 委托 cliflag.Parse(VaultLeafSpec("rewrap"), args) 解析 `creds rewrap` 并构造交互式 Rewrap 请求。
func ParseVaultRewrapArgs(rt *clikit.Runtime, args []string) (VaultRewrapParsed, error) {
	var common clikit.CommonFlags
	var store, modeRaw, keyFileRaw string
	var kdfTime, kdfMemory uint32
	var kdfThreads uint8
	_, err := ParseSpecFlags(VaultLeafSpec("rewrap"), args, false, &common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "store":
			store = strings.TrimSpace(occ.Value)
		case "mode":
			modeRaw = strings.TrimSpace(occ.Value)
		case "key-file":
			keyFileRaw = strings.TrimSpace(occ.Value)
		case "kdf-time":
			v, pErr := ParseUint32Flag("--kdf-time", occ.Value)
			kdfTime = v
			return pErr
		case "kdf-memory":
			v, pErr := ParseUint32Flag("--kdf-memory", occ.Value)
			kdfMemory = v
			return pErr
		case "kdf-threads":
			v, pErr := ParseUint8Flag("--kdf-threads", occ.Value)
			kdfThreads = v
			return pErr
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	if err != nil || common.ShowHelp {
		return VaultRewrapParsed{Common: common}, err
	}
	req, err := buildVaultRewrapReq(rt, store, modeRaw, keyFileRaw, kdfTime, kdfMemory, kdfThreads)
	return VaultRewrapParsed{Common: common, Req: req}, err
}

func buildVaultRewrapReq(
	rt *clikit.Runtime,
	store, modeRaw, keyFileRaw string,
	kdfTime, kdfMemory uint32,
	kdfThreads uint8,
) (engine.InteractiveVaultRewrapRequest, error) {
	mode, err := resolveVaultRewrapMode(modeRaw, keyFileRaw)
	if err != nil {
		return engine.InteractiveVaultRewrapRequest{}, err
	}
	spec := engine.VaultRewrapRequestSpec{TargetUnlockMode: mode}
	if err := fillRewrapKDFSpec(mode, kdfTime, kdfMemory, kdfThreads, &spec); err != nil {
		return engine.InteractiveVaultRewrapRequest{}, err
	}
	if err := fillRewrapKeyFileSpec(rt, mode, keyFileRaw, &spec); err != nil {
		return engine.InteractiveVaultRewrapRequest{}, err
	}
	rewrapReq, err := engine.NewVaultRewrapRequest(spec)
	if err != nil {
		return engine.InteractiveVaultRewrapRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	subject := "vault"
	if store != "" {
		subject = store
	}
	curP, err := NewVaultSecretPrompt(i18n.KeyInteractVaultRewrapCurTitle, i18n.KeyInteractVaultRewrapCurPrompt, subject)
	if err != nil {
		return engine.InteractiveVaultRewrapRequest{}, err
	}
	newP, err := NewVaultSecretPrompt(i18n.KeyInteractVaultRewrapNewTitle, i18n.KeyInteractVaultRewrapNewPrompt, subject)
	if err != nil {
		return engine.InteractiveVaultRewrapRequest{}, err
	}
	confirmP, err := NewVaultSecretPrompt(i18n.KeyInteractVaultConfirmTitle, i18n.KeyInteractVaultConfirmPrompt, subject)
	if err != nil {
		return engine.InteractiveVaultRewrapRequest{}, err
	}
	return engine.InteractiveVaultRewrapRequest{
		Store:            store,
		Request:          rewrapReq,
		CurrentPrompt:    algebraic.Some(curP),
		NewPrompt:        algebraic.Some(newP),
		ConfirmNewPrompt: algebraic.Some(confirmP),
		ScopeSummary:     "vault rewrap " + subject,
	}, nil
}

func resolveVaultRewrapMode(modeRaw, keyFileRaw string) (engine.VaultUnlockMode, error) {
	if modeRaw == "" {
		if keyFileRaw != "" {
			return engine.VaultUnlockModeKeyFile, nil
		}
		return engine.VaultUnlockModePassphrase, nil
	}
	mode, err := engine.ParseVaultUnlockMode(modeRaw)
	if err != nil {
		return engine.VaultUnlockModeInvalid, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--mode"), i18n.Str("allowed", "passphrase|key_file"), i18n.BoundStr("value", modeRaw))
	}
	return mode, nil
}

func fillRewrapKDFSpec(mode engine.VaultUnlockMode, kdfTime, kdfMemory uint32, kdfThreads uint8, spec *engine.VaultRewrapRequestSpec) error {
	if kdfTime == 0 && kdfMemory == 0 && kdfThreads == 0 {
		return nil
	}
	if mode != engine.VaultUnlockModePassphrase {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIVaultRewrapKDFModeConflict)
	}
	if kdfTime == 0 || kdfMemory == 0 || kdfThreads == 0 {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIVaultRewrapKDFIncomplete)
	}
	kp, err := engine.NewVaultKDFParams(engine.VaultKDFParamsSpec{Time: kdfTime, MemoryKiB: kdfMemory, Threads: kdfThreads})
	if err != nil {
		return domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	spec.KDFParams = algebraic.Some(kp)
	return nil
}

func fillRewrapKeyFileSpec(rt *clikit.Runtime, mode engine.VaultUnlockMode, keyFileRaw string, spec *engine.VaultRewrapRequestSpec) error {
	if keyFileRaw == "" {
		return nil
	}
	if mode != engine.VaultUnlockModeKeyFile {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIVaultRewrapKeyFileConflict)
	}
	dir, dest, err := ResolveLocalFileDirAndDest(rt, "--key-file", keyFileRaw)
	if err != nil {
		return err
	}
	spec.NewKeyFileDir = algebraic.Some(dir)
	spec.NewKeyFileDest = algebraic.Some(dest)
	return nil
}

// VaultReencryptParsed 保存 `creds reencrypt` 解析后的通用标志与交互请求。
type VaultReencryptParsed struct {
	Common clikit.CommonFlags
	Store  string
	Req    engine.InteractiveVaultReencryptRequest
}

// ParseVaultReencryptArgs 委托 cliflag.Parse(VaultLeafSpec("reencrypt"), args) 解析 `creds reencrypt` 并构造 DEK 轮换请求。
func ParseVaultReencryptArgs(args []string) (VaultReencryptParsed, error) {
	var common clikit.CommonFlags
	var store string
	var dryRun bool
	var expGen algebraic.Option[uint64]
	_, err := ParseSpecFlags(VaultLeafSpec("reencrypt"), args, false, &common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "dry-run":
			dryRun = occ.BoolVal
			return nil
		case "store":
			store = strings.TrimSpace(occ.Value)
			return nil
		case "expected-generation":
			n, pErr := clikit.ParseNonNegUint64("--expected-generation", occ.Value)
			if pErr == nil {
				expGen = algebraic.Some(n)
			}
			return pErr
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
	})
	if err != nil || common.ShowHelp {
		return VaultReencryptParsed{Common: common}, err
	}
	reencReq, err := engine.NewVaultReencryptRequest(engine.VaultReencryptRequestSpec{ExpectedGeneration: expGen, DryRun: dryRun})
	if err != nil {
		return VaultReencryptParsed{Common: common}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	subject := "vault"
	if store != "" {
		subject = store
	}
	prompt, err := NewVaultSecretPrompt(i18n.KeyInteractVaultReencryptTitle, i18n.KeyInteractVaultReencryptPrompt, subject)
	if err != nil {
		return VaultReencryptParsed{Common: common}, err
	}
	return VaultReencryptParsed{
		Common: common,
		Store:  store,
		Req:    engine.InteractiveVaultReencryptRequest{Store: store, Request: reencReq, Prompt: algebraic.Some(prompt), ScopeSummary: "vault reencrypt " + subject},
	}, nil
}

// VaultDirOpParsed 保存 `creds clone` / `creds restore` 解析后的通用标志与目标目录参数。
type VaultDirOpParsed struct {
	Common   clikit.CommonFlags
	Store    string
	DirRaw   string
	BoolFlag bool
}

// ParseVaultDirOpArgs 委托 cliflag.Parse(spec, args) 解析 `creds clone`（--dest / --overwrite）或 `creds restore`（--src / --force）。
func ParseVaultDirOpArgs(spec cliflag.CommandSpec, args []string, dirFlag, boolFlag string) (VaultDirOpParsed, error) {
	var out VaultDirOpParsed
	_, err := ParseSpecFlags(spec, args, false, &out.Common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "store":
			out.Store = strings.TrimSpace(occ.Value)
		case dirFlag:
			out.DirRaw = strings.TrimSpace(occ.Value)
		case boolFlag:
			out.BoolFlag = occ.BoolVal
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	return out, err
}
