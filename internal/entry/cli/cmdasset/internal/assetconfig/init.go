package assetconfig

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type initParsedArgs struct {
	storeMode  string
	storeSet   bool
	unlockMode string
	unlockSet  bool
	keyFile    string
	keyFileRaw string
	keyFileSet bool
	force      bool
}

func RunInit(ctx context.Context, rt *clikit.Runtime, args []string, helpFn func(*i18n.Localizer) string) int {
	spec := assetfmt.ConfigLeafSpec("init")
	var (
		common clikit.CommonFlags
		parsed initParsedArgs
	)
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &common, func(occ cliflag.Occurrence) error {
		return applyInitOccurrence(occ, &parsed)
	})
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpFn)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	req, err := buildConfigInitRequest(rt, parsed, jsonOut)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	if rt.Hooks.InitConfig == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "InitConfig")))
	}
	res, err := rt.Hooks.InitConfig(ctx, req)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	res.OK = true
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, res, func(w io.Writer) {
		renderConfigInitText(loc, rt.StdoutStyle(false), w, res)
	})
}

func applyInitOccurrence(occ cliflag.Occurrence, out *initParsedArgs) error {
	switch occ.ID {
	case "store":
		out.storeMode = strings.ToLower(strings.TrimSpace(occ.Value))
		out.storeSet = true
	case "unlock":
		out.unlockMode = strings.ToLower(strings.TrimSpace(occ.Value))
		out.unlockSet = true
	case "key-file":
		out.keyFileRaw = occ.Value
		out.keyFile = strings.TrimSpace(occ.Value)
		out.keyFileSet = true
	case "force":
		out.force = occ.BoolVal
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return nil
}

func buildConfigInitRequest(rt *clikit.Runtime, parsed initParsedArgs, jsonOut bool) (clikit.ConfigInitRequest, error) {
	storeMode := parsed.storeMode
	if !parsed.storeSet {
		storeMode = "auto"
	}
	switch storeMode {
	case "auto", "os_keychain", "offline":
	default:
		return clikit.ConfigInitRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--store"), i18n.Str("allowed", "auto|os_keychain|offline"), i18n.BoundStr("value", storeMode))
	}
	unlockMode := parsed.unlockMode
	if parsed.unlockSet {
		switch unlockMode {
		case "passphrase", "key_file":
		default:
			return clikit.ConfigInitRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
				i18n.Str("flag", "--unlock"), i18n.Str("allowed", "passphrase|key_file"), i18n.BoundStr("value", unlockMode))
		}
	}
	if parsed.keyFileSet && parsed.keyFile == "" {
		return clikit.ConfigInitRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue,
			i18n.Str("flag", "--key-file"), i18n.BoundStr("value", parsed.keyFileRaw))
	}
	if storeMode == "os_keychain" && parsed.unlockSet {
		return clikit.ConfigInitRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigInitFlagConflict,
			i18n.Str("flag", "--unlock"), i18n.Str("other", "--store os_keychain"))
	}
	if storeMode == "os_keychain" && parsed.keyFileSet {
		return clikit.ConfigInitRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigInitFlagConflict,
			i18n.Str("flag", "--key-file"), i18n.Str("other", "--store os_keychain"))
	}
	if unlockMode == "passphrase" && parsed.keyFileSet {
		return clikit.ConfigInitRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigInitFlagConflict,
			i18n.Str("flag", "--key-file"), i18n.Str("other", "--unlock passphrase"))
	}
	if parsed.keyFileSet && unlockMode == "" {
		unlockMode = "key_file"
	}
	return clikit.ConfigInitRequest{
		Store:      storeMode,
		UnlockMode: unlockMode,
		KeyFile:    parsed.keyFile,
		Force:      parsed.force,
		JSONOut:    jsonOut,
		Locale:     rt.EffectiveLocale(),
		Stdin:      rt.Stdin,
		Stdout:     rt.Stdout,
		Stderr:     rt.Stderr,
		ColorMode:  rt.EffectiveColorMode(),
	}, nil
}

func renderConfigInitText(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, res clikit.ConfigInitResult) {
	msgKey := i18n.KeyCLIConfigInitWritten
	if res.Overwritten {
		msgKey = i18n.KeyCLIConfigInitOverwritten
	}
	headline := loc.T(msgKey,
		i18n.BoundStr("path", res.Path),
		i18n.BoundStr("store", res.DefaultStore),
		i18n.BoundStr("kind", res.StoreKind),
	)
	_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, headline))
	if res.StoreKind == "offline_aead" {
		renderOfflineInitDetails(loc, st, w, res)
		return
	}
	if res.StoreKind == "os_keychain" && !res.KeychainAvailable {
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, loc.T(i18n.KeyCLIConfigInitKeychainWarn)))
		return
	}
	_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleHint, loc.T(i18n.KeyCLIConfigInitNextStep)))
}

func renderOfflineInitDetails(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, res clikit.ConfigInitResult) {
	if !res.VaultInitialized && !res.VaultAlreadyInitialized {
		if res.FallbackUsed {
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, loc.T(i18n.KeyCLIConfigInitFallbackNote)))
		} else {
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleHint, loc.T(i18n.KeyCLIConfigInitOfflineHint)))
		}
		return
	}
	mode := strings.TrimSpace(res.UnlockMode)
	if mode == "" {
		mode = "passphrase"
	}
	if res.VaultAlreadyInitialized {
		msg := loc.T(i18n.KeyCLIConfigInitVaultPreserved, i18n.BoundStr("mode", mode))
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleInfo, msg))
	} else if res.VaultInitialized {
		msg := loc.T(i18n.KeyCLIConfigInitVaultReady, i18n.BoundStr("mode", mode))
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, msg))
	}
	if strings.TrimSpace(res.KeyFilePath) != "" {
		if res.KeyFileCreated {
			msg := loc.T(i18n.KeyCLIConfigInitKeyFileCreated, i18n.BoundStr("path", res.KeyFilePath))
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, msg))
		} else {
			msg := loc.T(i18n.KeyCLIConfigInitKeyFileReused, i18n.BoundStr("path", res.KeyFilePath))
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleInfo, msg))
		}
	}
	if res.SessionUnlocked {
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleInfo, loc.T(i18n.KeyCLIConfigInitSessionUnlocked)))
	}
	_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleHint, loc.T(i18n.KeyCLIConfigInitNextStep)))
}
