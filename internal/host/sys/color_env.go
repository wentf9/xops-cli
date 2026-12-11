package sys

import (
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func DetectColorEnv(env ports.EnvPort) termstyle.EnvSnapshot {
	if env == nil {
		return termstyle.EnvSnapshot{}
	}
	return termstyle.EnvSnapshot{
		XopsColor:     lookupEnvValue(env, "XOPS_COLOR"),
		NoColor:       lookupEnvValue(env, "NO_COLOR"),
		ForceColor:    lookupEnvValue(env, "FORCE_COLOR"),
		CLIColor:      lookupEnvValue(env, "CLICOLOR"),
		CLIColorForce: lookupEnvValue(env, "CLICOLOR_FORCE"),
		Term:          lookupEnvValue(env, "TERM"),
		ColorTerm:     lookupEnvValue(env, "COLORTERM"),
		WTSession:     lookupEnvValue(env, "WT_SESSION"),
		TermProgram:   lookupEnvValue(env, "TERM_PROGRAM"),
	}
}
