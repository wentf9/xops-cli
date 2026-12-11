package transform

import (
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

func transformSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	_ ConfigTransformOptions,
	lookup xformutil.ProxyJumpLookup,
	rep *reportBuilder,
) (*yamlcodec.OptionLayerDTO, []xformutil.ProxyJumpRewriteIssue, error) {
	dto, issues, findings, err := runTransformSSHOptions(scope, legacyOpts, lookup, ErrTransformFailed)
	recordOptTransformFindings(findings, rep)
	return dto, issues, err
}

func transformNodeSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	_ ConfigTransformOptions,
	lookup xformutil.ProxyJumpLookup,
	rep *reportBuilder,
) (*yamlcodec.OptionLayerDTO, option.ProxyRoute, []xformutil.ProxyJumpRewriteIssue, error) {
	dto, promotedProxy, issues, findings, err := runTransformNodeSSHOptions(scope, legacyOpts, lookup, ErrTransformFailed)
	recordOptTransformFindings(findings, rep)
	return dto, promotedProxy, issues, err
}

func composeNodeProxyDTO(primaryDTO *yamlcodec.ProxyRouteDTO, optRoute option.ProxyRoute) (*yamlcodec.ProxyRouteDTO, bool, error) {
	return runComposeNodeProxyDTO(primaryDTO, optRoute, ErrTransformFailed)
}

func recordOptTransformFindings(findings []optTransformFinding, rep *reportBuilder) {
	for _, f := range findings {
		if f.IgnoredField {
			rep.add(SeverityWarning, IncompatIgnoredField, f.Path, f.Message)
			continue
		}
		rep.add(SeverityBlocking, IncompatInvalidReference, f.Path, f.Message)
	}
}
