package inventory

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

// 目标解析请求与不可变结果类型复用统一解析层 core/internal/usecase/resolver 定义（零拷贝别名）。
type (
	ResolveTargetRequest       = resolver.ResolveTargetRequest
	ResolveStagedTargetRequest = resolver.ResolveStagedTargetRequest
	ResolvedTarget             = resolver.ResolvedTarget
)

type resolvedLeafMeta struct {
	nodeLabel                           string
	origin                              inventory.NodeOrigin
	aliases                             []inventory.Alias
	tags                                []inventory.Tag
	profileTags                         []inventory.Tag
	hostID                              algebraic.Option[inventory.HostID]
	hostAliases                         []inventory.Alias
	hostTags                            []inventory.Tag
	matchedAdHocProfile                 algebraic.Option[inventory.ProfileID]
	matchedAdHocProfileProvidesIdentity bool
	nodeExecution                       algebraic.Option[execution.LaunchProfile]
	privilege                           algebraic.Option[inventory.PrivilegePolicy]
	privilegePasswordRef                algebraic.Option[secret.Ref]
	policy                              option.EffectivePolicy
}
