package xfrrelay

import (
	"context"
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

func WrapRelaySourceErr(target string, path pathalg.RemotePath, err error) error {
	if err == nil || hasRelaySideErr(err) {
		return err
	}
	if target == "" {
		target = "source"
	}
	return domi18n.Wrap(err, domi18n.KeyUCTransferRelaySourceFailed,
		domi18n.BoundStr("target", target), domi18n.BoundStr("path", path.String()))
}

func WrapRelayDestErr(ctx context.Context, dstRFS ports.RemoteFSPort, target string, path pathalg.RemotePath, err error) error {
	if err == nil || hasRelaySideErr(err) {
		return err
	}
	if target == "" {
		target = "destination"
	}
	if errors.Is(err, ports.ErrNotFound) && dstRFS != nil && path.IsValid() {
		parent := path.Dir()
		if parent.IsValid() && !parent.Equal(path) && parent.String() != "." && !parent.IsRoot() && !parent.IsWindowsDriveRoot() {
			if _, statErr := dstRFS.Stat(ctx, parent); errors.Is(statErr, ports.ErrNotFound) {
				return domi18n.Wrap(err, domi18n.KeyUCTransferRelayDestParentMissing,
					domi18n.BoundStr("target", target), domi18n.BoundStr("path", path.String()), domi18n.BoundStr("parent", parent.String()))
			}
		}
	}
	return domi18n.Wrap(err, domi18n.KeyUCTransferRelayDestFailed,
		domi18n.BoundStr("target", target), domi18n.BoundStr("path", path.String()))
}

func hasRelaySideErr(err error) bool {
	return domi18n.HasErrorID(err, domi18n.KeyUCTransferRelaySourceFailed) ||
		domi18n.HasErrorID(err, domi18n.KeyUCTransferRelayDestFailed) ||
		domi18n.HasErrorID(err, domi18n.KeyUCTransferRelayDestParentMissing)
}

func relayTargetLabel(nodeID string, hop plan.HopSpec) string {
	if nodeID != "" {
		return nodeID
	}
	if hop.IsValid() {
		return hop.Endpoint().String()
	}
	return "remote"
}
