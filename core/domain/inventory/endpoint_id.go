package inventory

import (
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

func DeriveNodeIDFromTemplate(current NodeID, oldUser option.Username, oldEP netaddr.Endpoint, newUser option.Username, newEP netaddr.Endpoint) (NodeID, bool) {
	if !current.IsValid() || !oldEP.IsValid() || !newEP.IsValid() {
		return NodeID{}, false
	}
	cand, ok := deriveNodeIDFromTemplateRaw(
		current.String(), oldUser.String(), oldEP.Host().String(), oldEP.Port(),
		newUser.String(), newEP.Host().String(), newEP.Port(),
	)
	if !ok {
		return NodeID{}, false
	}
	return tryParseNodeID(cand)
}

func DeriveSyncedNodeID(current NodeID, oldUser option.Username, oldEP netaddr.Endpoint, newUser option.Username, newEP netaddr.Endpoint) (NodeID, bool) {
	next, ok := DeriveNodeIDFromTemplate(current, oldUser, oldEP, newUser, newEP)
	if !ok || next.Equal(current) {
		return NodeID{}, false
	}
	return next, true
}

func DeriveSyncedHostID(current HostID, oldNodeID, newNodeID NodeID, oldEP, newEP netaddr.Endpoint) (HostID, bool) {
	if !current.IsValid() {
		return HostID{}, false
	}
	oldH, oldP := endpointParts(oldEP)
	newH, newP := endpointParts(newEP)
	cand, ok := deriveSyncedHostIDRaw(current.String(), oldNodeID.String(), newNodeID.String(), oldH, oldP, newH, newP)
	if !ok || cand == current.String() {
		return HostID{}, false
	}
	return tryParseHostID(cand)
}

func DeriveSyncedIdentityID(current IdentityID, oldNodeID, newNodeID NodeID, oldUser option.Username, oldEP netaddr.Endpoint, newUser option.Username, newEP netaddr.Endpoint) (IdentityID, bool) {
	if !current.IsValid() {
		return IdentityID{}, false
	}
	oldH, oldP := endpointParts(oldEP)
	newH, newP := endpointParts(newEP)
	cand, ok := deriveSyncedIdentityIDRaw(
		current.String(), oldNodeID.String(), newNodeID.String(),
		oldUser.String(), oldH, oldP, newUser.String(), newH, newP,
	)
	if !ok || cand == current.String() {
		return IdentityID{}, false
	}
	return tryParseIdentityID(cand)
}

func DetectNodeIDEndpointMismatch(id NodeID, user option.Username, ep netaddr.Endpoint) (string, bool) {
	if !id.IsValid() || !ep.IsValid() {
		return "", false
	}
	return detectNodeIDEndpointMismatchRaw(id.String(), user.String(), ep.Host().String(), ep.Port())
}

func endpointParts(ep netaddr.Endpoint) (string, uint16) {
	if !ep.IsValid() {
		return "", 0
	}
	return ep.Host().String(), ep.Port()
}
