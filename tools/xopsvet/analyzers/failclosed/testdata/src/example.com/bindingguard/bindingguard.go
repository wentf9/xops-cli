package bindingguard

import "github.com/wentf9/xops-cli/core/domain/security"

func badNodeIDWithPlanDigest(nodeID, pd string) security.OperationBindingSpec {
	return security.OperationBindingSpec{ // want "不得遗漏 NodeIDs"
		Tool:       "ssh",
		Action:     "exec",
		NodeID:     nodeID,
		PlanDigest: pd,
	}
}

func badNodeIDWithEndpoint(nodeID, ep string) security.OperationBindingSpec {
	return security.OperationBindingSpec{ // want "不得遗漏 NodeIDs"
		Tool:     "ssh",
		Action:   "exec",
		NodeID:   nodeID,
		Endpoint: ep,
	}
}

func badNodeIDWithNilNodeIDs(nodeID, ep, pd string) security.OperationBindingSpec {
	return security.OperationBindingSpec{ // want "不得遗漏 NodeIDs"
		Tool:       "ssh",
		Action:     "exec",
		NodeID:     nodeID,
		NodeIDs:    nil,
		Endpoint:   ep,
		PlanDigest: pd,
	}
}

func goodWithGateNodeIDs(nodeID string, nodeIDs []string, ep, pd string) security.OperationBindingSpec {
	return security.OperationBindingSpec{
		Tool:       "mux_native",
		Action:     "native_exec",
		NodeID:     nodeID,
		NodeIDs:    nodeIDs,
		Endpoint:   ep,
		PlanDigest: pd,
	}
}

func goodForBindPlanTarget() security.OperationBindingSpec {
	return security.OperationBindingSpec{
		Tool:   "ssh",
		Action: "exec",
	}
}

func goodControlPlaneNodeOnly(nodeID string) security.OperationBindingSpec {
	return security.OperationBindingSpec{
		Tool:   "nodes",
		Action: "resolve",
		NodeID: nodeID,
	}
}

func goodBatchNodeIDsOnly(nodeIDs []string, pd string) security.OperationBindingSpec {
	return security.OperationBindingSpec{
		Tool:       "scp",
		Action:     "batch_upload",
		NodeIDs:    nodeIDs,
		PlanDigest: pd,
	}
}
