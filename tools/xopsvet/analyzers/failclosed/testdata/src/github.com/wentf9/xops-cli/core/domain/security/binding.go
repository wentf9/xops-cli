package security

// OperationBindingSpec 为 analysistest 提供的最小桩定义，用于校验 binding_guard 静态守卫。
type OperationBindingSpec struct {
	Capability string
	Tool       string
	Action     string
	NodeID     string
	NodeIDs    []string
	Endpoint   string
	PlanDigest string
}
