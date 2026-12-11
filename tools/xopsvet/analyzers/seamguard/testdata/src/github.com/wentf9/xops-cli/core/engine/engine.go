package engine

type InventoryFacade struct{}
type SessionFacade struct{}

type Engine struct {
	inv  InventoryFacade
	sess SessionFacade
}

func (e *Engine) Inventory() *InventoryFacade { return &e.inv }
func (e *Engine) Session() *SessionFacade     { return &e.sess }

func (*SessionFacade) InteractiveSSH()            {}
func (*SessionFacade) StartControlMaster()        {}
func (*SessionFacade) ActivateSSHPolicyForwards() {}
func (*InventoryFacade) UpsertManagedNodeBundle() {}
