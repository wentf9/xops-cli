package clikit

type SSHClient interface {
	StartControlMaster()
}

type InventoryClient interface {
	UpsertManagedNodeBundle()
}

type NodeMutationClient interface {
	UpsertManagedNodeBundle()
}
