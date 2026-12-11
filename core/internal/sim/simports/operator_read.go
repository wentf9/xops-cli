package simports

import (
	"bytes"
	"context"
	"io/fs"
	"path"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type OperatorReadFS struct {
	simBase
	tree *memtree.Tree
}

func NewOperatorReadFS() *OperatorReadFS {
	return &OperatorReadFS{simBase: newSimBase(), tree: memtree.New(nil, false, 0o755)}
}

func (o *OperatorReadFS) PutFile(p pathalg.LocalSourcePath, data []byte) error {
	return o.putNode(p, true, &memtree.Node{Kind: ports.RemoteFileRegular, Mode: 0o600, Data: bytes.Clone(data)})
}
func (o *OperatorReadFS) PutSymlink(linkPath, targetPath pathalg.LocalSourcePath) error {
	return o.putNode(linkPath, targetPath.IsValid(), &memtree.Node{Kind: ports.RemoteFileSymlink, Mode: fs.ModeSymlink | 0o777, Target: memtree.NormPath(targetPath.String())})
}

func (o *OperatorReadFS) RemoveFile(p pathalg.LocalSourcePath) error {
	if err := o.check(context.Background(), "", p.IsValid()); err != nil {
		return err
	}
	o.tree.Mu.Lock()
	defer o.tree.Mu.Unlock()
	abs := memtree.NormPath(p.String())
	node, ok := o.tree.Nodes[abs]
	if !ok {
		return ports.ErrNotFound
	}
	if abs == "/" || node.Kind == ports.RemoteFileDir {
		return ports.ErrNotRegularFile
	}
	delete(o.tree.Nodes, abs)
	return nil
}
func (o *OperatorReadFS) putNode(p pathalg.LocalSourcePath, ok bool, node *memtree.Node) error {
	if err := o.check(context.Background(), "", p.IsValid(), ok); err != nil {
		return err
	}
	o.tree.Mu.Lock()
	abs := memtree.NormPath(p.String())
	_ = o.tree.MkdirAllLocked(path.Dir(abs), 0o755, false)
	o.tree.Nodes[abs] = node
	o.tree.Mu.Unlock()
	return nil
}

//xops:syncclosure
//xops:borrowed
func (o *OperatorReadFS) WithOperatorRead(ctx context.Context, srcPath pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, fn func(r ports.BoundedReadHandle, size int64) error) error {
	if err := o.checkFn(ctx, fn != nil, "opread.open", srcPath.IsValid(), policy.AllowsOperatorRead()); err != nil {
		return err
	}
	follow := policy.AllowsOperatorFollow()
	o.tree.Mu.Lock()
	_, node, err := o.tree.WalkPathLocked(memtree.NormPath(srcPath.String()), follow, follow, !follow)
	var data []byte
	if err == nil && node.Kind != ports.RemoteFileRegular {
		err = ports.ErrNotRegularFile
	} else if err == nil {
		data = bytes.Clone(node.Data)
	}
	o.tree.Mu.Unlock()
	if err != nil {
		return err
	}
	r, expire := memtree.NewScopedReader(data, 0)
	defer expire()
	return fn(r, int64(len(data)))
}
