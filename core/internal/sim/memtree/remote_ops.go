package memtree

import (
	"bytes"
	"cmp"
	"io/fs"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func BuildRemoteStat(p pathalg.RemotePath, n *Node) (out ports.RemoteFileStat, err error) {
	anc, err := ports.NewRemoteFileAnchor(n.Kind, true, 1, n.Ino)
	if err != nil {
		return out, err
	}
	return ports.NewRemoteFileStat(ports.RemoteFileStatSpec{Path: p, Size: n.EffectiveStatSize(), Mode: n.Mode, ModTime: n.ModTime, Anchor: anc})
}

func (t *Tree) VerifyAnchorLocked(key string, expected ports.RemoteFileAnchor) error {
	if ex := t.Nodes[key]; ex != nil {
		if obs, err := ports.NewRemoteFileAnchor(ex.Kind, true, 1, ex.Ino); err == nil && expected.Matches(obs) {
			return nil
		}
	}
	return ports.ErrRemoteAnchorMismatch
}

func (t *Tree) ReadRemoteChunkLocked(key string, offset, length int64) ([]byte, bool, error) {
	_, node, err := t.WalkPathLocked(key, true, true, false)
	if err != nil {
		return nil, false, err
	}
	if node.Kind == ports.RemoteFileDir {
		return nil, false, ports.ErrRemoteIsDir
	}
	if node.Kind != ports.RemoteFileRegular {
		return nil, false, ports.ErrNotRegularFile
	}
	if length == 0 {
		return nil, false, nil
	}
	if offset >= int64(len(node.Data)) {
		return nil, true, nil
	}
	avail := node.Data[offset:]
	if int64(len(avail)) > length {
		return bytes.Clone(avail[:length]), false, nil
	}
	return bytes.Clone(avail), int64(len(avail)) < length, nil
}

func (t *Tree) CheckRemoteWriteTargetLocked(rawKey string, spec ports.RemoteWriteSpec) (string, error) {
	key, err := t.ResolveParentLocked(rawKey, true, false)
	if err != nil {
		return "", err
	}
	if ex := t.Nodes[key]; ex != nil && spec.NoClobber() {
		return "", ports.ErrAlreadyExists
	} else if ex != nil && ex.Kind == ports.RemoteFileDir {
		return "", ports.ErrRemoteIsDir
	}
	if anc, ok := spec.ExpectedAnchor().Get(); ok {
		return key, t.VerifyAnchorLocked(key, anc)
	}
	return key, nil
}

func (t *Tree) WriteRemoteChunkLocked(rawKey string, offset int64, chunk []byte) error {
	key, err := t.ResolveParentLocked(rawKey, true, false)
	if err != nil {
		return err
	}
	n := t.Nodes[key]
	if n == nil {
		n = &Node{Kind: ports.RemoteFileRegular, Mode: 0o600, Ino: t.AllocInoLocked()}
		t.Nodes[key] = n
	} else if n.Kind != ports.RemoteFileRegular {
		return ports.ErrNotRegularFile
	}
	n.Data, n.ModTime = GrowBytes(n.Data, offset+int64(len(chunk))), t.Now()
	copy(n.Data[offset:], chunk)
	return nil
}

func (t *Tree) RenameRemoteLocked(rawOld, rawNew string, spec ports.RemoteRenameSpec) error {
	if !spec.IsValid() {
		return ports.ErrInvalidArgument
	}
	oldKey, e1 := t.ResolveParentLocked(rawOld, true, false)
	newKey, e2 := t.ResolveParentLocked(rawNew, true, false)
	if err := cmp.Or(e1, e2); err != nil {
		return err
	}
	if oldKey == "/" || newKey == "/" {
		return ports.ErrPermissionDenied
	}
	src := t.Nodes[oldKey]
	if src == nil {
		return ports.ErrNotFound
	}
	if err := t.validateRemoteRenameLocked(oldKey, newKey, src, spec); err != nil {
		return err
	}
	if oldKey != newKey {
		t.RelocateSubtreeLocked(oldKey, newKey, src)
	}
	return nil
}

func (t *Tree) validateRemoteRenameLocked(oldKey, newKey string, src *Node, spec ports.RemoteRenameSpec) error {
	if src.Kind == ports.RemoteFileDir && strings.HasPrefix(newKey, oldKey+"/") {
		return ports.ErrInvalidArgument
	}
	dst := t.Nodes[newKey]
	if spec.NoClobber() && dst != nil && oldKey != newKey {
		return ports.ErrAlreadyExists
	}
	if anc, ok := spec.ExpectedAnchor().Get(); ok {
		if err := t.VerifyAnchorLocked(newKey, anc); err != nil {
			return err
		}
	}
	switch {
	case dst == nil || oldKey == newKey:
		return nil
	case src.Kind != ports.RemoteFileDir && dst.Kind == ports.RemoteFileDir:
		return ports.ErrRemoteIsDir
	case src.Kind == ports.RemoteFileDir && (dst.Kind != ports.RemoteFileDir || t.HasChildrenLocked(newKey)):
		return ports.ErrInvalidArgument
	default:
		return nil
	}
}

func (t *Tree) ChmodRemoteLocked(key string, perm fs.FileMode) error {
	_, node, err := t.WalkPathLocked(key, true, true, false)
	if err != nil {
		return err
	}
	node.Mode = (node.Mode &^ fs.ModePerm) | perm
	node.ModTime = t.Now()
	return nil
}

func (t *Tree) ChtimesRemoteLocked(key string, atime, mtime time.Time) error {
	if !isValidRFC3339Time(atime) || !isValidRFC3339Time(mtime) {
		return ports.ErrInvalidArgument
	}
	_, node, err := t.WalkPathLocked(key, true, true, false)
	if err != nil {
		return err
	}
	node.ModTime = mtime.UTC().Round(0)
	return nil
}

func (t *Tree) RemoveRemoteFileLocked(abs string) error {
	if abs == "/" {
		return ports.ErrRemoteIsDir
	}
	key, err := t.ResolveParentLocked(abs, true, false)
	if err != nil {
		return err
	}
	node := t.Nodes[key]
	if node == nil {
		return ports.ErrNotFound
	}
	if node.Kind == ports.RemoteFileDir {
		return ports.ErrRemoteIsDir
	}
	delete(t.Nodes, key)
	return nil
}

func (t *Tree) RemoveRemoteDirLocked(abs string) error {
	if abs == "/" {
		return ports.ErrPermissionDenied
	}
	key, err := t.ResolveParentLocked(abs, true, false)
	if err != nil {
		return err
	}
	node := t.Nodes[key]
	if node == nil {
		return ports.ErrNotFound
	}
	if node.Kind != ports.RemoteFileDir || t.HasChildrenLocked(key) {
		return ports.ErrInvalidArgument
	}
	delete(t.Nodes, key)
	return nil
}
