package memtree

import (
	"bytes"
	"path"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func (n *Node) EffectiveStatSize() int64 {
	if n == nil {
		return 0
	}
	if n.ReportedSize > 0 {
		return n.ReportedSize
	}
	return int64(len(n.Data))
}

func (t *Tree) SetWinSFTPMode(cwd pathalg.RemotePath) error {
	if !cwd.IsValid() {
		return ports.ErrInvalidArgument
	}
	winAbs, ok := cwd.AsSFTPWindowsAbs()
	if !ok {
		return ports.ErrInvalidArgument
	}
	if err := pathalg.ValidateWinSFTPCallerPathWithSentinel(winAbs, ports.ErrInvalidArgument); err != nil {
		return err
	}
	canon := winAbs.String()
	t.Mu.Lock()
	defer t.Mu.Unlock()
	if err := t.MkdirAllLocked(canon, 0o755, true); err != nil {
		return err
	}
	t.WinCWD = canon
	return nil
}

func (t *Tree) SetReportedStatSizeLocked(key string, reportedSize int64) error {
	if reportedSize < 0 {
		return ports.ErrInvalidArgument
	}
	_, node, err := t.WalkPathLocked(key, true, true, false)
	if err != nil {
		return err
	}
	if node.Kind != ports.RemoteFileRegular {
		return ports.ErrNotRegularFile
	}
	node.ReportedSize = reportedSize
	return nil
}

func (t *Tree) ResolveRemotePathLocked(p pathalg.RemotePath) (string, error) {
	if t.WinCWD == "" {
		return NormPath(p.String()), nil
	}
	if err := pathalg.ValidateWinSFTPCallerPathWithSentinel(p, ports.ErrInvalidArgument); err != nil {
		return "", err
	}
	raw := p.String()
	if raw == "." {
		return t.WinCWD, nil
	}
	if winAbs, ok := p.AsSFTPWindowsAbs(); ok {
		return winAbs.String(), nil
	}
	if strings.HasPrefix(raw, "/") {
		return NormPath(raw), nil
	}
	return path.Clean(t.WinCWD + "/" + raw), nil
}

// Defer size enforcement to actual bytes read on non-Win32 /sys/ files whose Stat reports page-aligned pseudo-sizes.
func (t *Tree) ReadRemoteRegularLocked(key string, limits ports.ReadLimits) ([]byte, error) {
	resolved, node, err := t.WalkPathLocked(key, true, true, false)
	if err != nil {
		return nil, err
	}
	switch {
	case node.Kind == ports.RemoteFileDir:
		return nil, ports.ErrRemoteIsDir
	case node.Kind != ports.RemoteFileRegular:
		return nil, ports.ErrNotRegularFile
	}
	statSize := node.EffectiveStatSize()
	if statSize > limits.MaxBytes() {
		resolvedPath, pErr := pathalg.ParseRemotePath(resolved)
		allowDeferred := pErr == nil && t.WinCWD == "" &&
			pathalg.IsLinuxSysFSPath(resolvedPath) &&
			pathalg.IsSysFSPageSize(statSize)
		if !allowDeferred {
			return nil, ports.ErrLimitExceeded
		}
	}
	if int64(len(node.Data)) > limits.MaxBytes() {
		return nil, ports.ErrLimitExceeded
	}
	return bytes.Clone(node.Data), nil
}
