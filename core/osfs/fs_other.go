//go:build !unix && !windows

package osfs

import (
	"context"
	"io/fs"
	"net"
	"os"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	socketFileID   struct{}
	socketDirToken struct{}
)

func errUnsupportedPeer() (PeerCred, error) {
	return algebraic.Zero[PeerCred](), osfsutil.WrapS(ErrUnauthorizedPeer, ErrUnsupportedPeerCred)
}
func sameSocketFileID(_, _ socketFileID) bool      { return false }
func mapRootOpenErrorOS(_ string, err error) error { return osfsutil.MapOSError(err) }

func HostLocalPathFlavor() pathalg.LocalPathFlavor { return pathalg.LocalPathFlavorWindows }

func localPathToNativeOS(pathalg.LocalPathKind, string) (string, error) {
	return "", ports.ErrUnsupported
}
func openLeafInRootOS(*os.Root, pathalg.LocalRootedDest, rootLeafOp, fs.FileMode) (*os.File, error) {
	return nil, ports.ErrUnsupported
}
func openVerifiedPrivateFileOS(*os.Root, pathalg.LocalRootedDest, ports.ReadLimits) (*os.File, int64, error) {
	return nil, 0, ports.ErrUnsupported
}
func ensureDirOS(string, fs.FileMode) error { return ports.ErrUnsupported }
func openOperatorReadOS(string, pathalg.SymlinkPolicy) (*os.File, int64, error) {
	return nil, 0, ports.ErrUnsupported
}
func tryLockFileOS(*os.File, bool) error                                 { return ports.ErrUnsupported }
func unlockFileOS(*os.File) error                                        { return ports.ErrUnsupported }
func syncRootParentDirOS(*os.Root, pathalg.LocalRootedDest) error        { return ports.ErrUnsupported }
func mkdirSegmentInRootOS(*os.Root, []string, string, fs.FileMode) error { return ports.ErrUnsupported }
func maxUnixSocketPathBytesOS() int                                      { return 103 }
func validateControlSocketPathOS(string) (ControlSocketPath, error) {
	return algebraic.Zero[ControlSocketPath](), ports.ErrUnsupported
}
func inspectSocketEntryOS(string) (socketFileID, SocketProbeStatus, error) {
	return socketFileID{}, SocketProbeUnknown, ports.ErrUnsupported
}
func verifySocketTargetBeforeDialOS(string) error { return ports.ErrUnsupported }
func isConnRefusedOS(error) bool                  { return false }
func isAddrInUseOS(error) bool                    { return false }
func isSocketUnlinkRetryableOS(error) bool        { return false }
func withSocketDirLockConfinedOS(context.Context, string, string, bool, func(socketDirToken) error) error {
	return ports.ErrUnsupported
}
func disableUnixListenerAutoUnlinkOS(*net.UnixListener) {}
func listenSocketLockedOS(context.Context, ControlSocketPath, resolvedSocketSlotOptions, socketDirToken) (*net.UnixListener, socketFileID, error) {
	return nil, socketFileID{}, ports.ErrUnsupported
}
func queryPeerCredFD(uintptr) (PeerCred, error)         { return errUnsupportedPeer() }
func verifyPeerCurrentUserFD(uintptr) (PeerCred, error) { return errUnsupportedPeer() }
func probePhysicalNodeOS(string) (osfsutil.PhysicalNodeProbe, error) {
	return osfsutil.PhysicalNodeProbe{}, ports.ErrUnsupported
}
func tightenOwnerOnlyOS(string, algebraic.Option[pathalg.LocalRootedDest]) error {
	return ports.ErrUnsupported
}

func OpenNullDevice() (*os.File, error) { return nil, ports.ErrUnsupported }
