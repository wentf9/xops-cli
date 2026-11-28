package winpipe

import (
	"net"
	"os"
	"unsafe" // want "core/osfs/internal/winpipe 禁止导入受限标准库 \"unsafe\""

	"github.com/wentf9/xops-cli/core/osfs" // want "架构边界违规：当前层禁止导入"
)

func ValidAndInvalidWinPipeNet() error {
	var _ net.Addr
	_ = net.ErrClosed
	_ = os.ErrDeadlineExceeded
	_ = unsafe.Sizeof(0)
	_ = osfs.LocalFS{}
	_, err := net.Dial("tcp", "127.0.0.1:80") // want "禁止使用 net.Dial"
	return err
}
