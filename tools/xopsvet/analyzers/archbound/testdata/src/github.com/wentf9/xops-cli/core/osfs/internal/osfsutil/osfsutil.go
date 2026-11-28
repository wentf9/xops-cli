package osfsutil

import (
	"io/fs"
	"net"    // want "core/osfs/internal/\\*\\* 纯辅助层禁止导入系统、网络或高危标准库 \"net\""
	"os"     // want "core/osfs/internal/\\*\\* 纯辅助层禁止导入系统、网络或高危标准库 \"os\""
	"unsafe" // want "core/osfs/internal/\\*\\* 纯辅助层禁止导入系统、网络或高危标准库 \"unsafe\""

	"example.com/thirdparty" // want "当前架构层禁止导入外部第三方包"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/osfs" // want "架构边界违规：当前层禁止导入"
	"github.com/wentf9/xops-cli/core/ports"
)

func Touch() {
	var _ fs.FileMode
	var _ algebraic.Duration
	var _ ports.ScopedRootFS
	_ = net.ErrClosed
	_ = os.ErrNotExist
	_ = unsafe.Sizeof(0)
	_ = thirdparty.Flag
	_ = osfs.LocalFS{}
}
