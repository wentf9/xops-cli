package sftpshell

import (
	"context"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type transferFlags struct {
	recursive bool
	noClobber bool
	resume    bool
	preserve  bool
	args      []string
}

// parseTransferFlags 解析 put/get 传输命令共享的递归、防覆盖、续传与保留属性选项。
func parseTransferFlags(cmd string, args []string) (transferFlags, error) {
	var f transferFlags
	for _, arg := range args {
		switch arg {
		case "-r", "-R", "--recursive":
			f.recursive = true
		case "-n", "--no-clobber":
			f.noClobber = true
		case "--resume":
			f.resume = true
		case "-p", "--preserve":
			f.preserve = true
		default:
			if strings.HasPrefix(arg, "-") {
				return transferFlags{}, i18n.EF(ErrSyntax, i18n.KeySFTPUnknownOption,
					i18n.Str("cmd", cmd),
					i18n.BoundStr("option", arg),
				)
			}
			f.args = append(f.args, arg)
		}
	}
	return f, nil
}

// cmdPut 执行交互式 SFTP 上传命令，将本地文件或目录经受门控 SCPUpload 上传至远端目标。
func (s *Shell) cmdPut(ctx context.Context, args []string) error {
	f, err := parseTransferFlags("put", args)
	if err != nil {
		return err
	}
	if len(f.args) < 1 || len(f.args) > 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "put [-r] [-n] [--resume] [-p] <local-path> [remote-path]"))
	}
	src, baseName, err := s.buildUploadSource(f.args[0], f.recursive)
	if err != nil {
		return err
	}
	remoteDest, expandDir, err := s.resolvePutRemoteDest(f.args, baseName)
	if err != nil {
		return err
	}
	var res engine.SCPUploadResult
	err = s.runWithProgressStream(ctx, func(runCtx context.Context, stream *events.OperationStream) error {
		var uErr error
		res, uErr = s.eng.SCPUpload(runCtx, engine.SCPUploadRequest{
			RemoteCall:    s.remoteCall(stream),
			Source:        src,
			RemoteDest:    remoteDest,
			Recursive:     f.recursive,
			ExpandIntoDir: expandDir,
			NoClobber:     f.noClobber,
			Resume:        f.resume,
			PreserveMode:  f.preserve,
			PreserveTimes: f.preserve,
			SymlinkPolicy: s.uploadSymlinkPolicy(f.recursive),
		})
		return uErr
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputUploaded,
		i18n.BoundStr("src", f.args[0]),
		i18n.BoundStr("dest", res.RemotePath.String()),
		i18n.Int("files", res.FilesUploaded),
		i18n.Int64("bytes", res.BytesTransferred),
	))
	return nil
}

// buildUploadSource 按模式与递归标志构造满足 core/engine.SCPUpload 不变量的上传源：
//   - ScopedLocalOnly=true：始终锚定于不可变 sandboxRoot（ScopedUploadSource）；
//   - 递归目录上传（put -r）：即便在默认操作员模式也构造 ScopedUploadSource（Engine 仅允许 *os.Root 遍历目录树）；
//   - 单文件操作员上传：构造 OperatorUploadSource。
func (s *Shell) buildUploadSource(rawLocal string, recursive bool) (engine.LocalUploadSource, string, error) {
	if s.scopedLocalOnly {
		rel, err := resolveScopedUploadTarget(s.sandboxSub, rawLocal)
		if err != nil {
			return zeroVal[engine.LocalUploadSource](), "", err
		}
		src, err := engine.NewScopedUploadSource(s.sandboxRoot, rel)
		return src, rel.Base(), err
	}
	srcPath, err := resolveLocalUploadPath(s.localDir, rawLocal)
	if err != nil {
		return zeroVal[engine.LocalUploadSource](), "", err
	}
	if recursive {
		relBase, err := pathalg.ParseLocalRootedDest(srcPath.Base())
		if err != nil {
			return zeroVal[engine.LocalUploadSource](), "", err
		}
		src, err := engine.NewScopedUploadSource(srcPath.Dir(), relBase)
		return src, relBase.Base(), err
	}
	src, err := engine.NewOperatorUploadSource(srcPath, s.symlinkPolicy)
	return src, srcPath.Base(), err
}

func (s *Shell) uploadSymlinkPolicy(recursive bool) pathalg.SymlinkPolicy {
	if recursive && s.symlinkPolicy == pathalg.SymlinkFollowOperatorSource {
		return pathalg.SymlinkReject
	}
	return s.symlinkPolicy
}

func (s *Shell) downloadSymlinkPolicy() pathalg.SymlinkPolicy {
	if s.symlinkPolicy == pathalg.SymlinkFollowOperatorSource {
		return pathalg.SymlinkReject
	}
	return s.symlinkPolicy
}

func (s *Shell) resolvePutRemoteDest(args []string, localBase string) (pathalg.RemotePath, bool, error) {
	if len(args) == 2 {
		dest, err := resolveRemotePath(s.remoteDir, args[1])
		return dest, true, err
	}
	name, err := pathalg.ParseRemoteName(localBase)
	if err != nil {
		return zeroVal[pathalg.RemotePath](), false, err
	}
	dest, err := s.remoteDir.Join(name)
	return dest, false, err
}

// cmdGet 执行交互式 SFTP 下载命令，将远端文件或目录经受门控 SCPDownload 落盘至本机目标。
func (s *Shell) cmdGet(ctx context.Context, args []string) error {
	f, err := parseTransferFlags("get", args)
	if err != nil {
		return err
	}
	if len(f.args) < 1 || len(f.args) > 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "get [-r] [-n] [--resume] [-p] <remote-path> [local-path]"))
	}
	remoteSrc, err := resolveRemotePath(s.remoteDir, f.args[0])
	if err != nil {
		return err
	}
	localArg := ""
	if len(f.args) == 2 {
		localArg = f.args[1]
	}
	localRoot, localDest, err := resolveLocalDownloadTarget(s.localDir, s.sandboxRoot, s.sandboxSub, s.scopedLocalOnly, remoteSrc, localArg)
	if err != nil {
		return err
	}
	var res engine.SCPDownloadResult
	err = s.runWithProgressStream(ctx, func(runCtx context.Context, stream *events.OperationStream) error {
		var dErr error
		res, dErr = s.eng.SCPDownload(runCtx, engine.SCPDownloadRequest{
			RemoteCall:    s.remoteCall(stream),
			RemoteSource:  remoteSrc,
			LocalRoot:     localRoot,
			LocalDest:     localDest,
			Recursive:     f.recursive,
			NoClobber:     f.noClobber,
			Resume:        f.resume,
			PreserveTimes: f.preserve,
			SymlinkPolicy: s.downloadSymlinkPolicy(),
		})
		return dErr
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputDownloaded,
		i18n.BoundStr("src", remoteSrc.String()),
		i18n.BoundStr("dest", res.LocalDest.String()),
		i18n.Int("files", res.FilesDownloaded),
		i18n.Int64("bytes", res.BytesTransferred),
	))
	return nil
}

// runWithProgressStream 在 core/conc.Nursery（RunWait）监督下为传输操作挂载隔离 OperationStream，
// 确保进度消费协程在传输返回、出错或被单命令取消后 100% 确定性排空（0 裸 go、0 goroutine 泄漏）。
//
//xops:syncclosure
func (s *Shell) runWithProgressStream(ctx context.Context, fn func(context.Context, *events.OperationStream) error) error {
	stream, err := s.eng.NewOperationStream(ctx, s.streamBuffer)
	if err != nil {
		return err
	}
	if stream == nil {
		return fn(ctx, nil)
	}
	return conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(pCtx context.Context) error {
			return s.consumeTransferProgress(pCtx, stream)
		}); gErr != nil {
			stream.Close()
			return gErr
		}
		defer stream.Close()
		return fn(wCtx, stream)
	})
}

func (s *Shell) consumeTransferProgress(ctx context.Context, stream *events.OperationStream) error {
	for {
		ev, ok, err := stream.Next(ctx)
		if err != nil || !ok {
			return nil
		}
		if !s.showProgress {
			continue
		}
		if tp, ok := ev.(*events.TransferProgressEvent); ok && tp.IsValid() {
			_, _ = fmt.Fprintf(s.stderr, "%s\n", s.loc.T(i18n.KeySFTPOutputProgress,
				i18n.BoundStr("stage", tp.Stage()),
				i18n.Uint64("transferred", tp.BytesTransferred()),
				i18n.Uint64("total", tp.TotalBytes()),
			))
		}
	}
}
