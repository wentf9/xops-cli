package tckutil

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// VerifyRootFileLifecycle 验证沙箱根内文件创建、读取、替换、分片重命名、追加、回滚、软链与元数据契约。
func VerifyRootFileLifecycle(t *testing.T, root ports.RootHandle, checkSymlink bool) {
	t.Helper()
	subDir, err := pathalg.ParseLocalRootedDest("nested/sub")
	RequireNoErr(t, err, "ParseLocalRootedDest(subDir)")
	RequireNoErr(t, root.MkdirAll(subDir, 0o700), "MkdirAll")
	fileRel, err := pathalg.ParseLocalRootedDest("nested/sub/config.yaml")
	RequireNoErr(t, err, "ParseLocalRootedDest(fileRel)")
	RequireErrIs(t, root.CreateExclusive(fileRel, 0o600, nil), ports.ErrNilCallback, "CreateExclusive(nil fn)")
	RequireNoErr(t, root.CreateExclusive(fileRel, 0o600, func(w io.Writer) error {
		_, wErr := w.Write([]byte("v1-payload"))
		return wErr
	}), "CreateExclusive")
	RequireErrIs(t, root.CreateExclusive(fileRel, 0o600, func(w io.Writer) error {
		_, wErr := w.Write([]byte("dup"))
		return wErr
	}), ports.ErrAlreadyExists, "重复 CreateExclusive")
	lim, err := ports.NewReadLimits(1024)
	RequireNoErr(t, err, "NewReadLimits")
	got, err := root.ReadAllBounded(fileRel, lim)
	RequireNoErr(t, err, "ReadAllBounded")
	RequireTrue(t, bytes.Equal(got, []byte("v1-payload")), "ReadAllBounded 内容不匹配")
	smallLim, err := ports.NewReadLimits(4)
	RequireNoErr(t, err, "NewReadLimits(small)")
	_, err = root.ReadAllBounded(fileRel, smallLim)
	RequireErrIs(t, err, ports.ErrLimitExceeded, "超出 ReadLimits 须返回 ErrLimitExceeded")
	RequireErrIs(t, root.WithReadRegular(fileRel, lim, nil), ports.ErrNilCallback, "WithReadRegular(nil fn)")
	RequireErrIs(t, root.AtomicReplace(fileRel, 0o600, nil), ports.ErrNilCallback, "AtomicReplace(nil fn)")
	RequireNoErr(t, root.AtomicReplace(fileRel, 0o600, func(w io.Writer) error {
		_, wErr := w.Write([]byte("v2-replaced"))
		return wErr
	}), "AtomicReplace")
	var streamed []byte
	err = root.WithReadRegular(fileRel, lim, func(r ports.BoundedReadHandle, size int64) error {
		RequireTrue(t, size == int64(len("v2-replaced")), "WithReadRegular 报告大小不匹配")
		sliceBuf := make([]byte, 4)
		rn, raErr := r.ReadAt(sliceBuf, 3)
		RequireNoErr(t, raErr, "BoundedReadHandle.ReadAt")
		RequireTrue(t, rn == 4 && string(sliceBuf) == "repl", "ReadAt 随机偏移读取内容不匹配")
		_, negErr := r.ReadAt(sliceBuf, -1)
		RequireErr(t, negErr, "ReadAt(负偏移) 须失败")
		var rErr error
		streamed, rErr = io.ReadAll(r)
		return rErr
	})
	RequireNoErr(t, err, "WithReadRegular")
	RequireTrue(t, bytes.Equal(streamed, []byte("v2-replaced")), "AtomicReplace 后读取内容不匹配")
	verifyRootChunkAndRename(t, root, lim, checkSymlink)
	verifyRootAppendAndLimits(t, root, fileRel, lim)
	verifyRootRollbackAndSymlink(t, root, fileRel, lim, checkSymlink)
	verifyRootMetadataAndRemove(t, root, subDir, fileRel)
}

func verifyRootChunkAndRename(t *testing.T, root ports.RootHandle, lim ports.ReadLimits, checkSymlink bool) {
	t.Helper()
	stageRel, err := pathalg.ParseLocalRootedDest("nested/sub/dl.part")
	RequireNoErr(t, err, "ParseLocalRootedDest(dl.part)")
	finalRel, err := pathalg.ParseLocalRootedDest("nested/sub/dl.bin")
	RequireNoErr(t, err, "ParseLocalRootedDest(dl.bin)")
	_, err = root.WriteChunk(stageRel, -1, strings.NewReader("x"), 1, 0o600)
	RequireErr(t, err, "WriteChunk(负偏移)")
	_, err = root.WriteChunk(stageRel, 0, nil, 1, 0o600)
	RequireErr(t, err, "WriteChunk(nil reader)")
	_, err = root.WriteChunk(stageRel, 0, strings.NewReader("x"), 1, 0)
	RequireErr(t, err, "WriteChunk(零权限)")
	n2, err := root.WriteChunk(stageRel, 6, strings.NewReader("world!"), 6, 0o600)
	RequireNoErr(t, err, "WriteChunk(offset=6)")
	RequireTrue(t, n2 == 6, "WriteChunk(6) 写入字节数不符")
	n1, err := root.WriteChunk(stageRel, 0, strings.NewReader("hello-"), 6, 0o600)
	RequireNoErr(t, err, "WriteChunk(offset=0)")
	RequireTrue(t, n1 == 6, "WriteChunk(0) 写入字节数不符")
	shortN, shortErr := root.WriteChunk(stageRel, 12, strings.NewReader("ab"), 5, 0o600)
	RequireErrIs(t, shortErr, io.ErrUnexpectedEOF, "WriteChunk 短流须返回 io.ErrUnexpectedEOF")
	RequireTrue(t, shortN == 2, "WriteChunk 短流须返回实际写入字节数")
	RequireNoErr(t, root.Rename(stageRel, finalRel), "Rename(stage->final)")
	_, err = root.Stat(stageRel)
	RequireErrIs(t, err, ports.ErrNotFound, "Rename 后源路径不应存在")
	got, err := root.ReadAllBounded(finalRel, lim)
	RequireNoErr(t, err, "ReadAllBounded(renamed)")
	RequireTrue(t, string(got) == "hello-world!ab", "分片合并重命名内容不匹配")
	RequireErrIs(t, root.Rename(stageRel, finalRel), ports.ErrNotFound, "Rename 不存在源须返回 ErrNotFound")
	if checkSymlink {
		symRel, sErr := pathalg.ParseLocalRootedDest("nested/sub/rename.link")
		RequireNoErr(t, sErr, "ParseLocalRootedDest(rename.link)")
		RequireNoErr(t, root.CreateSymlink(symRel, "dl.bin"), "CreateSymlink(rename.link)")
		RequireErrIs(t, root.Rename(symRel, finalRel), ports.ErrSymlinkRejected, "Rename 须拒绝符号链接源")
		RequireErrIs(t, root.Rename(finalRel, symRel), ports.ErrSymlinkRejected, "Rename 须拒绝符号链接目标")
		RequireNoErr(t, root.Remove(symRel), "Remove(rename.link)")
	}
	RequireNoErr(t, root.Remove(finalRel), "Remove(dl.bin)")
}

func verifyRootAppendAndLimits(t *testing.T, root ports.RootHandle, fileRel pathalg.LocalRootedDest, lim ports.ReadLimits) {
	t.Helper()
	var zeroLim ports.ReadLimits
	_, err := root.ReadAllBounded(fileRel, zeroLim)
	RequireErr(t, err, "ReadAllBounded(zero limits)")
	RequireErr(t, root.WithReadRegular(fileRel, zeroLim, func(ports.BoundedReadHandle, int64) error { return nil }), "WithReadRegular(zero limits)")
	logRel, err := pathalg.ParseLocalRootedDest("audit.jsonl")
	RequireNoErr(t, err, "ParseLocalRootedDest(audit.jsonl)")
	RequireNoErr(t, root.AppendLine(logRel, 0o600, []byte(`{"seq":1}`)), "AppendLine(1)")
	RequireNoErr(t, root.AppendLine(logRel, 0o600, []byte(`{"seq":2}`)), "AppendLine(2)")
	RequireErrIs(t, root.AppendLine(logRel, 0o600, []byte("bad\nline")), ports.ErrInvalidArgument, "AppendLine 须拒绝内嵌 LF")
	RequireErrIs(t, root.AppendLine(logRel, 0o600, []byte("bad\rline")), ports.ErrInvalidArgument, "AppendLine 须拒绝内嵌 CR")
	logBytes, err := root.ReadAllBounded(logRel, lim)
	RequireNoErr(t, err, "ReadAllBounded(audit.jsonl)")
	wantLog := []byte("{\"seq\":1}\n{\"seq\":2}\n")
	RequireTrue(t, bytes.Equal(logBytes, wantLog), "AppendLine 精确换行帧内容不匹配")
}

func verifyRootRollbackAndSymlink(t *testing.T, root ports.RootHandle, fileRel pathalg.LocalRootedDest, lim ports.ReadLimits, checkSymlink bool) {
	t.Helper()
	abortErr := errors.New("tck callback abort")
	abortedRel, err := pathalg.ParseLocalRootedDest("nested/sub/aborted.tmp")
	RequireNoErr(t, err, "ParseLocalRootedDest(aborted)")
	err = root.CreateExclusive(abortedRel, 0o600, func(w io.Writer) error {
		_, _ = w.Write([]byte("partial"))
		return abortErr
	})
	RequireErrIs(t, err, abortErr, "CreateExclusive 回调失败须透传错误")
	_, err = root.Stat(abortedRel)
	RequireErrIs(t, err, ports.ErrNotFound, "CreateExclusive 回调失败不得残留半成品文件")
	err = root.AtomicReplace(fileRel, 0o600, func(w io.Writer) error {
		_, _ = w.Write([]byte("corrupt-overwrite"))
		return abortErr
	})
	RequireErrIs(t, err, abortErr, "AtomicReplace 回调失败须透传错误")
	preserved, err := root.ReadAllBounded(fileRel, lim)
	RequireNoErr(t, err, "AtomicReplace 失败后重读原文件")
	RequireTrue(t, bytes.Equal(preserved, []byte("v2-replaced")), "AtomicReplace 回调失败必须保留原有文件内容")
	badLink, err := pathalg.ParseLocalRootedDest("nested/sub/bad.link")
	RequireNoErr(t, err, "ParseLocalRootedDest(bad.link)")
	RequireErr(t, root.CreateSymlink(badLink, "/etc/passwd"), "CreateSymlink 必须拒绝绝对目标路径")
	RequireErr(t, root.CreateSymlink(badLink, "../../../escape"), "CreateSymlink 必须拒绝逃逸沙箱根的相对路径")
	if checkSymlink {
		relLink, lErr := pathalg.ParseLocalRootedDest("nested/sub/cfg.link")
		RequireNoErr(t, lErr, "ParseLocalRootedDest(cfg.link)")
		RequireNoErr(t, root.CreateSymlink(relLink, "config.yaml"), "CreateSymlink(relative)")
		lst, sErr := root.Lstat(relLink)
		RequireNoErr(t, sErr, "Lstat(cfg.link)")
		RequireTrue(t, lst.IsValid() && lst.IsSymlink(), "Lstat 须准确报告 IsSymlink()")
		RequireErrIs(t, root.Chtimes(relLink, BaseTime(), BaseTime()), ports.ErrSymlinkRejected, "Chtimes 必须拒绝符号链接")
		RequireNoErr(t, root.Remove(relLink), "Remove(cfg.link)")
	}
}

func verifyRootMetadataAndRemove(t *testing.T, root ports.RootHandle, subDir, fileRel pathalg.LocalRootedDest) {
	t.Helper()
	info, err := root.Stat(fileRel)
	RequireNoErr(t, err, "Stat")
	RequireTrue(t, info.IsValid() && info.IsRegular() && info.Size() == int64(len("v2-replaced")), "Stat 元信息无效")
	linfo, err := root.Lstat(fileRel)
	RequireNoErr(t, err, "Lstat")
	RequireTrue(t, linfo.IsValid() && linfo.IsRegular(), "Lstat 元信息无效")
	RequireErrIs(t, root.Chtimes(fileRel, time.Time{}, BaseTime()), ports.ErrInvalidArgument, "Chtimes(zero atime)")
	RequireErrIs(t, root.Chtimes(fileRel, BaseTime(), time.Time{}), ports.ErrInvalidArgument, "Chtimes(zero mtime)")
	outOfRangeTS := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	RequireErrIs(t, root.Chtimes(fileRel, BaseTime(), outOfRangeTS), ports.ErrInvalidArgument, "Chtimes(year > 9999)")
	missingRel, err := pathalg.ParseLocalRootedDest("nested/sub/no-such-file.txt")
	RequireNoErr(t, err, "ParseLocalRootedDest(missing)")
	RequireErrIs(t, root.Chtimes(missingRel, BaseTime(), BaseTime()), ports.ErrNotFound, "Chtimes(missing)")
	wantTS := BaseTime().Add(2 * time.Hour)
	RequireNoErr(t, root.Chtimes(fileRel, wantTS, wantTS), "Chtimes(valid file)")
	tsInfo, err := root.Stat(fileRel)
	RequireNoErr(t, err, "Stat(after file Chtimes)")
	RequireTrue(t, tsInfo.ModTime().Truncate(time.Second).Equal(wantTS.Truncate(time.Second)), "Chtimes 后文件 Stat.ModTime 须反映新时间戳")
	dirTS := BaseTime().Add(3 * time.Hour)
	RequireNoErr(t, root.Chtimes(subDir, dirTS, dirTS), "Chtimes(valid dir)")
	dirInfo, err := root.Stat(subDir)
	RequireNoErr(t, err, "Stat(after dir Chtimes)")
	RequireTrue(t, dirInfo.IsValid() && dirInfo.IsDir() && dirInfo.ModTime().Truncate(time.Second).Equal(dirTS.Truncate(time.Second)), "Chtimes 后目录 Stat.ModTime 须反映新时间戳")
	entries, err := root.ReadDir(algebraic.Some(subDir))
	RequireNoErr(t, err, "ReadDir(subDir)")
	RequireTrue(t, len(entries) == 1 && entries[0].IsValid() && entries[0].Name() == "config.yaml", "ReadDir(subDir) 结果不匹配")
	rootEntries, err := root.ReadDir(algebraic.None[pathalg.LocalRootedDest]())
	RequireNoErr(t, err, "ReadDir(root)")
	RequireTrue(t, len(rootEntries) >= 1, "ReadDir(None) 须列举沙箱根目录内容")
	RequireNoErr(t, root.Remove(fileRel), "Remove")
	RequireErrIs(t, root.Remove(fileRel), ports.ErrNotFound, "重复 Remove 须返回 ErrNotFound")
}

// VerifyPrivateFileReaderContract 验证实现 ports.PrivateFileReader 的句柄级私密文件读取契约（0 box.Use）。
func VerifyPrivateFileReaderContract(t *testing.T, root ports.RootHandle, checkSymlink bool) {
	t.Helper()
	pfr, ok := root.(ports.PrivateFileReader)
	if !ok {
		return
	}
	subDir, err := pathalg.ParseLocalRootedDest("priv-tck")
	RequireNoErr(t, err, "ParseLocalRootedDest(priv-tck)")
	RequireNoErr(t, root.MkdirAll(subDir, 0o700), "MkdirAll(priv-tck)")
	privRel, err := pathalg.ParseLocalRootedDest("priv-tck/vault.key")
	RequireNoErr(t, err, "ParseLocalRootedDest(vault.key)")
	payload := []byte(TestSecretTokenA)
	RequireNoErr(t, root.CreateExclusive(privRel, 0o600, func(w io.Writer) error {
		_, wErr := w.Write(payload)
		return wErr
	}), "CreateExclusive(vault.key)")
	lim, err := ports.NewReadLimits(1024)
	RequireNoErr(t, err, "NewReadLimits")
	smallLim, err := ports.NewReadLimits(4)
	RequireNoErr(t, err, "NewReadLimits(small)")
	var zeroLim ports.ReadLimits
	var zeroDest pathalg.LocalRootedDest
	RequireErrIs(t, pfr.ReadVerifiedPrivateFile(privRel, lim, nil), ports.ErrNilCallback, "ReadVerifiedPrivateFile(nil fn)")
	RequireErr(t, pfr.ReadVerifiedPrivateFile(zeroDest, lim, func(*secret.SecretBox) error { return nil }), "ReadVerifiedPrivateFile(zero dest)")
	RequireErrIs(t, pfr.ReadVerifiedPrivateFile(privRel, zeroLim, func(*secret.SecretBox) error { return nil }), ports.ErrInvalidReadLimits, "ReadVerifiedPrivateFile(zero limits)")
	missingRel, err := pathalg.ParseLocalRootedDest("priv-tck/missing.key")
	RequireNoErr(t, err, "ParseLocalRootedDest(missing.key)")
	RequireErrIs(t, pfr.ReadVerifiedPrivateFile(missingRel, lim, func(*secret.SecretBox) error { return nil }), ports.ErrNotFound, "ReadVerifiedPrivateFile(missing)")
	RequireErrIs(t, pfr.ReadVerifiedPrivateFile(subDir, lim, func(*secret.SecretBox) error { return nil }), ports.ErrNotRegularFile, "ReadVerifiedPrivateFile(dir)")
	RequireErrIs(t, pfr.ReadVerifiedPrivateFile(privRel, smallLim, func(*secret.SecretBox) error { return nil }), ports.ErrLimitExceeded, "ReadVerifiedPrivateFile(oversize)")
	RequireNoErr(t, pfr.ReadVerifiedPrivateFile(privRel, lim, func(got *secret.SecretBox) error {
		RequireTrue(t, got.IsValid() && got.Len() == len(payload), "ReadVerifiedPrivateFile 借出的 SecretBox 无效或长度不匹配")
		return secret.WithBytes([]byte(TestSecretTokenA), func(want *secret.SecretBox) error {
			RequireTrue(t, got.Equal(want), "ReadVerifiedPrivateFile 内容与预期不一致")
			return nil
		})
	}), "ReadVerifiedPrivateFile(0600)")
	verifyPrivateFileWideAndSymlink(t, root, pfr, lim, checkSymlink)
	RequireNoErr(t, root.Remove(privRel), "Remove(vault.key)")
}

func verifyPrivateFileWideAndSymlink(t *testing.T, root ports.RootHandle, pfr ports.PrivateFileReader, lim ports.ReadLimits, checkSymlink bool) {
	t.Helper()
	wideRel, err := pathalg.ParseLocalRootedDest("priv-tck/wide.key")
	RequireNoErr(t, err, "ParseLocalRootedDest(wide.key)")
	RequireNoErr(t, root.CreateExclusive(wideRel, 0o644, func(w io.Writer) error {
		_, wErr := w.Write([]byte(TestSecretTokenB))
		return wErr
	}), "CreateExclusive(wide.key)")
	// Windows 无 POSIX 权限位，os.Stat 恒合成 0o666，且在 0o700 Owner-Only 受保护 DACL 父目录 priv-tck 下
	// 以 0o644 创建的文件实际继承父目录 Owner-Only NTFS DACL（真实宽 DACL 校验由 osfs Windows 专测覆盖）；
	// 因此仅在非 Windows 平台以 st.Perm()&0o077 != 0 判定宽权限。
	if runtime.GOOS != "windows" {
		if st, sErr := root.Stat(wideRel); sErr == nil && st.Perm()&0o077 != 0 {
			RequireErrIs(t, pfr.ReadVerifiedPrivateFile(wideRel, lim, func(*secret.SecretBox) error { return nil }), ports.ErrPermissionDenied, "宽权限私密文件须返回 ErrPermissionDenied")
		}
	}
	RequireNoErr(t, root.Remove(wideRel), "Remove(wide.key)")
	if checkSymlink {
		symRel, sErr := pathalg.ParseLocalRootedDest("priv-tck/vault.link")
		RequireNoErr(t, sErr, "ParseLocalRootedDest(vault.link)")
		RequireNoErr(t, root.CreateSymlink(symRel, "vault.key"), "CreateSymlink(vault.link)")
		RequireErrIs(t, pfr.ReadVerifiedPrivateFile(symRel, lim, func(*secret.SecretBox) error { return nil }), ports.ErrSymlinkRejected, "符号链接私密文件须返回 ErrSymlinkRejected")
		RequireNoErr(t, root.Remove(symRel), "Remove(vault.link)")
	}
}
