package remotecanon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func ReadChunkExact(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath, offset, want int64) ([]byte, error) {
	if offset < 0 || want < 0 {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "read_chunk_args"))
	}
	var buf bytes.Buffer
	buf.Grow(int(want))
	got, err := rfs.ReadChunk(ctx, p, offset, &buf, want)
	if (err != nil && !errors.Is(err, io.EOF)) || got != want {
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		return nil, domi18n.EF(io.ErrUnexpectedEOF, domi18n.KeyCommonMismatch, domi18n.Str("field", "remote_chunk_bytes"), domi18n.Int64("expected", want), domi18n.Int64("actual", got))
	}
	return buf.Bytes(), nil
}

// Fast-paths regular files with zero extra RPC; relaxes size/mtime mismatch only for verified Linux /proc/** (size==0) and /sys/** (size==0 or page size).
func ReadBoundedFile(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath, limits ports.ReadLimits) (ports.RemoteFileStat, []byte, security.Digest, error) {
	return readBoundedCore(ctx, rfs, p, limits, true)
}

func ReadBoundedRegularFile(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath, limits ports.ReadLimits) (ports.RemoteFileStat, []byte, security.Digest, error) {
	return readBoundedCore(ctx, rfs, p, limits, false)
}

func statRegularForRead(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	st, err := rfs.Stat(ctx, p)
	if err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	if !st.IsRegular() {
		if st.IsDir() {
			return algebraic.Zero[ports.RemoteFileStat](), ports.ErrRemoteIsDir
		}
		return algebraic.Zero[ports.RemoteFileStat](), ports.ErrNotRegularFile
	}
	return st, nil
}

func recheckCanonicalAnchor(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	readPath pathalg.RemotePath,
	orig ports.RemoteFileStat,
) (ports.RemoteFileStat, error) {
	canonSt, sErr := rfs.Stat(ctx, readPath)
	if sErr != nil {
		return algebraic.Zero[ports.RemoteFileStat](), sErr
	}
	if !canonSt.IsRegular() || !orig.Anchor().Equal(canonSt.Anchor()) {
		return algebraic.Zero[ports.RemoteFileStat](), ports.ErrRemoteAnchorMismatch
	}
	return canonSt, nil
}

func readBoundedCore(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	p pathalg.RemotePath,
	limits ports.ReadLimits,
	allowVirtualFS bool,
) (st ports.RemoteFileStat, data []byte, dig security.Digest, err error) {
	if st, err = statRegularForRead(ctx, rfs, p); err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), nil, dig, err
	}
	readPath, cachedCanon, deferPrecheck, err := prepareBoundedReadPath(ctx, rfs, p, st.Size(), limits, allowVirtualFS)
	if err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), nil, dig, err
	}
	if deferPrecheck {
		if st, err = recheckCanonicalAnchor(ctx, rfs, readPath, st); err != nil {
			return algebraic.Zero[ports.RemoteFileStat](), nil, dig, err
		}
	}
	data, fstatSize, fstatCaptured, err := streamBoundedRead(ctx, rfs, readPath, limits, deferPrecheck)
	if err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), nil, dig, err
	}
	afterSt, err := rfs.Stat(ctx, readPath)
	if err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), nil, dig, err
	}
	if !fstatCaptured || !st.Anchor().Equal(afterSt.Anchor()) || st.Size() != fstatSize || afterSt.Size() != fstatSize {
		return algebraic.Zero[ports.RemoteFileStat](), nil, dig, ports.ErrRemoteAnchorMismatch
	}
	if afterSt.Size() == int64(len(data)) && st.ModTime().Equal(afterSt.ModTime()) {
		return st, data, security.DigestBytes(data), nil
	}
	if !allowVirtualFS {
		return algebraic.Zero[ports.RemoteFileStat](), nil, dig, ports.ErrRemoteAnchorMismatch
	}
	if err := verifyLinuxVirtualRead(ctx, rfs, p, cachedCanon, fstatSize, len(data)); err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), nil, dig, err
	}
	return st, data, security.DigestBytes(data), nil
}

func prepareBoundedReadPath(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	p pathalg.RemotePath,
	preSize int64,
	limits ports.ReadLimits,
	allowVirtualFS bool,
) (readPath, cachedCanon pathalg.RemotePath, deferPrecheck bool, err error) {
	if preSize <= limits.MaxBytes() {
		return p, algebraic.Zero[pathalg.RemotePath](), false, nil
	}
	if !allowVirtualFS || !pathalg.IsLinuxSysFSPath(p) || !pathalg.IsSysFSPageSize(preSize) {
		return algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[pathalg.RemotePath](), false, ports.ErrLimitExceeded
	}
	canon, pErr := probePOSIXCanonicalPath(ctx, rfs, p)
	if pErr != nil || !pathalg.IsLinuxSysFSPath(canon) {
		return algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[pathalg.RemotePath](), false, ports.ErrLimitExceeded
	}
	return canon, canon, true, nil
}

func streamBoundedRead(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath, limits ports.ReadLimits, deferPrecheck bool) (data []byte, fstatSize int64, captured bool, err error) {
	err = rfs.WithReadFile(ctx, p, limits, func(r io.Reader, size int64) (rErr error) {
		fstatSize, captured = size, true
		maxBytes := limits.MaxBytes()
		if size > maxBytes && !deferPrecheck {
			return ports.ErrLimitExceeded
		}
		lr := r
		if maxBytes < math.MaxInt64 {
			lr = io.LimitReader(r, maxBytes+1)
		}
		if data, rErr = io.ReadAll(lr); rErr == nil && int64(len(data)) > maxBytes {
			rErr = ports.ErrLimitExceeded
		}
		return rErr
	})
	return data, fstatSize, captured, err
}

func verifyLinuxVirtualRead(ctx context.Context, rfs ports.RemoteFSPort, p, cachedCanon pathalg.RemotePath, fstatSize int64, readLen int) error {
	if !pathalg.IsLinuxProcFSPath(p) && !pathalg.IsLinuxSysFSPath(p) {
		return ports.ErrRemoteAnchorMismatch
	}
	canon, err := probePOSIXCanonicalPath(ctx, rfs, p)
	if err != nil {
		return ports.ErrRemoteAnchorMismatch
	}
	if cachedCanon.IsValid() && !canon.Equal(cachedCanon) {
		return ports.ErrRemoteAnchorMismatch
	}
	if pathalg.IsLinuxProcFSPath(p) && pathalg.IsLinuxProcFSPath(canon) && fstatSize == 0 {
		return nil
	}
	if pathalg.IsLinuxSysFSPath(p) && pathalg.IsLinuxSysFSPath(canon) && (fstatSize == 0 || (pathalg.IsSysFSPageSize(fstatSize) && int64(readLen) <= fstatSize)) {
		return nil
	}
	return ports.ErrRemoteAnchorMismatch
}

func probePOSIXCanonicalPath(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	sent := Sentinels{Invalid: ports.ErrInvalidArgument, Symlink: ports.ErrSymlinkRejected}
	ns, err := ProbeNamespace(ctx, rfs, sent.Invalid)
	if err != nil || ns.IsWinSFTP() {
		return algebraic.Zero[pathalg.RemotePath](), ports.ErrRemoteAnchorMismatch
	}
	return ResolveCanonicalPathWithNS(ctx, rfs, ns, p, sent)
}

func HashRemoteStage(ctx context.Context, rfs ports.RemoteFSPort, stageOpt algebraic.Option[pathalg.RemotePath], totalBytes uint64, chunkSize int64, invalidErr error) (security.Digest, error) {
	if chunkSize <= 0 {
		return algebraic.Zero[security.Digest](), domi18n.EF(invalidErr, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "chunk_size"))
	}
	stagePath, ok := stageOpt.Get()
	if !ok {
		return algebraic.Zero[security.Digest](), domi18n.EF(invalidErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "remote_stage_path"))
	}
	if st, err := rfs.Lstat(ctx, stagePath); err != nil || !st.IsRegular() || uint64(st.Size()) != totalBytes {
		if err != nil {
			return algebraic.Zero[security.Digest](), err
		}
		if !st.IsRegular() {
			return algebraic.Zero[security.Digest](), ports.ErrNotRegularFile
		}
		return algebraic.Zero[security.Digest](), domi18n.EF(
			io.ErrUnexpectedEOF,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "remote_stage_size"),
			domi18n.Uint64("expected", totalBytes),
			domi18n.Int64("actual", st.Size()),
		)
	}
	h := sha256.New()
	for offset := int64(0); uint64(offset) < totalBytes; {
		data, err := ReadChunkExact(ctx, rfs, stagePath, offset, min(chunkSize, int64(totalBytes)-offset))
		if err != nil {
			return algebraic.Zero[security.Digest](), err
		}
		_, _ = h.Write(data)
		offset += int64(len(data))
	}
	return security.DigestFromSHA256([sha256.Size]byte(h.Sum(nil))), nil
}
