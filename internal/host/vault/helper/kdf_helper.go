package helper

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/crypto/argon2"
)

const (
	kdfReqMagic         = "XOPSKDF2"
	kdfRespMagic        = "XOPSKDR2"
	kdfFrameVersion     = uint16(2)
	kdfMagicBytes       = 8
	kdfVersionBytes     = 2
	kdfTotalLenBytes    = 4
	kdfTimeCostBytes    = 4
	kdfMemKiBBytes      = 4
	kdfThreadsBytes     = 1
	kdfKeyLenByte       = 1
	kdfSaltBytes        = 16
	kdfPwdLenBytes      = 2
	kdfReservedBytes    = 2
	kdfRespStatusBytes  = 1
	kdfRespKeyLenBytes  = 2
	kdfReqHeaderBytes   = kdfMagicBytes + kdfVersionBytes + kdfTotalLenBytes + kdfTimeCostBytes + kdfMemKiBBytes + kdfThreadsBytes + kdfKeyLenByte + kdfSaltBytes + kdfPwdLenBytes + kdfReservedBytes
	kdfRespHeaderBytes  = kdfMagicBytes + kdfVersionBytes + kdfTotalLenBytes + kdfRespStatusBytes + kdfRespKeyLenBytes
	kdfMaxRequestBytes  = 2048
	kdfMaxResponseBytes = 256
	kdfMaxPasswordBytes = 1024
	kdfDerivedKeyBytes  = 32
	kdfStatusOK         = byte(0)
	kdfStatusInvalid    = byte(1)
	kdfStatusInternal   = byte(2)

	kdfOffMagic        = 0
	kdfOffVersion      = kdfOffMagic + kdfMagicBytes
	kdfOffTotalLen     = kdfOffVersion + kdfVersionBytes
	kdfReqOffTime      = kdfOffTotalLen + kdfTotalLenBytes
	kdfReqOffMem       = kdfReqOffTime + kdfTimeCostBytes
	kdfReqOffThreads   = kdfReqOffMem + kdfMemKiBBytes
	kdfReqOffKeyLen    = kdfReqOffThreads + kdfThreadsBytes
	kdfReqOffSalt      = kdfReqOffKeyLen + kdfKeyLenByte
	kdfReqOffPwdLen    = kdfReqOffSalt + kdfSaltBytes
	kdfReqOffReserved0 = kdfReqOffPwdLen + kdfPwdLenBytes
	kdfReqOffReserved1 = kdfReqOffReserved0 + 1

	kdfRespOffStatus = kdfOffTotalLen + kdfTotalLenBytes
	kdfRespOffKeyLen = kdfRespOffStatus + kdfRespStatusBytes
)

//xops:opaque
//xops:failclosed
type Argon2idParams struct {
	timeCost  uint32
	memoryKiB uint32
	threads   uint8
	valid     bool
}

func DefaultArgon2idParams() Argon2idParams {
	return Argon2idParams{timeCost: 3, memoryKiB: 64 * 1024, threads: 1, valid: true}
}

func NewArgon2idParams(timeCost, memoryKiB uint32, threads uint8) (Argon2idParams, error) {
	if timeCost == 0 || timeCost > 64 || memoryKiB < 64 || memoryKiB > 1024*1024 || threads == 0 || threads > 16 {
		return Argon2idParams{}, i18n.EF(
			ports.ErrInvalidArgument,
			i18n.KeyHostVaultKDFParamsInvalid,
			i18n.Uint64("time", uint64(timeCost)),
			i18n.Uint64("memory_kib", uint64(memoryKiB)),
			i18n.Int("threads", int(threads)),
		)
	}
	return Argon2idParams{timeCost: timeCost, memoryKiB: memoryKiB, threads: threads, valid: true}, nil
}

func (p Argon2idParams) IsValid() bool {
	return p.valid && p.timeCost > 0 && p.memoryKiB >= 64 && p.threads > 0
}
func (p Argon2idParams) TimeCost() uint32  { return p.timeCost }
func (p Argon2idParams) MemoryKiB() uint32 { return p.memoryKiB }
func (p Argon2idParams) Threads() uint8    { return p.threads }

func DeriveArgon2idSubprocess(
	ctx context.Context,
	proc ports.ProcessPort,
	spec ports.ProcessSpec,
	params Argon2idParams,
	salt [kdfSaltBytes]byte,
	//xops:borrowed
	pass *secret.SecretBox,
) ([kdfDerivedKeyBytes]byte, error) {
	var zero [kdfDerivedKeyBytes]byte
	if err := checkKDFSubprocessArgs(ctx, proc, spec, params, pass); err != nil {
		return zero, err
	}
	var res ports.ProcessResult
	err := pass.Use(func(plain []byte) error {
		if len(plain) == 0 || len(plain) > kdfMaxPasswordBytes {
			return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "passphrase"))
		}
		hdr := buildKDFRequestHeader(params, salt, len(plain))
		frame := make([]byte, kdfReqHeaderBytes+len(plain))
		defer clear(frame)
		copy(frame, hdr[:])
		copy(frame[kdfReqHeaderBytes:], plain)
		var runErr error
		res, runErr = proc.Run(ctx, spec, bytes.NewReader(frame))
		return runErr
	})
	if err != nil {
		return zero, err
	}
	if !res.IsValid() || res.Truncated() || !res.Succeeded() {
		return zero, i18n.EF(ErrProtocol, i18n.KeyHostVaultKDFSubprocessFailed)
	}
	out := res.Stdout()
	defer clear(out)
	return parseKDFResponse(out)
}

func checkKDFSubprocessArgs(ctx context.Context, proc ports.ProcessPort, spec ports.ProcessSpec, params Argon2idParams, pass *secret.SecretBox) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if proc == nil || !spec.IsValid() || !params.IsValid() || !pass.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "kdf_subprocess_args"))
	}
	return nil
}

func ServeArgon2idWorker(r io.Reader, w io.Writer) error {
	if r == nil || w == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "r/w"))
	}
	raw, err := io.ReadAll(io.LimitReader(r, kdfMaxRequestBytes+1))
	defer clear(raw)
	if err != nil {
		return err
	}
	if len(raw) > kdfMaxRequestBytes {
		return writeKDFResponse(w, kdfStatusInvalid, nil)
	}
	params, salt, pwd, err := parseKDFRequest(raw)
	defer clear(pwd)
	if err != nil {
		return writeKDFResponse(w, kdfStatusInvalid, nil)
	}
	dk := argon2.IDKey(pwd, salt[:], params.timeCost, params.memoryKiB, params.threads, kdfDerivedKeyBytes)
	defer clear(dk)
	return writeKDFResponse(w, kdfStatusOK, dk)
}

func buildKDFRequestHeader(params Argon2idParams, salt [kdfSaltBytes]byte, pwdLen int) [kdfReqHeaderBytes]byte {
	var b [kdfReqHeaderBytes]byte
	total := kdfReqHeaderBytes + pwdLen
	copy(b[kdfOffMagic:kdfOffVersion], kdfReqMagic)
	binary.BigEndian.PutUint16(b[kdfOffVersion:kdfOffTotalLen], kdfFrameVersion)
	binary.BigEndian.PutUint32(b[kdfOffTotalLen:kdfReqOffTime], uint32(total))
	binary.BigEndian.PutUint32(b[kdfReqOffTime:kdfReqOffMem], params.timeCost)
	binary.BigEndian.PutUint32(b[kdfReqOffMem:kdfReqOffThreads], params.memoryKiB)
	b[kdfReqOffThreads] = params.threads
	b[kdfReqOffKeyLen] = kdfDerivedKeyBytes
	copy(b[kdfReqOffSalt:kdfReqOffPwdLen], salt[:])
	binary.BigEndian.PutUint16(b[kdfReqOffPwdLen:kdfReqOffReserved0], uint16(pwdLen))
	return b
}

func parseKDFRequest(b []byte) (Argon2idParams, [kdfSaltBytes]byte, []byte, error) {
	var salt [kdfSaltBytes]byte
	if len(b) < kdfReqHeaderBytes || len(b) > kdfMaxRequestBytes {
		return Argon2idParams{}, salt, nil, ErrProtocol
	}
	if string(b[kdfOffMagic:kdfOffVersion]) != kdfReqMagic || binary.BigEndian.Uint16(b[kdfOffVersion:kdfOffTotalLen]) != kdfFrameVersion {
		return Argon2idParams{}, salt, nil, ErrProtocol
	}
	if binary.BigEndian.Uint32(b[kdfOffTotalLen:kdfReqOffTime]) != uint32(len(b)) || b[kdfReqOffKeyLen] != kdfDerivedKeyBytes || b[kdfReqOffReserved0] != 0 || b[kdfReqOffReserved1] != 0 {
		return Argon2idParams{}, salt, nil, ErrProtocol
	}
	params, err := NewArgon2idParams(binary.BigEndian.Uint32(b[kdfReqOffTime:kdfReqOffMem]), binary.BigEndian.Uint32(b[kdfReqOffMem:kdfReqOffThreads]), b[kdfReqOffThreads])
	if err != nil {
		return Argon2idParams{}, salt, nil, ErrProtocol
	}
	pwdLen := int(binary.BigEndian.Uint16(b[kdfReqOffPwdLen:kdfReqOffReserved0]))
	if pwdLen == 0 || pwdLen > kdfMaxPasswordBytes || kdfReqHeaderBytes+pwdLen != len(b) {
		return Argon2idParams{}, salt, nil, ErrProtocol
	}
	copy(salt[:], b[kdfReqOffSalt:kdfReqOffPwdLen])
	pwd := make([]byte, pwdLen)
	copy(pwd, b[kdfReqHeaderBytes:])
	return params, salt, pwd, nil
}

func writeKDFResponse(w io.Writer, status byte, key []byte) error {
	total := kdfRespHeaderBytes + len(key)
	b := make([]byte, total)
	defer clear(b)
	copy(b[kdfOffMagic:kdfOffVersion], kdfRespMagic)
	binary.BigEndian.PutUint16(b[kdfOffVersion:kdfOffTotalLen], kdfFrameVersion)
	binary.BigEndian.PutUint32(b[kdfOffTotalLen:kdfRespOffStatus], uint32(total))
	b[kdfRespOffStatus] = status
	binary.BigEndian.PutUint16(b[kdfRespOffKeyLen:kdfRespHeaderBytes], uint16(len(key)))
	copy(b[kdfRespHeaderBytes:], key)
	_, err := w.Write(b)
	return err
}

func parseKDFResponse(b []byte) ([kdfDerivedKeyBytes]byte, error) {
	var key [kdfDerivedKeyBytes]byte
	if len(b) < kdfRespHeaderBytes || len(b) > kdfMaxResponseBytes {
		return key, ErrProtocol
	}
	if string(b[kdfOffMagic:kdfOffVersion]) != kdfRespMagic || binary.BigEndian.Uint16(b[kdfOffVersion:kdfOffTotalLen]) != kdfFrameVersion {
		return key, ErrProtocol
	}
	if binary.BigEndian.Uint32(b[kdfOffTotalLen:kdfRespOffStatus]) != uint32(len(b)) || b[kdfRespOffStatus] != kdfStatusOK {
		return key, ErrProtocol
	}
	keyLen := int(binary.BigEndian.Uint16(b[kdfRespOffKeyLen:kdfRespHeaderBytes]))
	if keyLen != kdfDerivedKeyBytes || kdfRespHeaderBytes+keyLen != len(b) {
		return key, ErrProtocol
	}
	copy(key[:], b[kdfRespHeaderBytes:])
	return key, nil
}
