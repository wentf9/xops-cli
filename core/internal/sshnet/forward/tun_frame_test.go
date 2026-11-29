package forward

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/wentf9/xops-cli/core/internal/sshnet/tunframe"
	"github.com/wentf9/xops-cli/core/ports"
)

func buildValidIPv4Packet(ihl int, payload []byte) []byte {
	hdrLen := ihl * 4
	total := hdrLen + len(payload)
	pkt := make([]byte, total)
	pkt[0] = byte(4<<4 | (ihl & 0x0f))
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[hdrLen:], payload)
	return pkt
}

func buildValidIPv6Packet(payload []byte) []byte {
	pkt := make([]byte, ipv6HeaderBytes+len(payload))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 17
	pkt[7] = 64
	copy(pkt[ipv6HeaderBytes:], payload)
	return pkt
}

type chunkedByteReader struct {
	data  []byte
	chunk int
}

func (r *chunkedByteReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	limit := min(len(p), len(r.data))
	if r.chunk > 0 && limit > r.chunk {
		limit = r.chunk
	}
	n := copy(p[:limit], r.data[:limit])
	r.data = r.data[n:]
	return n, nil
}

// TestTUNFrameBoundaries_MaxSizeAndEdgeCases 验证精确 32768B 线缆帧上限边界、IPv4 IHL 与 IPv6 jumbogram 拦截。
func TestTUNFrameBoundaries_MaxSizeAndEdgeCases(t *testing.T) {
	rxBuf := make([]byte, tunframe.MaxWirePayloadBytes)
	verifyMaxTUNPacketRoundTrip(t, rxBuf, buildValidIPv4Packet(5, make([]byte, tunframe.MaxIPPacketBytes-ipv4MinHeaderBytes)), tunframe.OpenSSHAFInet)
	verifyMaxTUNPacketRoundTrip(t, rxBuf, buildValidIPv6Packet(make([]byte, tunframe.MaxIPPacketBytes-ipv6HeaderBytes)), tunframe.OpenSSHAFInet6)
	verifyOversizeTUNPacketRejected(t, rxBuf, buildValidIPv4Packet(5, make([]byte, tunframe.MaxIPPacketBytes-ipv4MinHeaderBytes+1)), tunframe.OpenSSHAFInet)
	verifyOversizeTUNPacketRejected(t, rxBuf, buildValidIPv6Packet(make([]byte, tunframe.MaxIPPacketBytes-ipv6HeaderBytes+1)), tunframe.OpenSSHAFInet6)

	jumboV6 := make([]byte, ipv6HeaderBytes)
	jumboV6[0] = 6 << 4
	if _, reason, ok := encodeTUNFrame(nil, jumboV6); ok || reason != "ipv6_jumbogram" {
		t.Fatalf("IPv6 jumbogram TX 须拒绝: ok=%v reason=%q", ok, reason)
	}
	jumboWire := append([]byte{0, 0, 0, byte(tunframe.OpenSSHAFInet6)}, jumboV6...)
	if _, err := readNextTUNPacket(bytes.NewReader(jumboWire), rxBuf); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("IPv6 jumbogram RX 须返回 ErrCorruptData，实际 %v", err)
	}
}

func verifyMaxTUNPacketRoundTrip(t *testing.T, rxBuf, pkt []byte, wantAF uint32) {
	t.Helper()
	frame, reason, ok := encodeTUNFrame(nil, pkt)
	if !ok || reason != "" || len(frame) != tunframe.MaxWirePayloadBytes || binary.BigEndian.Uint32(frame[:4]) != wantAF {
		t.Fatalf("精确上限帧(af=%d) 编码异常: ok=%v reason=%q len=%d", wantAF, ok, reason, len(frame))
	}
	got, err := readNextTUNPacket(bytes.NewReader(frame), rxBuf)
	if err != nil || !bytes.Equal(got, pkt) {
		t.Fatalf("精确上限帧(af=%d) RX 还原失败: err=%v len=%d", wantAF, err, len(got))
	}
}

func verifyOversizeTUNPacketRejected(t *testing.T, rxBuf, pkt []byte, af uint32) {
	t.Helper()
	if _, reason, ok := encodeTUNFrame(nil, pkt); ok || reason != "frame_size" {
		t.Fatalf("超限帧(af=%d) TX 须拒绝: ok=%v reason=%q", af, ok, reason)
	}
	wire := make([]byte, 4+len(pkt))
	binary.BigEndian.PutUint32(wire[:4], af)
	copy(wire[4:], pkt)
	if _, err := readNextTUNPacket(bytes.NewReader(wire), rxBuf); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("超限帧(af=%d) RX 须返回 ErrCorruptData，实际 %v", af, err)
	}
}

// FuzzTUNFrame 模糊测试 OpenSSH tun@openssh.com L3 4B OpenBSD AF 帧编解码引擎：
// 验证任意输入绝不 panic、绝不越界、TX 合法包经任意分片 RX 往返严格保真，且任何 RX 产出的包均满足全部长度与头校验不变量。
func FuzzTUNFrame(f *testing.F) {
	v4Min := buildValidIPv4Packet(5, nil)
	v4Opt := buildValidIPv4Packet(6, []byte("opt-payload"))
	v6Min := buildValidIPv6Packet([]byte{0xaa})
	v6Big := buildValidIPv6Packet(bytes.Repeat([]byte{0x5a}, 512))

	f4, _, _ := encodeTUNFrame(nil, v4Opt)
	f6, _, _ := encodeTUNFrame(nil, v6Big)
	coalesced := append(append([]byte(nil), f4...), f6...)

	badAF := append([]byte{0, 0, 0, 10}, v6Min...) // Linux AF_INET6=10 非法（须为 OpenBSD 24）
	badIHL := append([]byte{0, 0, 0, 2}, buildValidIPv4Packet(5, []byte("x"))...)
	badIHL[4] = 0x44 // ver=4, ihl=4 (<5)
	badJumbo := append([]byte{0, 0, 0, 24}, make([]byte, 40)...)
	badJumbo[4] = 0x60

	f.Add(v4Min, uint8(1))
	f.Add(v4Opt, uint8(3))
	f.Add(v6Min, uint8(2))
	f.Add(v6Big, uint8(17))
	f.Add(f4, uint8(1))
	f.Add(f6, uint8(5))
	f.Add(coalesced, uint8(7))
	f.Add(badAF, uint8(2))
	f.Add(badIHL, uint8(4))
	f.Add(badJumbo, uint8(3))
	f.Add([]byte{0, 0, 0}, uint8(1))
	f.Add([]byte{}, uint8(1))

	f.Fuzz(func(t *testing.T, data []byte, rawChunk uint8) {
		chunk := int(rawChunk%64) + 1
		verifyFuzzTUNTXRoundTrip(t, data, chunk)
		verifyFuzzTUNRXEquivalence(t, data, chunk)
	})
}

func verifyFuzzTUNTXRoundTrip(t *testing.T, data []byte, chunk int) {
	t.Helper()
	frame, _, ok := encodeTUNFrame(nil, data)
	if !ok {
		return
	}
	if len(frame) != tunframe.MinWirePayloadBytes+len(data) || len(frame) > tunframe.MaxWirePayloadBytes {
		t.Fatalf("非法编码帧长 %d (pkt=%d)", len(frame), len(data))
	}
	rxBuf := make([]byte, tunframe.MaxWirePayloadBytes)
	got, err := readNextTUNPacket(&chunkedByteReader{data: frame, chunk: chunk}, rxBuf)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("TX->RX 往返失败: err=%v eq=%v", err, bytes.Equal(got, data))
	}
}

func verifyFuzzTUNRXEquivalence(t *testing.T, data []byte, chunk int) {
	t.Helper()
	fullPkts, fullErr := drainAllTUNPackets(bytes.NewReader(data))
	chunkPkts, chunkErr := drainAllTUNPackets(&chunkedByteReader{data: data, chunk: chunk})
	if (fullErr == nil) != (chunkErr == nil) || len(fullPkts) != len(chunkPkts) {
		t.Fatalf("整块与分片解码状态不一致: full=(%d,%v) chunk=(%d,%v)", len(fullPkts), fullErr, len(chunkPkts), chunkErr)
	}
	for i := range fullPkts {
		if !bytes.Equal(fullPkts[i], chunkPkts[i]) {
			t.Fatalf("第 %d 个解码包在分片读取后失配", i)
		}
		if _, reason, ok := validateLocalIPPacket(fullPkts[i]); !ok {
			t.Fatalf("RX 产出的第 %d 个包未通过本地 IP 校验: reason=%q", i, reason)
		}
	}
	if fullErr != nil && !errors.Is(fullErr, ports.ErrCorruptData) {
		t.Fatalf("纯字节流 RX 故障须返回 ErrCorruptData，实际 %v", fullErr)
	}
}

func drainAllTUNPackets(r io.Reader) ([][]byte, error) {
	rxBuf := make([]byte, tunframe.MaxWirePayloadBytes)
	var out [][]byte
	for {
		pkt, err := readNextTUNPacket(r, rxBuf)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, append([]byte(nil), pkt...))
	}
}
