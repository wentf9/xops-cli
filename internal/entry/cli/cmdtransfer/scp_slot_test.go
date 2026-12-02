package cmdtransfer

import (
	"context"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type slotStreamStub struct {
	clikit.TransferBatchRelayClient
}

func (slotStreamStub) NewOperationStream(_ context.Context, buf int) (*events.OperationStream, error) {
	tr, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	op, _ := security.ParseOperationID("fedcba9876543210")
	return events.NewOperationStream(events.OperationStreamConfig{TraceID: tr, OperationID: op, OperationBuffer: buf})
}

// TestAllocBatchNodeStreams_PrefersDisambiguatedSlotNodeID 验证批量进度流分配优先使用已消歧的 BatchSCPTarget.SlotNodeID，
// 确保多用户非持久化目标（如 alice@10.0.0.1 与 bob@10.0.0.1）各自拥有独立进度槽位且不碰撞。
func TestAllocBatchNodeStreams_PrefersDisambiguatedSlotNodeID(t *testing.T) {
	defer goleak.VerifyNone(t)

	aliceSlot, err := inventory.ParseNodeID("alice-10-0-0-1")
	if err != nil {
		t.Fatalf("ParseNodeID(alice): %v", err)
	}
	bobSlot, err := inventory.ParseNodeID("bob-10-0-0-1")
	if err != nil {
		t.Fatalf("ParseNodeID(bob): %v", err)
	}
	targets := []engine.BatchSCPTarget{
		{SlotNodeID: aliceSlot},
		{SlotNodeID: bobSlot},
	}
	nodeStreams, streams := allocBatchNodeStreams(context.Background(), slotStreamStub{}, targets)
	defer func() {
		for _, s := range streams {
			s.Close()
		}
	}()
	if len(streams) != 2 || len(nodeStreams) != 2 {
		t.Fatalf("应为两个独立 SlotNodeID 各分配一条进度流: streams=%d map=%d", len(streams), len(nodeStreams))
	}
	if nodeStreams[aliceSlot] == nil || nodeStreams[bobSlot] == nil || nodeStreams[aliceSlot] == nodeStreams[bobSlot] {
		t.Fatalf("SlotNodeID 槽位映射失配: %+v", nodeStreams)
	}
}
