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

type slotStreamStub struct{}

var _ clikit.OperationStreamClient = slotStreamStub{}

func (slotStreamStub) NewOperationStream(_ context.Context, buf int) (*events.OperationStream, error) {
	tr, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	op, _ := security.ParseOperationID("fedcba9876543210")
	return events.NewOperationStream(events.OperationStreamConfig{TraceID: tr, OperationID: op, OperationBuffer: buf})
}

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
	displayLabels := map[inventory.NodeID]string{
		aliceSlot: "alice@10.0.0.1",
		bobSlot:   "bob@10.0.0.1",
	}
	nodeStreams, streams := allocBatchNodeStreams(context.Background(), slotStreamStub{}, targets, displayLabels)
	defer func() {
		for _, s := range streams {
			s.Stream.Close()
		}
	}()
	if len(streams) != 2 || len(nodeStreams) != 2 {
		t.Fatalf("应为两个独立 SlotNodeID 各分配一条进度流: streams=%d map=%d", len(streams), len(nodeStreams))
	}
	if streams[0].Label != "alice@10.0.0.1" || streams[1].Label != "bob@10.0.0.1" {
		t.Fatalf("批量进度流节点展示别名失配: %+v", streams)
	}
	if nodeStreams[aliceSlot] == nil || nodeStreams[bobSlot] == nil || nodeStreams[aliceSlot] == nodeStreams[bobSlot] {
		t.Fatalf("SlotNodeID 槽位映射失配: %+v", nodeStreams)
	}
}
