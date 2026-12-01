package store

import (
	"fmt"
	"testing"
)

func TestRingBufferReplayAndEviction(t *testing.T) {
	rb := NewSessionRingBuffer(5, 64)
	for i := uint64(1); i <= 8; i++ {
		rb.AppendEvent(i, []byte(fmt.Sprintf(`{"seq":%d}`, i)))
		rb.AppendPTY(i, []byte("0123456789abcdef")) // 16 bytes each
	}
	// Buffer holds seq 4..8 (5 events) and last 4 PTY chunks (64 bytes).
	res := rb.ReplayFrom(6, true)
	if res.NeedsReset {
		t.Fatalf("did not expect reset for lastSeenSeq=6")
	}
	if len(res.Events) != 2 || res.Events[0].Seq != 7 || res.Events[1].Seq != 8 {
		t.Fatalf("unexpected delta replay: %+v", res.Events)
	}

	// Evicted cursor (lastSeenSeq=1, earliest=4) -> NeedsReset=true
	stale := rb.ReplayFrom(1, false)
	if !stale.NeedsReset || stale.EarliestAvailable != 4 || stale.LatestSeq != 8 || len(stale.Events) != 5 {
		t.Fatalf("unexpected stale replay: %+v", stale)
	}
}
