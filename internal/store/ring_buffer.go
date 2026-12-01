package store

import (
	"sync"
)

const (
	DefaultMaxEvents   = 2000
	DefaultMaxPTYBytes = 512 * 1024
)

// StoredEvent holds a serialized JSON-RPC 2.0 event notification with its monotonic sequence number.
type StoredEvent struct {
	Seq     uint64
	Payload []byte // Full JSON-RPC 2.0 JSON bytes
}

// PTYChunk holds a sequenced raw ANSI chunk.
type PTYChunk struct {
	Seq  uint64
	Data []byte
}

// SessionRingBuffer maintains a bounded in-memory event log and raw PTY ring buffer per session.
type SessionRingBuffer struct {
	mu          sync.RWMutex
	maxEvents   int
	maxPTYBytes int
	events      []StoredEvent
	ptyChunks   []PTYChunk
	ptyBytes    int
	latestSeq   uint64
}

// NewSessionRingBuffer creates a ring buffer with the given event capacity and PTY byte cap.
func NewSessionRingBuffer(maxEvents, maxPTYBytes int) *SessionRingBuffer {
	if maxEvents <= 0 {
		maxEvents = DefaultMaxEvents
	}
	if maxPTYBytes <= 0 {
		maxPTYBytes = DefaultMaxPTYBytes
	}
	return &SessionRingBuffer{
		maxEvents:   maxEvents,
		maxPTYBytes: maxPTYBytes,
	}
}

// AppendEvent records an event under its sequence number. If seq == 0, assigns latestSeq+1.
func (r *SessionRingBuffer) AppendEvent(seq uint64, payload []byte) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if seq == 0 {
		r.latestSeq++
		seq = r.latestSeq
	} else if seq > r.latestSeq {
		r.latestSeq = seq
	}
	cp := append([]byte(nil), payload...)
	r.events = append(r.events, StoredEvent{Seq: seq, Payload: cp})
	if len(r.events) > r.maxEvents {
		r.events = r.events[len(r.events)-r.maxEvents:]
	}
	return seq
}

// AppendPTY appends raw ANSI bytes while enforcing the 512KB ring budget.
func (r *SessionRingBuffer) AppendPTY(seq uint64, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(data) == 0 {
		return
	}
	cp := append([]byte(nil), data...)
	r.ptyChunks = append(r.ptyChunks, PTYChunk{Seq: seq, Data: cp})
	r.ptyBytes += len(cp)
	for r.ptyBytes > r.maxPTYBytes && len(r.ptyChunks) > 1 {
		r.ptyBytes -= len(r.ptyChunks[0].Data)
		r.ptyChunks = r.ptyChunks[1:]
	}
}

// ReplayResult describes the outcome of a cursor replay query.
type ReplayResult struct {
	NeedsReset          bool
	EarliestAvailable   uint64
	LatestSeq           uint64
	Events              []StoredEvent
	PTYChunks           []PTYChunk
}

// ReplayFrom returns all events strictly greater than lastSeenSeq.
// If lastSeenSeq > 0 and earlier than the oldest buffered event, NeedsReset is true.
func (r *SessionRingBuffer) ReplayFrom(lastSeenSeq uint64, includePTY bool) ReplayResult {
	r.mu.RLock()
	defer r.mu.RUnlock()

	res := ReplayResult{LatestSeq: r.latestSeq}
	if len(r.events) > 0 {
		earliest := r.events[0].Seq
		res.EarliestAvailable = earliest

		if lastSeenSeq > 0 && lastSeenSeq+1 < earliest {
			res.NeedsReset = true
		}

		for _, ev := range r.events {
			if ev.Seq > lastSeenSeq || res.NeedsReset {
				res.Events = append(res.Events, ev)
			}
		}
	}
	if includePTY {
		for _, ch := range r.ptyChunks {
			if ch.Seq > lastSeenSeq || res.NeedsReset || lastSeenSeq == 0 {
				res.PTYChunks = append(res.PTYChunks, ch)
			}
		}
	}
	return res
}

// LatestSeq returns the highest recorded sequence number.
func (r *SessionRingBuffer) LatestSeq() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.latestSeq
}
