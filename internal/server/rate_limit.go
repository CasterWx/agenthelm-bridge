package server

import (
	"time"

	"github.com/agenthelm/bridge/internal/protocol"
)

// PTYCoalescer re-exports protocol.PTYCoalescer for server-layer consumers.
type PTYCoalescer = protocol.PTYCoalescer

// NewPTYCoalescer creates a 16ms PTY frame coalescer.
func NewPTYCoalescer(interval time.Duration, maxBatchBytes int, onFlush func([]byte)) *PTYCoalescer {
	return protocol.NewPTYCoalescer(interval, maxBatchBytes, onFlush)
}
