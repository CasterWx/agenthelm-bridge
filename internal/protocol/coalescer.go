package protocol

import (
	"sync"
	"time"
)

// PTYCoalescer batches high-frequency raw PTY byte bursts into 16ms frames (capped at maxBatchBytes)
// to prevent flooding mobile WebSocket connections and causing SwiftUI/SwiftTerm OOM during builds.
type PTYCoalescer struct {
	interval      time.Duration
	maxBatchBytes int
	onFlush       func([]byte)

	mu     sync.Mutex
	buf    []byte
	timer  *time.Timer
	closed bool
}

// NewPTYCoalescer creates a coalescer with default 16ms window and 32KB per-flush cap.
func NewPTYCoalescer(interval time.Duration, maxBatchBytes int, onFlush func([]byte)) *PTYCoalescer {
	if interval <= 0 {
		interval = 16 * time.Millisecond
	}
	if maxBatchBytes <= 0 {
		maxBatchBytes = 32 * 1024
	}
	return &PTYCoalescer{
		interval:      interval,
		maxBatchBytes: maxBatchBytes,
		onFlush:       onFlush,
	}
}

func (c *PTYCoalescer) Push(data []byte) {
	if len(data) == 0 {
		return
	}
	var immediate []byte

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.buf = append(c.buf, data...)
	if len(c.buf) >= c.maxBatchBytes {
		immediate = c.buf
		c.buf = nil
		if c.timer != nil {
			c.timer.Stop()
			c.timer = nil
		}
	} else if c.timer == nil {
		c.timer = time.AfterFunc(c.interval, c.flushTimer)
	}
	c.mu.Unlock()

	if len(immediate) > 0 && c.onFlush != nil {
		c.onFlush(immediate)
	}
}

func (c *PTYCoalescer) flushTimer() {
	c.mu.Lock()
	if c.closed || len(c.buf) == 0 {
		c.timer = nil
		c.mu.Unlock()
		return
	}
	out := c.buf
	c.buf = nil
	c.timer = nil
	c.mu.Unlock()

	if c.onFlush != nil {
		c.onFlush(out)
	}
}

func (c *PTYCoalescer) Flush() {
	c.mu.Lock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	out := c.buf
	c.buf = nil
	c.mu.Unlock()

	if len(out) > 0 && c.onFlush != nil {
		c.onFlush(out)
	}
}

func (c *PTYCoalescer) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	out := c.buf
	c.buf = nil
	c.mu.Unlock()

	if len(out) > 0 && c.onFlush != nil {
		c.onFlush(out)
	}
}
