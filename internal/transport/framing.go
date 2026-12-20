package transport

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"github.com/sshloktiwarii/mcpguard/internal/redact"
)

// LockedWriter serializes writes to an io.Writer across goroutines.
type LockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewLockedWriter wraps w with a mutex.
func NewLockedWriter(w io.Writer) *LockedWriter {
	if w == nil {
		return nil
	}
	return &LockedWriter{w: w}
}

// Write serializes writes to the underlying writer.
func (lw *LockedWriter) Write(p []byte) (int, error) {
	if lw == nil || lw.w == nil {
		return len(p), nil
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

// ReadLineBounded reads one line ending in '\n' (or EOF) without buffering past maxBytes.
func ReadLineBounded(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(out)+len(frag) > maxBytes {
			return nil, ErrFrameTooLarge
		}
		if len(frag) > 0 {
			out = append(out, frag...)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(out) == 0 {
				return nil, io.EOF
			}
			break
		}
		return nil, err
	}
	return bytes.TrimRight(out, "\r\n"), nil
}

// TrackedCall stores the outbound request metadata needed for gating and latency telemetry.
func jsonRPCError(id interface{}, code int, message string) []byte {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]interface{}{
			"code":    code,
			"message": message,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

// writeTrace writes one redacted JSONL line to lw.
func writeTrace(lw *LockedWriter, r *redact.Redactor, data []byte) {
	if lw == nil || len(data) == 0 {
		return
	}
	redacted := r.Redact(data)
	if len(redacted) == 0 {
		return
	}
	line := make([]byte, len(redacted)+1)
	copy(line, redacted)
	line[len(redacted)] = '\n'
	_, _ = lw.Write(line)
}

func writeFrameLine(lw *LockedWriter, data []byte) error {
	if lw == nil || len(data) == 0 {
		return nil
	}
	buf := make([]byte, len(data)+1)
	copy(buf, data)
	buf[len(data)] = '\n'
	_, err := lw.Write(buf)
	return err
}

// StdioTransport transparently proxies stdio JSON-RPC with inline policy gating and async read-only teeing.
