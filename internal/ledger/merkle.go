package ledger

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

// GenesisHash is the deterministic root hash for sequence 0 (ported from cipher-log/merkle.go).
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is a single tamper-evident JSONL trace record.
type Entry struct {
	Seq  int64           `json:"seq"`
	TS   string          `json:"ts"`
	Prev string          `json:"prev"`
	Hash string          `json:"hash"`
	Data json.RawMessage `json:"data"`
}

// ComputeHash returns SHA256(seq|ts|prev|data).
func ComputeHash(seq int64, ts, prev string, data []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%s|", seq, ts, prev)
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// Writer wraps an io.Writer and emits chained SHA-256 JSONL entries.
type Writer struct {
	mu       sync.Mutex
	w        io.Writer
	seq      int64
	lastHash string
}

// NewWriter creates a Merkle-chained trace writer starting from GenesisHash.
func NewWriter(w io.Writer) *Writer {
	return &Writer{
		w:        w,
		lastHash: GenesisHash,
	}
}

// Write wraps a redacted frame line into a chained Entry and writes it to the underlying writer.
func (mw *Writer) Write(p []byte) (int, error) {
	// Strip trailing newline added by writeTrace before hashing.
	trimmed := p
	for len(trimmed) > 0 && (trimmed[len(trimmed)-1] == '\n' || trimmed[len(trimmed)-1] == '\r') {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) == 0 {
		return len(p), nil
	}

	raw := json.RawMessage(trimmed)
	if !json.Valid(trimmed) {
		quoted, _ := json.Marshal(string(trimmed))
		raw = quoted
	}

	mw.mu.Lock()
	defer mw.mu.Unlock()

	mw.seq++
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	prev := mw.lastHash
	hash := ComputeHash(mw.seq, ts, prev, raw)

	entry := Entry{
		Seq:  mw.seq,
		TS:   ts,
		Prev: prev,
		Hash: hash,
		Data: raw,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return 0, err
	}
	line = append(line, '\n')
	if _, err := mw.w.Write(line); err != nil {
		return 0, err
	}
	mw.lastHash = hash
	return len(p), nil
}

// VerifyReader validates the entire hash chain, sequence continuity, and genesis link.
func VerifyReader(r io.Reader) (count int, root string, err error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)

	prev := GenesisHash
	var expectedSeq int64 = 1

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var entry Entry
		if err := json.Unmarshal(line, &entry); err != nil {
			return count, prev, fmt.Errorf("line %d: invalid JSON: %w", expectedSeq, err)
		}
		if entry.Seq != expectedSeq {
			return count, prev, fmt.Errorf("line %d: sequence mismatch (got %d, want %d)", expectedSeq, entry.Seq, expectedSeq)
		}
		if entry.Prev != prev {
			return count, prev, fmt.Errorf("line %d: broken prev hash link (got %s, want %s)", expectedSeq, entry.Prev, prev)
		}
		wantHash := ComputeHash(entry.Seq, entry.TS, entry.Prev, entry.Data)
		if entry.Hash != wantHash {
			return count, prev, fmt.Errorf("line %d: hash mismatch (got %s, want %s)", expectedSeq, entry.Hash, wantHash)
		}
		prev = entry.Hash
		expectedSeq++
		count++
	}
	if err := scanner.Err(); err != nil {
		return count, prev, err
	}
	if count == 0 {
		return 0, GenesisHash, fmt.Errorf("trace ledger is empty")
	}
	return count, prev, nil
}
