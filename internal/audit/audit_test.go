package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type failingWriter struct {
	w    *bytes.Buffer
	fail bool
}

func (f *failingWriter) Write(b []byte) (int, error) {
	if f.fail {
		return 0, errors.New("disk full")
	}
	return f.w.Write(b)
}

func TestSequenceAndChain(t *testing.T) {
	var out, errs bytes.Buffer
	fw := &failingWriter{w: &out}
	l := &Logger{W: fw, Err: &errs, Now: func() time.Time { return time.Unix(0, 0) }}
	l.Log(Event{Event: "grant"})
	l.Log(Event{Event: "deny"})
	fw.fail = true
	l.Log(Event{Event: "lost"})
	fw.fail = false
	l.Log(Event{Event: "grant"})

	if !strings.Contains(errs.String(), "event 3 (lost) not written: disk full") {
		t.Fatalf("stderr = %q", errs.String())
	}
	var lines [][]byte
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		lines = append(lines, append([]byte(nil), sc.Bytes()...))
	}
	wantSeq := []uint64{1, 2, 4}
	prev := strings.Repeat("0", 64)
	for i, line := range lines {
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		if e.Seq != wantSeq[i] || e.Prev != prev {
			t.Fatalf("line %d: seq %d prev %s, want seq %d prev %s", i, e.Seq, e.Prev, wantSeq[i], prev)
		}
		sum := sha256.Sum256(append(line, '\n'))
		prev = hex.EncodeToString(sum[:])
	}
}
