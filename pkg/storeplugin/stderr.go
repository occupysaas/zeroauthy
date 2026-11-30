package storeplugin

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/logscrub"
)

// A storage plugin's stderr reaches the server log only through this sink
// (Plan 45a §7.3): each line is cut at stderrLineCap bytes, scrubbed with
// logscrub.ScrubLine, and at most stderrBurst lines pass per stderrWindow;
// the rest are counted and reported once the window ends.
const (
	stderrLineCap   = 8 << 10
	stderrBurst     = 100
	stderrWindow    = 10 * time.Second
	truncatedSuffix = " …[truncated]"
)

type stderrSink struct {
	mu        sync.Mutex
	out       io.Writer
	now       func() time.Time
	line      []byte
	truncated bool
	window    time.Time
	passed    int
	dropped   int
}

func newStderrSink(out io.Writer, now func() time.Time) *stderrSink {
	return &stderrSink{out: out, now: now}
}

// Write accepts any split of the stream; it never fails, so the plugin
// host's logger never stalls on it.
func (s *stderrSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range p {
		if b == '\n' {
			s.emit()
			continue
		}
		if len(s.line) < stderrLineCap {
			s.line = append(s.line, b)
		} else {
			s.truncated = true
		}
	}
	return len(p), nil
}

func (s *stderrSink) emit() {
	line, truncated := string(s.line), s.truncated
	s.line, s.truncated = s.line[:0], false
	now := s.now()
	if now.Sub(s.window) >= stderrWindow {
		if s.dropped > 0 {
			fmt.Fprintf(s.out, "storage plugin: %d stderr lines suppressed (rate limit)\n", s.dropped)
		}
		s.window, s.passed, s.dropped = now, 0, 0
	}
	if s.passed >= stderrBurst {
		s.dropped++
		return
	}
	s.passed++
	line = logscrub.ScrubLine(line)
	if len(line) > stderrLineCap {
		line, truncated = line[:stderrLineCap], true
	}
	if truncated {
		line += truncatedSuffix
	}
	_, _ = io.WriteString(s.out, line+"\n")
}
