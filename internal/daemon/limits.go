package daemon

import (
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// maxConnsPerUID bounds the control connections one user can hold open at
// a time (issue #136); root is not limited. A user normally has a few: one
// per running Firefox (the native host's subscription) and one per command
// in progress. It is above execBurst, so a burst of session starts that the
// exec limit allows is not cut here.
const maxConnsPerUID = 256

// connLimiter counts the open control connections per uid. The zero value
// is ready to use.
type connLimiter struct {
	mu   sync.Mutex
	open map[uint32]int
}

// acquire takes a slot for uid and reports whether there was one. Every
// successful acquire needs a release.
func (l *connLimiter) acquire(uid uint32, max int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if uid != 0 && l.open[uid] >= max {
		return false
	}
	if l.open == nil {
		l.open = map[uint32]int{}
	}
	l.open[uid]++
	return true
}

func (l *connLimiter) release(uid uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[uid]--; l.open[uid] <= 0 {
		delete(l.open, uid)
	}
}

// logGate lets one message through per interval, so that a client cannot
// fill the log with refusals.
type logGate struct{ last atomic.Int64 }

func (g *logGate) pass(now time.Time, every time.Duration) bool {
	last := g.last.Load()
	return (last == 0 || now.Sub(time.Unix(0, last)) >= every) && g.last.CompareAndSwap(last, now.UnixNano())
}

// logPanic ends a panic that came out of the work for one client, so that
// it costs that client its connection and not every user the daemon (issue
// #136). Call it deferred, with recover() as v. Code that can panic must
// release its locks with defer: after a recovered panic nothing else does.
func logPanic(log *slog.Logger, v any, attrs ...any) bool {
	if v == nil {
		return false
	}
	log.Error("internal error (panic); the daemon continues", append(attrs, "panic", v, "stack", string(debug.Stack()))...)
	return true
}
