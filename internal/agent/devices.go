package agent

import (
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// deviceWindow is how long after the panel last logged a new failure of an
// inbound's AmneziaWG device the device still counts as failing: 3x-ui
// could not bring it up (its port is taken, say), or could not apply the
// inbound's current clients to it (a malformed key), so new peers do not
// reach it. 3x-ui retries every 10 s and logs every failure, so a failure
// that persists is seen again within this window at every handshake
// interval; the window covers three of its passes on top of the Agent's own
// interval.
func (a *Agent) deviceWindow() time.Duration {
	return a.o.Config.HandshakeInterval + 30*time.Second
}

// deviceState is what the Agent last saw of one inbound's device.
type deviceState struct {
	line    string    // the newest device line seen
	failed  bool      // that line is a failure
	err     string    // its error
	newFail time.Time // when a failure line was last seen for the first time
}

// observeDevices records the newest device events. Only lines that are new
// since the previous read count: the first read after a start only sets the
// baseline, so a failure logged before it (perhaps long fixed by an inbound
// that no longer runs) is not reported.
func (a *Agent) observeDevices(events map[int]engine.DeviceEvent) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices == nil {
		a.devices = map[int]*deviceState{}
	}
	primed := a.devicesPrimed
	a.devicesPrimed = true
	for id := range a.devices {
		if _, ok := events[id]; !ok {
			delete(a.devices, id) // its lines left the panel's log buffer, or not an engine any more
		}
	}
	for id, ev := range events {
		st := a.devices[id]
		if st == nil {
			st = &deviceState{}
			a.devices[id] = st
		}
		if st.line == ev.Line {
			continue
		}
		wasDown := a.deviceDownLocked(st, now)
		st.line, st.failed, st.err = ev.Line, ev.Failed, ev.Error
		if ev.Failed && primed {
			st.newFail = now
			if !wasDown {
				a.log.Warn("3x-ui cannot bring up or update an AmneziaWG device", slog.Int("inbound", id), slog.String("error", printable(ev.Error)))
			}
		} else if !ev.Failed && wasDown {
			a.log.Info("AmneziaWG device started again", slog.Int("inbound", id))
		}
	}
}

func (a *Agent) deviceDownLocked(st *deviceState, now time.Time) bool {
	return st.failed && !st.newFail.IsZero() && now.Sub(st.newFail) <= a.deviceWindow()
}

// devicesDown returns one line for each engine of v whose device is
// failing, by inbound.
func (a *Agent) devicesDown(v *engine.View) []string {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	var ids []int
	byID := map[int]*engine.Info{}
	for _, e := range v.Engines {
		if st := a.devices[e.InboundID]; st != nil && a.deviceDownLocked(st, now) {
			ids = append(ids, e.InboundID)
			byID[e.InboundID] = e
		}
	}
	sort.Ints(ids)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		e := byID[id]
		out = append(out, fmt.Sprintf("engine %s (inbound %d, port %d): 3x-ui cannot bring up or update its AmneziaWG device: %s",
			e.ID, id, e.ListenPort, a.devices[id].err))
	}
	return out
}
