package agent

import (
	"errors"
	"fmt"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// Directory maps peer IDs to the desired peers kept in the store, for the
// direct AmneziaWG engine (awg.Directory): UAPI knows peers only by their
// public keys. A record that cannot be decoded or no longer passes
// engine.ParsePeer is treated as removed (L5): it names no peer, so the
// engine never keeps a key for it.
type Directory struct{ st *store.Store }

// NewDirectory returns the store's Directory.
func NewDirectory(st *store.Store) *Directory { return &Directory{st: st} }

// Peer returns the desired peer peerID, and whether there is one.
func (d *Directory) Peer(peerID string) (engine.Peer, bool, error) {
	rec, err := d.st.Desired(peerID)
	if errors.Is(err, store.ErrCorrupt) {
		return engine.Peer{}, false, nil
	}
	if err != nil {
		return engine.Peer{}, false, fmt.Errorf("%w: desired peers: %w", engine.ErrUnavailable, err)
	}
	if rec == nil {
		return engine.Peer{}, false, nil
	}
	p, err := desiredPeer(peerID, *rec)
	if err != nil {
		return engine.Peer{}, false, nil
	}
	return p, true, nil
}

// Peers returns every desired peer by ID.
func (d *Directory) Peers() (map[string]engine.Peer, error) {
	all, _, err := d.st.AllDesired()
	if err != nil {
		return nil, fmt.Errorf("%w: desired peers: %w", engine.ErrUnavailable, err)
	}
	out := make(map[string]engine.Peer, len(all))
	for id, rec := range all {
		if p, err := desiredPeer(id, rec); err == nil {
			out[id] = p
		}
	}
	return out, nil
}

// desiredPeer converts a stored record with the same checks as a command.
func desiredPeer(id string, d store.Desired) (engine.Peer, error) {
	return engine.ParsePeer(id, d.PublicKey, d.AllowedIPs, d.Generation, d.EngineID)
}

// desiredRecord is the stored form of a peer.
func desiredRecord(p engine.Peer, now time.Time) store.Desired {
	return store.Desired{Generation: p.Generation, PublicKey: append([]byte(nil), p.PublicKey...),
		AllowedIPs: engine.IPStrings(p.AllowedIPs), EngineID: p.Engine, UpdatedAt: now.UTC()}
}
