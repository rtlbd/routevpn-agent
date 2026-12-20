package agent

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// Directory maps peer IDs to the desired peers kept in the store, for the
// direct AmneziaWG engine (awg.Directory): UAPI knows peers only by their
// public keys. A record that cannot be decoded or no longer passes
// engine.ParsePeer is treated as removed (L5): it names no peer, so the
// engine never keeps a key for it.
//
// Revision sync (sync.go) deletes a removed peer's desired record when the
// remove is stored, before the engine is touched; the peer's pending state
// keeps that record until the engine is read back without its key. The
// Directory falls back to it, so the engine still finds the key to remove
// (also after a restart), and still names the peer while it is there. A
// kept key that a desired peer now uses belongs to that peer: it is never
// named for the removal.
type Directory struct {
	st *store.Store

	mu     sync.Mutex
	keysTx int               // the store state keys was read at
	keys   map[string]string // desired public key -> peer ID
}

// NewDirectory returns the store's Directory.
func NewDirectory(st *store.Store) *Directory { return &Directory{st: st} }

// Peer returns the peer whose key a removal of peerID must drop: the
// record a pending removal keeps, else the desired peer; and whether there
// is one. The engine asks only when it removes a peer.
func (d *Directory) Peer(peerID string) (engine.Peer, bool, error) {
	kept, txid, err := d.st.RemovalRecord(peerID)
	if err != nil {
		return engine.Peer{}, false, fmt.Errorf("%w: pending removals: %w", engine.ErrUnavailable, err)
	}
	if kept != nil {
		owners, err := d.desiredKeys(txid)
		if err != nil {
			return engine.Peer{}, false, err
		}
		if owner, ok := owners[string(kept.PublicKey)]; ok && owner != peerID {
			return engine.Peer{}, false, nil // another desired peer's key now
		}
		if p, ok := keptPeer(peerID, *kept); ok {
			return p, true, nil
		}
	}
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

// Peers returns every desired peer by ID, and the peers whose removal is
// still pending (their kept records), unless a desired peer uses the key.
func (d *Directory) Peers() (map[string]engine.Peer, error) {
	all, _, err := d.st.AllDesired()
	if err != nil {
		return nil, fmt.Errorf("%w: desired peers: %w", engine.ErrUnavailable, err)
	}
	out := make(map[string]engine.Peer, len(all))
	used := make(map[string]bool, len(all))
	for id, rec := range all {
		if p, err := desiredPeer(id, rec); err == nil {
			out[id] = p
			used[string(p.PublicKey)] = true
		}
	}
	kept, _, err := d.st.RemovalRecords()
	if err != nil {
		return nil, fmt.Errorf("%w: pending removals: %w", engine.ErrUnavailable, err)
	}
	for id, rec := range kept {
		if _, desired := out[id]; desired || used[string(rec.PublicKey)] {
			continue
		}
		if p, ok := keptPeer(id, rec); ok {
			out[id] = p
			used[string(p.PublicKey)] = true
		}
	}
	return out, nil
}

// desiredKeys returns the owners of the desired keys as of store state
// txid or later (cached while the store is unchanged).
func (d *Directory) desiredKeys(txid int) (map[string]string, error) {
	d.mu.Lock()
	if d.keys != nil && d.keysTx >= txid {
		k := d.keys
		d.mu.Unlock()
		return k, nil
	}
	d.mu.Unlock()
	keys, at, err := d.st.DesiredKeys()
	if err != nil {
		return nil, fmt.Errorf("%w: desired peers: %w", engine.ErrUnavailable, err)
	}
	d.mu.Lock()
	if at >= d.keysTx {
		d.keys, d.keysTx = keys, at
	}
	d.mu.Unlock()
	return keys, nil
}

// keptPeer is the peer a kept record names; only its key must be valid.
func keptPeer(id string, rec store.Desired) (engine.Peer, bool) {
	if p, err := desiredPeer(id, rec); err == nil {
		return p, true
	}
	if len(rec.PublicKey) != 32 {
		return engine.Peer{}, false
	}
	e := rec.EngineID
	if e == "" {
		e = engine.DefaultID
	}
	return engine.Peer{ID: id, PublicKey: append([]byte(nil), rec.PublicKey...), Generation: max(rec.Generation, 1), Engine: e}, true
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
