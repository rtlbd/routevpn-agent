// Package store keeps the Agent's local state in one bbolt file
// (STATE_DIR/agent.db): the generation applied for each peer, tombstones
// of revoked peers, and the usage counter epochs. 3x-ui holds the peers
// themselves; this is what it cannot hold. The file is locked, so two
// Agents can never use the same state.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
)

var (
	bucketApplied    = []byte("applied")
	bucketTombstones = []byte("tombstones")
	bucketUsage      = []byte("usage")
	bucketMeta       = []byte("meta")
	bucketEngines    = []byte("engines")
)

// TombstoneRetention is how long a revoked peer's tombstone is kept. The
// Core's commands expire after 20 s and its jobs retry for at most about an
// hour, so a late command is far older than this allows.
const TombstoneRetention = 30 * 24 * time.Hour

// Applied is what the Agent last applied for a peer.
type Applied struct {
	Generation uint64    `json:"gen"`
	Engine     string    `json:"engine"`
	At         time.Time `json:"at"`
}

// Tombstone marks a revoked peer: commands with a generation not above it
// must not bring the peer back.
type Tombstone struct {
	Generation uint64    `json:"gen"`
	At         time.Time `json:"at"`
}

// Usage is the state of a peer's cumulative traffic report.
type Usage struct {
	Epoch    uint64 `json:"epoch"`
	Sequence uint64 `json:"seq"`
	Rx       uint64 `json:"rx"`
	Tx       uint64 `json:"tx"`
	// Reported is false until the current values were sent.
	Reported bool `json:"reported"`
}

// EngineSettings is the last EnsureEngine applied to an engine (the
// Core's ADR-0035), kept so that the inbound can be restored without the
// Core. The server key stays sealed to the Agent's sealing key.
type EngineSettings struct {
	Generation uint64            `json:"gen"`
	SealedKey  []byte            `json:"sealed_key"`
	Params     map[string]string `json:"params"`
	At         time.Time         `json:"at"`
}

// Store is safe for concurrent use.
type Store struct {
	db *bolt.DB

	// digestBegun and digestDone count the writes that may change the
	// desired-set digest (every update): digestBegun is bumped before
	// such a write commits, digestDone after it returned. While they
	// differ a write is in flight. The digest is cached by digestBegun,
	// and only by a status that saw them equal and digestBegun unchanged
	// once its read transaction had started (SyncStatus, sync.go).
	digestBegun atomic.Uint64
	digestDone  atomic.Uint64
	dmu         sync.Mutex
	digest      digestCache

	// Test hooks (nil outside tests).
	testAfterCommit      func()
	testBeforeStatusRead func()
}

// update runs fn in one read-write transaction (fsynced on commit) and
// invalidates the cached desired-set digest. Every write of this package
// goes through update, updateIfChanged, or updateKeepsDigest when it can
// never change the digest (TestEveryWriteInvalidatesOrIsListed).
func (s *Store) update(fn func(*bolt.Tx) error) error {
	// Before the commit: a status whose read transaction sees it also
	// sees the count change. After it returned (deferred, so a panic
	// cannot leave the write in flight): until then no status uses or
	// fills the cache.
	s.digestBegun.Add(1)
	defer s.digestDone.Add(1)
	err := s.db.Update(fn)
	if s.testAfterCommit != nil {
		s.testAfterCommit()
	}
	return err
}

// updateIfChanged is update for writes that change the digest's inputs
// only sometimes and know when (they run often, mostly deleting nothing):
// the digest is invalidated when fn reports a change, or fails.
func (s *Store) updateIfChanged(fn func(*bolt.Tx) (bool, error)) error {
	began := false
	defer func() {
		if began {
			s.digestDone.Add(1)
		}
	}()
	err := s.db.Update(func(tx *bolt.Tx) error {
		changed, err := fn(tx)
		if changed || err != nil {
			began = true
			s.digestBegun.Add(1) // inside the transaction: before its commit
		}
		return err
	})
	if err != nil && !began {
		began = true // the commit failed: invalidate (cautious)
		s.digestBegun.Add(1)
	}
	return err
}

// updateKeepsDigest is update for writes that touch none of the digest's
// inputs: the desired records, the tombstones, and the existence, op and
// generation of the peer states. They are the frequent ones (usage,
// applied records, reported marks, outcomes, meta).
func (s *Store) updateKeepsDigest(fn func(*bolt.Tx) error) error {
	return s.db.Update(fn)
}

// Open opens (or creates) the database. A second Agent on the same file
// fails after timeout.
func Open(path string, timeout time.Duration) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: timeout})
	if errors.Is(err, berrors.ErrTimeout) {
		return nil, fmt.Errorf("store %s: locked by another process (is another routevpn-agent running?)", path)
	}
	if err != nil {
		return nil, fmt.Errorf("store %s: %w", path, err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketApplied, bucketTombstones, bucketUsage, bucketMeta, bucketEngines} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func get[T any](tx *bolt.Tx, bucket []byte, key string) (*T, error) {
	raw := tx.Bucket(bucket).Get([]byte(key))
	if raw == nil {
		return nil, nil
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("store: %s/%s: %w", bucket, key, err)
	}
	return &v, nil
}

func put(tx *bolt.Tx, bucket []byte, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Bucket(bucket).Put([]byte(key), raw)
}

// PeerState is a peer's applied generation and tombstone, either may be nil.
func (s *Store) PeerState(peerID string) (applied *Applied, tomb *Tombstone, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		var err error
		if applied, err = get[Applied](tx, bucketApplied, peerID); err != nil {
			return err
		}
		tomb, err = get[Tombstone](tx, bucketTombstones, peerID)
		return err
	})
	return applied, tomb, err
}

// SetApplied records that generation gen of the peer is on the engine.
func (s *Store) SetApplied(peerID string, a Applied) error {
	return s.updateKeepsDigest(func(tx *bolt.Tx) error { return put(tx, bucketApplied, peerID, a) })
}

// SetAppliedMany records several peers in one transaction.
func (s *Store) SetAppliedMany(m map[string]Applied) error {
	if len(m) == 0 {
		return nil
	}
	return s.updateKeepsDigest(func(tx *bolt.Tx) error {
		for id, a := range m {
			if err := put(tx, bucketApplied, id, a); err != nil {
				return err
			}
		}
		return nil
	})
}

// Revoke removes the applied record and raises the tombstone to gen (it
// never lowers one).
func (s *Store) Revoke(peerID string, gen uint64, now time.Time) error {
	return s.update(func(tx *bolt.Tx) error { return revoke(tx, peerID, gen, now) })
}

func revoke(tx *bolt.Tx, peerID string, gen uint64, now time.Time) error {
	if err := tx.Bucket(bucketApplied).Delete([]byte(peerID)); err != nil {
		return err
	}
	t, err := get[Tombstone](tx, bucketTombstones, peerID)
	if err != nil {
		return err
	}
	if t != nil && t.Generation >= gen {
		return nil
	}
	return put(tx, bucketTombstones, peerID, Tombstone{Generation: gen, At: now})
}

// Forget removes the applied record of peers a reconciliation removed
// (they were not revoked, so no tombstone).
func (s *Store) Forget(peerIDs []string) error {
	if len(peerIDs) == 0 {
		return nil
	}
	return s.updateKeepsDigest(func(tx *bolt.Tx) error {
		for _, id := range peerIDs {
			if err := tx.Bucket(bucketApplied).Delete([]byte(id)); err != nil {
				return err
			}
		}
		return nil
	})
}

// AllApplied returns every applied record.
func (s *Store) AllApplied() (map[string]Applied, error) {
	out := map[string]Applied{}
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketApplied).ForEach(func(k, v []byte) error {
			var a Applied
			if err := json.Unmarshal(v, &a); err != nil {
				return fmt.Errorf("store: applied/%s: %w", k, err)
			}
			out[string(k)] = a
			return nil
		})
	})
	return out, err
}

// Tombstones returns every tombstone.
func (s *Store) Tombstones() (map[string]Tombstone, error) {
	out := map[string]Tombstone{}
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketTombstones).ForEach(func(k, v []byte) error {
			var t Tombstone
			if err := json.Unmarshal(v, &t); err != nil {
				return fmt.Errorf("store: tombstones/%s: %w", k, err)
			}
			out[string(k)] = t
			return nil
		})
	})
	return out, err
}

// PruneTombstones deletes tombstones older than TombstoneRetention.
func (s *Store) PruneTombstones(now time.Time) (int, error) {
	n := 0
	err := s.updateIfChanged(func(tx *bolt.Tx) (bool, error) {
		n = 0
		b := tx.Bucket(bucketTombstones)
		var old [][]byte
		err := b.ForEach(func(k, v []byte) error {
			var t Tombstone
			if json.Unmarshal(v, &t) == nil && now.Sub(t.At) > TombstoneRetention {
				old = append(old, append([]byte(nil), k...))
			}
			return nil
		})
		if err != nil {
			return false, err
		}
		for _, k := range old {
			if err := b.Delete(k); err != nil {
				return true, err
			}
		}
		n = len(old)
		return n > 0, nil
	})
	return n, err
}

// NewUsageEpoch starts a new counter epoch for peers whose engine counters
// restart from zero (the client was created again).
func (s *Store) NewUsageEpoch(peerIDs ...string) error {
	if len(peerIDs) == 0 {
		return nil
	}
	return s.updateKeepsDigest(func(tx *bolt.Tx) error {
		for _, id := range peerIDs {
			u, err := get[Usage](tx, bucketUsage, id)
			if err != nil {
				return err
			}
			next := Usage{Epoch: 1}
			if u != nil {
				next.Epoch = u.Epoch + 1
			}
			if err := put(tx, bucketUsage, id, next); err != nil {
				return err
			}
		}
		return nil
	})
}

// Sample is one observed reading of a peer's cumulative counters.
type Sample struct {
	PeerID string
	Rx, Tx uint64
	Epoch  uint64
	Seq    uint64
}

// ObserveUsage records readings and returns the samples to report: peers
// whose counters changed since the last report, or that were never
// reported. A counter that went down starts a new epoch.
func (s *Store) ObserveUsage(readings map[string][2]uint64) ([]Sample, error) {
	var out []Sample
	err := s.updateKeepsDigest(func(tx *bolt.Tx) error {
		for id, r := range readings {
			u, err := get[Usage](tx, bucketUsage, id)
			if err != nil {
				return err
			}
			if u == nil {
				u = &Usage{Epoch: 1}
			}
			rx, txb := r[0], r[1]
			if rx < u.Rx || txb < u.Tx {
				u = &Usage{Epoch: u.Epoch + 1}
			}
			if u.Reported && rx == u.Rx && txb == u.Tx {
				continue
			}
			u.Rx, u.Tx = rx, txb
			u.Sequence++
			u.Reported = true
			if err := put(tx, bucketUsage, id, u); err != nil {
				return err
			}
			out = append(out, Sample{PeerID: id, Rx: rx, Tx: txb, Epoch: u.Epoch, Seq: u.Sequence})
		}
		return nil
	})
	return out, err
}

// UnreportUsage marks samples as not sent (the message failed), so the
// next round sends them again with a new sequence.
func (s *Store) UnreportUsage(peerIDs []string) error {
	return s.updateKeepsDigest(func(tx *bolt.Tx) error {
		for _, id := range peerIDs {
			u, err := get[Usage](tx, bucketUsage, id)
			if err != nil {
				return err
			}
			if u == nil {
				continue // never observed: nothing to resend
			}
			u.Reported = false
			if err := put(tx, bucketUsage, id, u); err != nil {
				return err
			}
		}
		return nil
	})
}

// Meta reads a small string value.
func (s *Store) Meta(key string) (string, error) {
	var v string
	err := s.db.View(func(tx *bolt.Tx) error {
		v = string(tx.Bucket(bucketMeta).Get([]byte(key)))
		return nil
	})
	return v, err
}

// SetMeta writes a small string value.
func (s *Store) SetMeta(key, value string) error {
	return s.updateKeepsDigest(func(tx *bolt.Tx) error { return tx.Bucket(bucketMeta).Put([]byte(key), []byte(value)) })
}

// EngineSettings returns the settings last applied to an engine, or nil.
func (s *Store) EngineSettings(engineID string) (*EngineSettings, error) {
	var e *EngineSettings
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		e, err = get[EngineSettings](tx, bucketEngines, engineID)
		return err
	})
	return e, err
}

// SetEngineSettings records the settings applied to an engine.
func (s *Store) SetEngineSettings(engineID string, e EngineSettings) error {
	return s.updateKeepsDigest(func(tx *bolt.Tx) error { return put(tx, bucketEngines, engineID, e) })
}

// AllEngineSettings returns the applied settings of every engine.
func (s *Store) AllEngineSettings() (map[string]EngineSettings, error) {
	out := map[string]EngineSettings{}
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketEngines).ForEach(func(k, v []byte) error {
			var e EngineSettings
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("store: engines/%s: %w", k, err)
			}
			out[string(k)] = e
			return nil
		})
	})
	return out, err
}
