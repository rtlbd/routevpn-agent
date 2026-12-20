package store

// The direct AmneziaWG engine (ENGINE_BACKEND=awg) keeps no peer of its
// own across a restart: its peers live only in the running process. The
// Agent therefore keeps the Core's desired peers here, written before the
// engine is touched, and restores the engine from them (phase 1 contract,
// docs/architecture.md#amneziawg-engine). Nothing here is used with the
// 3x-ui engine: the bucket is created on the first write, so a 3x-ui
// node's agent.db never changes.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

var bucketDesired = []byte("desired")

// Meta keys of the awg engine.
const (
	// MetaDesiredComplete is "1" once a full Core Reconcile replaced the
	// desired set: from then on it is the whole truth and a restore may
	// remove every other engine peer.
	MetaDesiredComplete = "awg.desired_complete"
	// MetaRefusedAt is when the Core refused this node's certificate (L2),
	// RFC 3339 with nanoseconds; absent when not refused.
	MetaRefusedAt = "refused_at"
	// MetaCoreTimeFloor is the highest Core time seen (L4), RFC 3339.
	MetaCoreTimeFloor = "core_time_floor"
	// MetaClockOffset is the Core's clock minus this node's (L4), in
	// nanoseconds.
	MetaClockOffset = "clock_offset"
)

// ErrCorrupt marks a stored record that cannot be decoded.
var ErrCorrupt = errors.New("store: corrupt record")

// Desired is a peer the Core wants on this node (awg engine).
type Desired struct {
	Generation uint64   `json:"gen"`
	PublicKey  []byte   `json:"public_key"`
	AllowedIPs []string `json:"allowed_ips"`
	EngineID   string   `json:"engine_id"`
	// NotAfter is the peer's local expiry, set only by revision sync
	// (PeerSync, ADR-0048); zero means no expiry. The Core leaves it unset
	// until Phase 3.
	NotAfter  time.Time `json:"not_after,omitzero"`
	UpdatedAt time.Time `json:"updated_at"`
}

func decodeDesired(k, v []byte) (Desired, error) {
	var d Desired
	if err := json.Unmarshal(v, &d); err != nil {
		return Desired{}, fmt.Errorf("%w: desired/%s: %w", ErrCorrupt, k, err)
	}
	return d, nil
}

func desiredBucket(tx *bolt.Tx) (*bolt.Bucket, error) {
	return tx.CreateBucketIfNotExists(bucketDesired)
}

// Desired returns a peer's desired record, or nil. A record that cannot
// be decoded is an error wrapping ErrCorrupt.
func (s *Store) Desired(peerID string) (*Desired, error) {
	var out *Desired
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketDesired)
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(peerID))
		if raw == nil {
			return nil
		}
		d, err := decodeDesired([]byte(peerID), raw)
		if err != nil {
			return err
		}
		out = &d
		return nil
	})
	return out, err
}

// AllDesired returns every decodable desired record, and the IDs of those
// that cannot be decoded.
func (s *Store) AllDesired() (map[string]Desired, []string, error) {
	out := map[string]Desired{}
	var corrupt []string
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketDesired)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			d, err := decodeDesired(k, v)
			if err != nil {
				corrupt = append(corrupt, string(k))
				return nil
			}
			out[string(k)] = d
			return nil
		})
	})
	return out, corrupt, err
}

// PutDesired records one desired peer (one fsynced transaction).
func (s *Store) PutDesired(peerID string, d Desired) error {
	return s.PutDesiredMany(map[string]Desired{peerID: d})
}

// PutDesiredMany records several desired peers in one transaction.
func (s *Store) PutDesiredMany(m map[string]Desired) error {
	if len(m) == 0 {
		return nil
	}
	return s.update(func(tx *bolt.Tx) error {
		b, err := desiredBucket(tx)
		if err != nil {
			return err
		}
		for id, d := range m {
			raw, err := json.Marshal(d)
			if err != nil {
				return err
			}
			if err := setExpiry(tx, id, getDesired(tx, id), d.NotAfter); err != nil {
				return err
			}
			if err := b.Put([]byte(id), raw); err != nil {
				return err
			}
		}
		return nil
	})
}

// PutDesiredSet replaces the whole desired set with m in one transaction
// (a Core Reconcile). complete also records MetaDesiredComplete.
func (s *Store) PutDesiredSet(m map[string]Desired, complete bool) error {
	return s.update(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketDesired) != nil {
			if err := tx.DeleteBucket(bucketDesired); err != nil {
				return err
			}
		}
		if tx.Bucket(bucketExpiry) != nil {
			if err := tx.DeleteBucket(bucketExpiry); err != nil {
				return err
			}
		}
		b, err := desiredBucket(tx)
		if err != nil {
			return err
		}
		for id, d := range m {
			raw, err := json.Marshal(d)
			if err != nil {
				return err
			}
			if err := b.Put([]byte(id), raw); err != nil {
				return err
			}
			if err := setExpiry(tx, id, nil, d.NotAfter); err != nil {
				return err
			}
		}
		if complete {
			return tx.Bucket(bucketMeta).Put([]byte(MetaDesiredComplete), []byte("1"))
		}
		return nil
	})
}

// DeleteDesired removes desired records and the applied records of the
// same peers, without a tombstone (a corrupt record is treated as removed).
func (s *Store) DeleteDesired(peerIDs []string) error {
	if len(peerIDs) == 0 {
		return nil
	}
	return s.update(func(tx *bolt.Tx) error {
		b, err := desiredBucket(tx)
		if err != nil {
			return err
		}
		for _, id := range peerIDs {
			if err := setExpiry(tx, id, getDesired(tx, id), time.Time{}); err != nil {
				return err
			}
			if err := b.Delete([]byte(id)); err != nil {
				return err
			}
			if err := tx.Bucket(bucketApplied).Delete([]byte(id)); err != nil {
				return err
			}
		}
		return nil
	})
}

// RevokeDesired deletes the peer's desired and applied records and raises
// its tombstone to gen (never lowers it), in one transaction.
func (s *Store) RevokeDesired(peerID string, gen uint64, now time.Time) error {
	return s.update(func(tx *bolt.Tx) error {
		b, err := desiredBucket(tx)
		if err != nil {
			return err
		}
		if err := setExpiry(tx, peerID, getDesired(tx, peerID), time.Time{}); err != nil {
			return err
		}
		if err := b.Delete([]byte(peerID)); err != nil {
			return err
		}
		return revoke(tx, peerID, gen, now)
	})
}

// DesiredComplete reports MetaDesiredComplete.
func (s *Store) DesiredComplete() (bool, error) {
	v, err := s.Meta(MetaDesiredComplete)
	return v == "1", err
}

// RefusedAt returns when the Core refused this node, zero when it did not.
func (s *Store) RefusedAt() (time.Time, error) {
	v, err := s.Meta(MetaRefusedAt)
	if err != nil || v == "" {
		return time.Time{}, err
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		// Unreadable: still refused (the safe reading).
		return time.Unix(0, 0).UTC(), nil
	}
	return t, nil
}

// SetRefusedAt records the refusal (fsynced).
func (s *Store) SetRefusedAt(t time.Time) error {
	return s.SetMeta(MetaRefusedAt, t.UTC().Format(time.RFC3339Nano))
}

// ClearRefused forgets the refusal.
func (s *Store) ClearRefused() error {
	return s.updateKeepsDigest(func(tx *bolt.Tx) error { return tx.Bucket(bucketMeta).Delete([]byte(MetaRefusedAt)) })
}

// TimeFloor returns the highest Core time recorded and the clock offset;
// zero values when none was recorded or they cannot be read.
func (s *Store) TimeFloor() (floor time.Time, offset time.Duration, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		m := tx.Bucket(bucketMeta)
		if raw := m.Get([]byte(MetaCoreTimeFloor)); raw != nil {
			if t, perr := time.Parse(time.RFC3339Nano, string(raw)); perr == nil {
				floor = t
			}
		}
		if raw := m.Get([]byte(MetaClockOffset)); raw != nil {
			if n, perr := strconv.ParseInt(string(raw), 10, 64); perr == nil {
				offset = time.Duration(n)
			}
		}
		return nil
	})
	return floor, offset, err
}

// SetTimeFloor records the Core time floor (never lowered) and the clock
// offset in one transaction.
func (s *Store) SetTimeFloor(floor time.Time, offset time.Duration) error {
	return s.updateKeepsDigest(func(tx *bolt.Tx) error {
		m := tx.Bucket(bucketMeta)
		if raw := m.Get([]byte(MetaCoreTimeFloor)); raw != nil {
			if old, err := time.Parse(time.RFC3339Nano, string(raw)); err == nil && old.After(floor) {
				floor = old
			}
		}
		if err := m.Put([]byte(MetaCoreTimeFloor), []byte(floor.UTC().Format(time.RFC3339Nano))); err != nil {
			return err
		}
		return m.Put([]byte(MetaClockOffset), []byte(strconv.FormatInt(int64(offset), 10)))
	})
}
