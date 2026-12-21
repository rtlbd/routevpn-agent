package store

// Revision sync ("peersync.v1", the Core's ADR-0048) keeps the node's
// desired peers as node-scoped revisions. Only the direct AmneziaWG engine
// uses it; the buckets below are created on the first write, so a 3x-ui
// node's agent.db never changes.
//
//   - sync/cursor: the cursor (durable_revision, snapshot_revision, the
//     node it belongs to and the last committed snapshot).
//   - peerstate/<peer_id>: the engine work for one peer at one generation
//     (op upsert or remove; pending, applied or failed; reported or not).
//     A remove keeps the record (public key) of the desired peer it
//     replaced until the engine is read back without that key: the
//     desired record is gone by then, and the engine knows peers only by
//     their keys.
//   - staging/<snapshot_id>/: the chunks of a snapshot in transfer, by
//     big-endian chunk index, and its meta record.
//   - expiry/<not_after><peer_id>: an index of the desired records' local
//     expiry (8 bytes big-endian Unix nanoseconds, then the peer ID; empty
//     value), so local expiry never scans the whole desired set. It is a
//     hint: an entry is acted on only when the desired record still has
//     that not_after. The cursor's expiry_indexed says it is complete.
//
// Every method is one bbolt transaction (fsynced on commit): what a
// SyncAck reports is on disk before it is sent.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bucketSync      = []byte("sync")
	bucketPeerState = []byte("peerstate")
	bucketStaging   = []byte("staging")
	bucketExpiry    = []byte("expiry")
	keyCursor       = []byte("cursor")
	keyStagingMeta  = []byte("meta")
)

// MetaStoreID is the meta key of the store's random identity (UUID).
const MetaStoreID = "store_id"

// Bounds of the sync state.
const (
	// MaxSyncPeers is the most desired peers the store keeps (one engine's
	// limit, 65,536; the Core's owner decision 19).
	MaxSyncPeers = 1 << 16
	// MaxSnapshotEntries bounds the upserts and removes of one snapshot.
	MaxSnapshotEntries = 2 * MaxSyncPeers
	// MaxSnapshotChunks bounds a snapshot's chunk count.
	MaxSnapshotChunks = 4096
	// MaxExpiryPerCall bounds the peers one ExpireDesired removes, so a
	// mass expiry holds the store's write lock for one bounded
	// transaction at a time (the receipt path writes too).
	MaxExpiryPerCall = 4096
)

// Ops and statuses of a PeerState.
const (
	OpUpsert = "upsert"
	OpRemove = "remove"

	StatusPending = "pending"
	StatusApplied = "applied"
	StatusFailed  = "failed"
)

// Reasons the store itself gives to a failed upsert (never retried: only
// a new generation or a snapshot replaces them).
const (
	ReasonInvalidPeer  = "invalid_peer"
	ReasonTooManyPeers = "too_many_peers"
)

var (
	// ErrCursorMismatch: a delta does not continue the stored cursor.
	ErrCursorMismatch = errors.New("store: the delta does not continue the cursor")
	// ErrNoSnapshot: a chunk or end for a snapshot that was not begun.
	ErrNoSnapshot = errors.New("store: no such snapshot in staging")
	// ErrSnapshotInvalid: a staged snapshot failed validation; it was
	// discarded.
	ErrSnapshotInvalid = errors.New("store: snapshot invalid")
	// ErrSnapshotIncomplete: SNAPSHOT_END before every chunk was stored.
	ErrSnapshotIncomplete = errors.New("store: snapshot incomplete")
)

// Cursor is the stored sync cursor.
type Cursor struct {
	NodeID           string    `json:"node_id"`
	DurableRevision  uint64    `json:"durable_revision"`
	SnapshotRevision uint64    `json:"snapshot_revision"`
	SnapshotID       string    `json:"snapshot_id,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
	// NextExpiry is no later than the earliest Desired.NotAfter (zero:
	// none is set).
	NextExpiry time.Time `json:"next_expiry,omitzero"`
	// ExpiryIndexed: the expiry index names every desired record with a
	// NotAfter. A cursor written before the index existed reads false, and
	// the index is then built once (ExpireDesired, CommitSnapshot).
	ExpiryIndexed bool `json:"expiry_indexed,omitempty"`
}

// PeerState is the engine work for one peer.
type PeerState struct {
	Generation uint64 `json:"gen"`
	Op         string `json:"op"`
	Status     string `json:"status"`
	// LastError is a short code (never key material), with Status failed.
	LastError string `json:"last_error,omitempty"`
	Retryable bool   `json:"retryable"`
	Attempts  int    `json:"attempts"`
	// Reported is true once the current outcome was queued to the Core.
	Reported   bool      `json:"reported"`
	ReportedAt time.Time `json:"reported_at,omitzero"`
	// Removing is the desired record whose key must leave the engine: for
	// a remove, the record it replaced; for an upsert, an older record
	// with another key. Nil once the engine was read back without it.
	Removing  *Desired  `json:"removing,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SyncUpsert is one upsert of a delta or snapshot. Desired is nil when the
// peer failed the Agent's checks; Invalid then holds the reason code.
type SyncUpsert struct {
	ID         string   `json:"id"`
	Generation uint64   `json:"gen"`
	Desired    *Desired `json:"desired,omitempty"`
	Invalid    string   `json:"invalid,omitempty"`
}

// SyncRemove is one remove at a generation.
type SyncRemove struct {
	ID         string `json:"id"`
	Generation uint64 `json:"gen"`
}

// Chunk is one staged snapshot chunk.
type Chunk struct {
	Upserts []SyncUpsert `json:"upserts,omitempty"`
	Removes []SyncRemove `json:"removes,omitempty"`
}

type stagingMeta struct {
	NodeID  string `json:"node_id"`
	Target  uint64 `json:"target"`
	Count   uint32 `json:"count"`
	Entries int    `json:"entries"`
}

// SyncStatus is the cursor and apply health, as Event.sync_status reports
// it.
type SyncStatus struct {
	DurableRevision  uint64
	SnapshotRevision uint64
	FailedPeers      uint32
	PendingPeers     uint32
	StoreID          string
	Digest           [32]byte
	DesiredCount     uint32
	// Corrupt: a sync record could not be decoded (skipped).
	Corrupt bool
	// TxID identifies the database state read (bbolt's transaction ID).
	TxID int
}

// SyncChange is what a stored PeerSync changed.
type SyncChange struct {
	// Changed is true when anything for the engine changed.
	Changed bool
	// Renewed counts upserts that changed only the generation and
	// not_after of a peer the engine holds as applied: stored as applied
	// at once, with no engine work (their outcomes wait to be reported).
	Renewed int
	// Ignored counts upserts and removes fenced off by a generation.
	Ignored int
	// Durable is the cursor after the call.
	Durable uint64
}

// --- small helpers -----------------------------------------------------------

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// readCursor returns the stored cursor; one of another node, or none,
// reads as the zero cursor. corrupt is true when it cannot be decoded.
func readCursor(tx *bolt.Tx, nodeID string) (c Cursor, corrupt bool) {
	b := tx.Bucket(bucketSync)
	if b == nil {
		return Cursor{}, false
	}
	raw := b.Get(keyCursor)
	if raw == nil {
		return Cursor{}, false
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return Cursor{}, true
	}
	if c.NodeID != nodeID {
		return Cursor{}, false
	}
	return c, false
}

func writeCursor(tx *bolt.Tx, c Cursor) error {
	b, err := tx.CreateBucketIfNotExists(bucketSync)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return b.Put(keyCursor, raw)
}

func getPeerState(tx *bolt.Tx, id string) (*PeerState, error) {
	b := tx.Bucket(bucketPeerState)
	if b == nil {
		return nil, nil
	}
	raw := b.Get([]byte(id))
	if raw == nil {
		return nil, nil
	}
	var ps PeerState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return nil, fmt.Errorf("%w: peerstate/%s: %w", ErrCorrupt, id, err)
	}
	return &ps, nil
}

func putPeerState(tx *bolt.Tx, id string, ps *PeerState) error {
	b, err := tx.CreateBucketIfNotExists(bucketPeerState)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	return b.Put([]byte(id), raw)
}

func getDesired(tx *bolt.Tx, id string) *Desired {
	b := tx.Bucket(bucketDesired)
	if b == nil {
		return nil
	}
	raw := b.Get([]byte(id))
	if raw == nil {
		return nil
	}
	d, err := decodeDesired([]byte(id), raw)
	if err != nil {
		return nil // unreadable: treated as removed (L5)
	}
	return &d
}

func getTomb(tx *bolt.Tx, id string) *Tombstone {
	t, err := get[Tombstone](tx, bucketTombstones, id)
	if err != nil {
		return nil
	}
	return t
}

func cloneDesired(d *Desired) *Desired {
	if d == nil {
		return nil
	}
	c := *d
	c.PublicKey = slices.Clone(d.PublicKey)
	c.AllowedIPs = slices.Clone(d.AllowedIPs)
	return &c
}

// removalOf is the record whose key a removal of the peer must drop: the
// desired record, else the one an earlier pending state kept.
func removalOf(d *Desired, ps *PeerState) *Desired {
	if d != nil {
		return cloneDesired(d)
	}
	if ps != nil && ps.Removing != nil {
		return cloneDesired(ps.Removing)
	}
	return nil
}

// --- the expiry index -------------------------------------------------------------

// expiryNanos is t in Unix nanoseconds, clamped to 0..MaxInt64 (UnixNano
// is undefined outside it): the order of times is kept.
func expiryNanos(t time.Time) uint64 {
	switch {
	case t.Before(time.Unix(0, 0)):
		return 0
	case t.After(time.Unix(0, math.MaxInt64)):
		return math.MaxInt64
	}
	return uint64(t.UnixNano()) // clamped to 0..MaxInt64 above
}

func expiryKey(t time.Time, id string) []byte {
	k := make([]byte, 8, 8+len(id))
	binary.BigEndian.PutUint64(k, expiryNanos(t))
	return append(k, id...)
}

// setExpiry moves peer id's index entry from old's NotAfter (old may be
// nil) to at (zero: none).
func setExpiry(tx *bolt.Tx, id string, old *Desired, at time.Time) error {
	if old != nil && !old.NotAfter.IsZero() && !old.NotAfter.Equal(at) {
		if b := tx.Bucket(bucketExpiry); b != nil {
			if err := b.Delete(expiryKey(old.NotAfter, id)); err != nil {
				return err
			}
		}
	}
	if at.IsZero() {
		return nil
	}
	b, err := tx.CreateBucketIfNotExists(bucketExpiry)
	if err != nil {
		return err
	}
	return b.Put(expiryKey(at, id), []byte{})
}

// rebuildExpiry builds the expiry index anew from the desired records.
func rebuildExpiry(tx *bolt.Tx) error {
	if tx.Bucket(bucketExpiry) != nil {
		if err := tx.DeleteBucket(bucketExpiry); err != nil {
			return err
		}
	}
	idx, err := tx.CreateBucket(bucketExpiry)
	if err != nil {
		return err
	}
	b := tx.Bucket(bucketDesired)
	if b == nil {
		return nil
	}
	return b.ForEach(func(k, v []byte) error {
		d, err := decodeDesired(k, v)
		if err != nil || d.NotAfter.IsZero() {
			return nil //nolint:nilerr // unreadable records name no peer (L5)
		}
		return idx.Put(expiryKey(d.NotAfter, string(k)), []byte{})
	})
}

// firstExpiry is the earliest time the index names (zero: none).
func firstExpiry(tx *bolt.Tx) time.Time {
	b := tx.Bucket(bucketExpiry)
	if b == nil {
		return time.Time{}
	}
	k, _ := b.Cursor().First()
	if len(k) < 8 {
		return time.Time{}
	}
	return time.Unix(0, int64(binary.BigEndian.Uint64(k))).UTC() //nolint:gosec // written from 0..MaxInt64
}

func earlier(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero() || a.Before(b):
		return a
	}
	return b
}

// --- store identity ------------------------------------------------------------

// EnsureStoreID returns the store's identity, a random UUID created once
// (with the first call on a new agent.db). It changes only when the store
// is created anew.
func (s *Store) EnsureStoreID() (string, error) {
	var id string
	err := s.updateKeepsDigest(func(tx *bolt.Tx) error {
		m := tx.Bucket(bucketMeta)
		if v := m.Get([]byte(MetaStoreID)); len(v) > 0 {
			id = string(v)
			return nil
		}
		var err error
		if id, err = newUUID(); err != nil {
			return err
		}
		return m.Put([]byte(MetaStoreID), []byte(id))
	})
	return id, err
}

// SyncCursor returns the cursor of nodeID (zero when there is none, or it
// is another node's) and whether the stored one was unreadable.
func (s *Store) SyncCursor(nodeID string) (Cursor, bool, error) {
	var c Cursor
	var corrupt bool
	err := s.db.View(func(tx *bolt.Tx) error {
		c, corrupt = readCursor(tx, nodeID)
		return nil
	})
	return c, corrupt, err
}

// --- deltas and removes --------------------------------------------------------

type syncTx struct {
	tx  *bolt.Tx
	now time.Time
	// count is the number of desired records, read only when an upsert
	// adds one (desiredCount): Stats walks the whole bucket, which removes,
	// renewals and expiry never need. -1 until read; pending holds the
	// changes made before (Stats reads the committed pages: the count at
	// the start of the transaction).
	count   int
	pending int
	expiry  time.Time
	ch      SyncChange
}

func newSyncTx(tx *bolt.Tx, now time.Time) (*syncTx, error) {
	if _, err := desiredBucket(tx); err != nil {
		return nil, err
	}
	return &syncTx{tx: tx, now: now.UTC(), count: -1}, nil
}

// desiredCount returns the number of desired records now (read once).
func (t *syncTx) desiredCount() int {
	if t.count < 0 {
		t.count = t.tx.Bucket(bucketDesired).Stats().KeyN + t.pending
	}
	return t.count
}

// counted records that the desired records changed by d.
func (t *syncTx) counted(d int) {
	if t.count >= 0 {
		t.count += d
	} else {
		t.pending += d
	}
}

// remove applies one PeerRemove: ignored below the desired generation;
// otherwise the desired record goes, the tombstone rises to gen, and the
// peer's state becomes a pending remove that keeps the key.
func (t *syncTx) remove(r SyncRemove) error {
	d := getDesired(t.tx, r.ID)
	if d != nil && r.Generation < d.Generation {
		t.ch.Ignored++
		return nil
	}
	ps, err := getPeerState(t.tx, r.ID)
	if err != nil {
		ps = nil // unreadable: replaced
	}
	if d == nil && ps != nil && ps.Op == OpUpsert && ps.Generation > r.Generation {
		t.ch.Ignored++ // a newer upsert that failed the checks
		return nil
	}
	return t.writeRemove(r, d, ps)
}

// writeRemove removes the peer at r.Generation whatever its desired
// generation (d and ps are its current records).
func (t *syncTx) writeRemove(r SyncRemove, d *Desired, ps *PeerState) error {
	if err := raiseTomb(t.tx, r.ID, r.Generation, t.now); err != nil {
		return err
	}
	if d == nil && ps != nil && ps.Op == OpRemove && ps.Generation >= r.Generation && ps.Status != StatusApplied {
		return nil // the same or a newer remove is still being applied
	}
	if d != nil {
		if err := t.tx.Bucket(bucketDesired).Delete([]byte(r.ID)); err != nil {
			return err
		}
		if err := setExpiry(t.tx, r.ID, d, time.Time{}); err != nil {
			return err
		}
		t.counted(-1)
	}
	// The applied record stays until the removal is read back, so the
	// peer's last usage can still be read.
	t.ch.Changed = true
	return putPeerState(t.tx, r.ID, &PeerState{Generation: r.Generation, Op: OpRemove, Status: StatusPending,
		Removing: removalOf(d, ps), UpdatedAt: t.now})
}

// raiseTomb raises a tombstone (never lowers it) without touching the
// applied record.
func raiseTomb(tx *bolt.Tx, peerID string, gen uint64, now time.Time) error {
	if t := getTomb(tx, peerID); t != nil && t.Generation >= gen {
		return nil
	}
	return put(tx, bucketTombstones, peerID, Tombstone{Generation: gen, At: now})
}

// upsert applies one upsert of a delta: ignored at or below the tombstone
// or the desired generation (or the generation of the same upsert that
// failed the checks).
func (t *syncTx) upsert(u SyncUpsert) error {
	if tb := getTomb(t.tx, u.ID); tb != nil && u.Generation <= tb.Generation {
		t.ch.Ignored++
		return nil
	}
	d := getDesired(t.tx, u.ID)
	if d != nil && u.Generation <= d.Generation {
		t.ch.Ignored++
		return nil
	}
	ps, err := getPeerState(t.tx, u.ID)
	if err != nil {
		ps = nil
	}
	if d == nil && ps != nil && ps.Op == OpUpsert && u.Generation <= ps.Generation {
		t.ch.Ignored++
		return nil
	}
	return t.writeUpsert(u, d, ps)
}

// writeUpsert stores an upsert (d and ps are the peer's current records).
// An invalid peer, or a new one past MaxSyncPeers, becomes a failed state
// that is never retried.
func (t *syncTx) writeUpsert(u SyncUpsert, d *Desired, ps *PeerState) error {
	reason := u.Invalid
	if u.Desired == nil && reason == "" {
		reason = ReasonInvalidPeer
	}
	if reason == "" && d == nil && t.desiredCount() >= MaxSyncPeers {
		reason = ReasonTooManyPeers
	}
	if reason == "" {
		if renewed, err := t.renew(u, d, ps); err != nil || renewed {
			return err
		}
	}
	t.ch.Changed = true
	if reason != "" {
		if d != nil {
			if err := t.tx.Bucket(bucketDesired).Delete([]byte(u.ID)); err != nil {
				return err
			}
			if err := setExpiry(t.tx, u.ID, d, time.Time{}); err != nil {
				return err
			}
			t.counted(-1)
		}
		// The peer leaves the desired set: a key an older record (or a
		// pending removal) has in the engine is removed.
		return putPeerState(t.tx, u.ID, &PeerState{Generation: u.Generation, Op: OpUpsert, Status: StatusFailed,
			LastError: reason, Removing: removalOf(d, ps), UpdatedAt: t.now})
	}
	rec := *u.Desired
	rec.Generation, rec.UpdatedAt = u.Generation, t.now
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := t.tx.Bucket(bucketDesired).Put([]byte(u.ID), raw); err != nil {
		return err
	}
	if err := setExpiry(t.tx, u.ID, d, rec.NotAfter); err != nil {
		return err
	}
	if d == nil {
		t.counted(1)
	}
	if !rec.NotAfter.IsZero() {
		t.expiry = earlier(t.expiry, rec.NotAfter)
	}
	// An older key of the peer (another record, or a removal still
	// pending) is dropped by the engine with the new one (re-keyed peers,
	// awg Apply) or by the next restore's reconciliation.
	return putPeerState(t.tx, u.ID, &PeerState{Generation: u.Generation, Op: OpUpsert, Status: StatusPending, UpdatedAt: t.now})
}

// renew stores a renewal (ADR-0048 Phase 3: the Core bumps the generation
// and sets a new not_after when a subscription is extended): an upsert
// with the same public key, addresses and engine as the desired record d,
// whose generation the engine already holds as applied (the applied
// record is at d's generation, and the peer state, if any, is that
// upsert, applied, with no older key to drop). Nothing about the peer in
// the engine changes, so there is no engine work at all: no removal and
// re-creation, no session reset, no new usage epoch. The desired record
// (generation, not_after, expiry index), the applied record's generation
// and the peer state (applied, unreported: the outcome is reported like
// any other) change in this transaction. It reports whether u was one.
func (t *syncTx) renew(u SyncUpsert, d *Desired, ps *PeerState) (bool, error) {
	if d == nil || u.Desired == nil || !sameEnginePeer(d, u.Desired) {
		return false, nil
	}
	if ps != nil && (ps.Op != OpUpsert || ps.Status != StatusApplied || ps.Generation != d.Generation || ps.Removing != nil) {
		return false, nil
	}
	ap, err := get[Applied](t.tx, bucketApplied, u.ID)
	if err != nil || ap == nil || ap.Generation != d.Generation {
		return false, nil //nolint:nilerr // an unreadable applied record: the engine path decides
	}
	rec := *u.Desired
	rec.Generation, rec.UpdatedAt = u.Generation, t.now
	raw, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	if err := t.tx.Bucket(bucketDesired).Put([]byte(u.ID), raw); err != nil {
		return false, err
	}
	if err := setExpiry(t.tx, u.ID, d, rec.NotAfter); err != nil {
		return false, err
	}
	if !rec.NotAfter.IsZero() {
		t.expiry = earlier(t.expiry, rec.NotAfter)
	}
	if err := put(t.tx, bucketApplied, u.ID, Applied{Generation: u.Generation, Engine: ap.Engine, At: t.now}); err != nil {
		return false, err
	}
	t.ch.Renewed++
	return true, putPeerState(t.tx, u.ID, &PeerState{Generation: u.Generation, Op: OpUpsert, Status: StatusApplied, UpdatedAt: t.now})
}

// sameEnginePeer: a and b put the same peer into the engine (key,
// addresses and engine); generation and not_after may differ.
func sameEnginePeer(a, b *Desired) bool {
	return bytes.Equal(a.PublicKey, b.PublicKey) && slices.Equal(a.AllowedIPs, b.AllowedIPs) && a.EngineID == b.EngineID
}

func checkBatch(ups []SyncUpsert, rms []SyncRemove) error {
	seen := make(map[string]bool, len(ups)+len(rms))
	for _, r := range rms {
		if seen[r.ID] {
			return fmt.Errorf("peer %s is listed twice", r.ID)
		}
		seen[r.ID] = true
	}
	for _, u := range ups {
		if seen[u.ID] {
			return fmt.Errorf("peer %s is listed twice", u.ID)
		}
		seen[u.ID] = true
	}
	return nil
}

// ApplyDelta stores a delta (from, to] of nodeID in one transaction:
// removes first, then upserts, then the cursor. A delta with to at or
// below the cursor changes nothing; one whose from is not the cursor is
// ErrCursorMismatch. The returned Durable is the cursor afterwards (or the
// actual one).
func (s *Store) ApplyDelta(nodeID string, from, to uint64, ups []SyncUpsert, rms []SyncRemove, now time.Time) (SyncChange, error) {
	if err := checkBatch(ups, rms); err != nil {
		return SyncChange{}, err
	}
	var ch SyncChange
	err := s.update(func(tx *bolt.Tx) error {
		c, _ := readCursor(tx, nodeID)
		ch.Durable = c.DurableRevision
		if to <= c.DurableRevision {
			return nil
		}
		if from != c.DurableRevision {
			return ErrCursorMismatch
		}
		t, err := newSyncTx(tx, now)
		if err != nil {
			return err
		}
		for _, r := range rms {
			if err := t.remove(r); err != nil {
				return err
			}
		}
		for _, u := range ups {
			if err := t.upsert(u); err != nil {
				return err
			}
		}
		c.NodeID, c.DurableRevision, c.UpdatedAt = nodeID, to, now.UTC()
		c.NextExpiry = earlier(c.NextExpiry, t.expiry)
		if err := writeCursor(tx, c); err != nil {
			return err
		}
		ch.Changed, ch.Renewed, ch.Ignored, ch.Durable = t.ch.Changed, t.ch.Renewed, t.ch.Ignored, to
		return nil
	})
	return ch, err
}

// ApplyRemoves stores the removes of a REMOVE_ONLY message: the peers
// leave the desired set and their tombstones rise, but the cursor does not
// move (the next delta repeats them).
func (s *Store) ApplyRemoves(nodeID string, rms []SyncRemove, now time.Time) (SyncChange, error) {
	if err := checkBatch(nil, rms); err != nil {
		return SyncChange{}, err
	}
	var ch SyncChange
	err := s.update(func(tx *bolt.Tx) error {
		c, _ := readCursor(tx, nodeID)
		t, err := newSyncTx(tx, now)
		if err != nil {
			return err
		}
		for _, r := range rms {
			if err := t.remove(r); err != nil {
				return err
			}
		}
		ch = t.ch
		ch.Durable = c.DurableRevision
		return nil
	})
	return ch, err
}

// --- snapshots -----------------------------------------------------------------

func chunkKey(i uint32) []byte {
	var k [4]byte
	binary.BigEndian.PutUint32(k[:], i)
	return k[:]
}

// contiguous counts the chunks stored from 0 without a gap.
func contiguous(b *bolt.Bucket, count uint32) uint32 {
	var n uint32
	for n < count && b.Get(chunkKey(n)) != nil {
		n++
	}
	return n
}

func readStagingMeta(b *bolt.Bucket) (stagingMeta, bool) {
	var m stagingMeta
	raw := b.Get(keyStagingMeta)
	if raw == nil || json.Unmarshal(raw, &m) != nil {
		return stagingMeta{}, false
	}
	return m, true
}

func committed(c Cursor, id string, target uint64) bool {
	return c.SnapshotID == id && c.SnapshotRevision == target && c.DurableRevision >= target
}

// StageBegin starts (or resumes) staging snapshot id with chunk count
// count at revision target, and returns the chunks already stored from 0
// without a gap. Staging of any other snapshot is discarded. A snapshot
// already committed answers count.
func (s *Store) StageBegin(nodeID, id string, target uint64, count uint32) (uint32, error) {
	if count < 1 || count > MaxSnapshotChunks {
		return 0, fmt.Errorf("%w: chunk_count %d is not in 1..%d", ErrSnapshotInvalid, count, MaxSnapshotChunks)
	}
	var stored uint32
	err := s.updateKeepsDigest(func(tx *bolt.Tx) error {
		if c, _ := readCursor(tx, nodeID); committed(c, id, target) {
			stored = count
			return nil
		}
		root, err := tx.CreateBucketIfNotExists(bucketStaging)
		if err != nil {
			return err
		}
		var other [][]byte
		err = root.ForEach(func(k, _ []byte) error {
			if string(k) != id {
				other = append(other, slices.Clone(k))
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, k := range other {
			if err := root.DeleteBucket(k); err != nil {
				return err
			}
		}
		if b := root.Bucket([]byte(id)); b != nil {
			if m, ok := readStagingMeta(b); ok && m.NodeID == nodeID && m.Target == target && m.Count == count {
				stored = contiguous(b, count)
				return nil
			}
			if err := root.DeleteBucket([]byte(id)); err != nil {
				return err
			}
		}
		b, err := root.CreateBucket([]byte(id))
		if err != nil {
			return err
		}
		raw, err := json.Marshal(stagingMeta{NodeID: nodeID, Target: target, Count: count})
		if err != nil {
			return err
		}
		return b.Put(keyStagingMeta, raw)
	})
	return stored, err
}

// StageChunk stores chunk index of snapshot id (a stored chunk is kept as
// it is) and returns the chunks stored from 0 without a gap. ErrNoSnapshot
// when the snapshot was not begun; ErrSnapshotInvalid (staging discarded)
// when the chunk is out of range or the snapshot grows past
// MaxSnapshotEntries.
func (s *Store) StageChunk(nodeID, id string, index uint32, c Chunk) (uint32, error) {
	var stored uint32
	var invalid error
	err := s.updateKeepsDigest(func(tx *bolt.Tx) error {
		cur, _ := readCursor(tx, nodeID)
		root := tx.Bucket(bucketStaging)
		var b *bolt.Bucket
		if root != nil {
			b = root.Bucket([]byte(id))
		}
		if b == nil {
			if cur.SnapshotID == id && cur.DurableRevision >= cur.SnapshotRevision {
				return errCommitted
			}
			return ErrNoSnapshot
		}
		m, ok := readStagingMeta(b)
		switch {
		case !ok || m.NodeID != nodeID:
			invalid = errors.New("staging record unreadable")
		case index >= m.Count:
			invalid = fmt.Errorf("chunk %d of %d", index, m.Count)
		case m.Entries+len(c.Upserts)+len(c.Removes) > MaxSnapshotEntries:
			invalid = fmt.Errorf("more than %d entries", MaxSnapshotEntries)
		}
		if invalid != nil {
			return root.DeleteBucket([]byte(id))
		}
		if b.Get(chunkKey(index)) == nil {
			raw, err := json.Marshal(c)
			if err != nil {
				return err
			}
			if err := b.Put(chunkKey(index), raw); err != nil {
				return err
			}
			m.Entries += len(c.Upserts) + len(c.Removes)
			rawMeta, err := json.Marshal(m)
			if err != nil {
				return err
			}
			if err := b.Put(keyStagingMeta, rawMeta); err != nil {
				return err
			}
		}
		stored = contiguous(b, m.Count)
		return nil
	})
	if errors.Is(err, errCommitted) {
		return 0, ErrSnapshotCommitted
	}
	if err == nil && invalid != nil {
		return 0, fmt.Errorf("%w: %w", ErrSnapshotInvalid, invalid)
	}
	return stored, err
}

var errCommitted = errors.New("committed")

// ErrSnapshotCommitted: a chunk of a snapshot that is already committed.
var ErrSnapshotCommitted = errors.New("store: snapshot already committed")

// DiscardStaging deletes every staged snapshot.
func (s *Store) DiscardStaging() error {
	return s.updateKeepsDigest(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketStaging) == nil {
			return nil
		}
		return tx.DeleteBucket(bucketStaging)
	})
}

// StagedChunks returns how many chunks of snapshot id are stored from 0
// without a gap (0 when it is not staged).
func (s *Store) StagedChunks(id string) (uint32, error) {
	var n uint32
	err := s.db.View(func(tx *bolt.Tx) error {
		root := tx.Bucket(bucketStaging)
		if root == nil {
			return nil
		}
		b := root.Bucket([]byte(id))
		if b == nil {
			return nil
		}
		if m, ok := readStagingMeta(b); ok {
			n = contiguous(b, m.Count)
		}
		return nil
	})
	return n, err
}

// CommitSnapshot validates staged snapshot id (node, target, chunk count,
// every chunk present and readable, no peer twice, at most MaxSyncPeers
// valid upserts) and then, in the same transaction, replaces the desired
// set: upserts at or below their tombstone are skipped; a desired peer
// that is not in the snapshot is removed at its desired generation; the
// snapshot's removes are applied; the cursor becomes target; the staging
// is cleared. An invalid snapshot is discarded and ErrSnapshotInvalid
// returned (the desired set is kept); a missing chunk is
// ErrSnapshotIncomplete with the chunks stored. A snapshot already
// committed changes nothing.
func (s *Store) CommitSnapshot(nodeID, id string, target uint64, count uint32, now time.Time) (SyncChange, uint32, error) {
	now = now.UTC()
	var ch SyncChange
	var stored uint32
	var invalid, incomplete error
	err := s.update(func(tx *bolt.Tx) error {
		c, _ := readCursor(tx, nodeID)
		if committed(c, id, target) {
			ch.Durable, stored = c.DurableRevision, count
			return nil
		}
		ch.Durable = c.DurableRevision
		root := tx.Bucket(bucketStaging)
		var b *bolt.Bucket
		if root != nil {
			b = root.Bucket([]byte(id))
		}
		if b == nil {
			return ErrNoSnapshot
		}
		m, ok := readStagingMeta(b)
		stored = contiguous(b, m.Count)
		switch {
		case !ok || m.NodeID != nodeID:
			invalid = errors.New("staging record unreadable or of another node")
		case m.Target != target || m.Count != count:
			invalid = fmt.Errorf("SNAPSHOT_END names revision %d in %d chunks, SNAPSHOT_BEGIN named %d in %d", target, count, m.Target, m.Count)
		case stored < m.Count:
			incomplete = fmt.Errorf("%w: %d of %d chunks stored", ErrSnapshotIncomplete, stored, m.Count)
			return nil
		}
		var ups []SyncUpsert
		var rms []SyncRemove
		for i := uint32(0); invalid == nil && i < m.Count; i++ {
			var chunk Chunk
			if err := json.Unmarshal(b.Get(chunkKey(i)), &chunk); err != nil {
				invalid = fmt.Errorf("chunk %d unreadable", i)
				break
			}
			ups = append(ups, chunk.Upserts...)
			rms = append(rms, chunk.Removes...)
		}
		if invalid == nil {
			invalid = checkBatch(ups, rms)
		}
		if invalid == nil {
			valid := 0
			for _, u := range ups {
				if u.Desired != nil {
					valid++
				}
			}
			if valid > MaxSyncPeers {
				invalid = fmt.Errorf("%d desired peers, more than %d", valid, MaxSyncPeers)
			}
		}
		if invalid != nil {
			return root.DeleteBucket([]byte(id))
		}
		if !c.ExpiryIndexed {
			// No cursor of this node, or one from before the index: the
			// records kept from before may have expiries it does not name.
			if err := rebuildExpiry(tx); err != nil {
				return err
			}
		}
		changed, err := replaceDesired(tx, ups, rms, now)
		if err != nil {
			return err
		}
		c = Cursor{NodeID: nodeID, DurableRevision: target, SnapshotRevision: target, SnapshotID: id, UpdatedAt: now, NextExpiry: changed.expiry,
			ExpiryIndexed: true}
		if err := writeCursor(tx, c); err != nil {
			return err
		}
		if err := tx.Bucket(bucketMeta).Put([]byte(MetaDesiredComplete), []byte("1")); err != nil {
			return err
		}
		if err := tx.DeleteBucket(bucketStaging); err != nil {
			return err
		}
		ch = changed.ch
		ch.Changed, ch.Durable, stored = true, target, count
		return nil
	})
	if err == nil && invalid != nil {
		return SyncChange{Durable: ch.Durable}, 0, fmt.Errorf("%w: %w", ErrSnapshotInvalid, invalid)
	}
	if err == nil && incomplete != nil {
		return SyncChange{Durable: ch.Durable}, stored, incomplete
	}
	return ch, stored, err
}

// replaceDesired makes the desired set the snapshot's (see CommitSnapshot).
func replaceDesired(tx *bolt.Tx, ups []SyncUpsert, rms []SyncRemove, now time.Time) (*syncTx, error) {
	t, err := newSyncTx(tx, now)
	if err != nil {
		return nil, err
	}
	in := make(map[string]bool, len(ups))
	for _, u := range ups {
		in[u.ID] = true
	}
	removed := make(map[string]bool, len(rms))
	for _, r := range rms {
		removed[r.ID] = true
	}
	// Desired peers that drop out are removed at their desired generation.
	var drop []SyncRemove
	err = tx.Bucket(bucketDesired).ForEach(func(k, v []byte) error {
		id := string(k)
		if in[id] || removed[id] {
			return nil
		}
		d, err := decodeDesired(k, v)
		if err != nil {
			drop = append(drop, SyncRemove{ID: id}) // unreadable: dropped below
			return nil
		}
		drop = append(drop, SyncRemove{ID: id, Generation: d.Generation})
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, r := range drop {
		if r.Generation == 0 {
			if err := tx.Bucket(bucketDesired).Delete([]byte(r.ID)); err != nil {
				return nil, err
			}
			t.counted(-1)
			continue
		}
		if err := t.remove(r); err != nil {
			return nil, err
		}
	}
	// Pending states of peers the snapshot no longer names: a failed
	// upsert (never stored as desired) is dropped, or becomes a removal
	// when it still has a key in the engine.
	if b := tx.Bucket(bucketPeerState); b != nil {
		var stale []string
		err := b.ForEach(func(k, v []byte) error {
			id := string(k)
			if in[id] || removed[id] {
				return nil
			}
			var ps PeerState
			if json.Unmarshal(v, &ps) != nil {
				stale = append(stale, id)
				return nil
			}
			if ps.Op == OpUpsert && getDesired(tx, id) == nil {
				stale = append(stale, id)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		for _, id := range stale {
			ps, _ := getPeerState(tx, id)
			if ps != nil && ps.Removing != nil {
				if err := raiseTomb(tx, id, ps.Generation, now); err != nil {
					return nil, err
				}
				if err := putPeerState(tx, id, &PeerState{Generation: ps.Generation, Op: OpRemove, Status: StatusPending,
					Removing: ps.Removing, UpdatedAt: now}); err != nil {
					return nil, err
				}
				continue
			}
			if err := b.Delete([]byte(id)); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range rms {
		if err := t.removeAt(r); err != nil {
			return nil, err
		}
	}
	for _, u := range ups {
		if err := t.snapshotUpsert(u); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// removeAt is remove for a snapshot: the snapshot is the whole truth, so
// a desired record at a higher generation does not keep the peer.
func (t *syncTx) removeAt(r SyncRemove) error {
	ps, err := getPeerState(t.tx, r.ID)
	if err != nil {
		ps = nil
	}
	return t.writeRemove(r, getDesired(t.tx, r.ID), ps)
}

// snapshotUpsert stores one snapshot upsert: skipped at or below its
// tombstone; a peer the snapshot names exactly as stored keeps its state;
// anything else is stored, also over a newer local record (the snapshot
// is the truth).
func (t *syncTx) snapshotUpsert(u SyncUpsert) error {
	if tb := getTomb(t.tx, u.ID); tb != nil && u.Generation <= tb.Generation {
		t.ch.Ignored++
		return nil
	}
	d := getDesired(t.tx, u.ID)
	ps, err := getPeerState(t.tx, u.ID)
	if err != nil {
		ps = nil
	}
	switch {
	case d != nil && u.Desired != nil && d.Generation == u.Generation && sameDesired(d, u.Desired):
		if !d.NotAfter.IsZero() {
			t.expiry = earlier(t.expiry, d.NotAfter)
		}
		return nil
	case d == nil && u.Desired == nil && ps != nil && ps.Op == OpUpsert && ps.Generation == u.Generation:
		return nil // the same failed upsert
	}
	return t.writeUpsert(u, d, ps)
}

func sameDesired(a, b *Desired) bool {
	return bytes.Equal(a.PublicKey, b.PublicKey) && slices.Equal(a.AllowedIPs, b.AllowedIPs) &&
		a.EngineID == b.EngineID && a.NotAfter.Equal(b.NotAfter)
}

// --- engine work -----------------------------------------------------------------

// SyncWork is one peer the engine must change.
type SyncWork struct {
	ID    string
	State PeerState
	// Desired is the desired record of an upsert (nil for a remove).
	Desired *Desired
}

// PendingSyncWork returns the removals (removes not yet applied, and
// failed upserts of peers no longer desired that still have an old key to
// drop) and the upserts not yet
// applied (pending, or failed and retryable), each in peer ID order.
func (s *Store) PendingSyncWork() (removals, upserts []SyncWork, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPeerState)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var ps PeerState
			if json.Unmarshal(v, &ps) != nil {
				return nil
			}
			id := string(k)
			switch {
			case ps.Op == OpRemove && ps.Status != StatusApplied:
				removals = append(removals, SyncWork{ID: id, State: ps})
			case ps.Op == OpUpsert:
				d := getDesired(tx, id)
				if ps.Removing != nil && d == nil {
					removals = append(removals, SyncWork{ID: id, State: ps})
				}
				if (ps.Status == StatusPending || (ps.Status == StatusFailed && ps.Retryable)) && d != nil && d.Generation == ps.Generation {
					upserts = append(upserts, SyncWork{ID: id, State: ps, Desired: d})
				}
			}
			return nil
		})
	})
	return removals, upserts, err
}

// SyncOutcome is the engine outcome for one peer, checked by read-back.
type SyncOutcome struct {
	ID         string
	Generation uint64
	Op         string
	// Cleanup: only an upsert's old key was removed (no status change).
	Cleanup   bool
	OK        bool
	Retryable bool
	Reason    string
	// Engine is the engine an applied upsert is on (the applied record).
	Engine string
}

// RecordSyncOutcomes records outcomes, each only when the peer's state is
// still the same generation and op (a newer PeerSync replaced it
// otherwise). An applied upsert also sets the applied record; an applied
// remove deletes it. Every recorded outcome is unreported. It returns the
// IDs whose outcome was recorded.
func (s *Store) RecordSyncOutcomes(outs []SyncOutcome, now time.Time) ([]string, error) {
	now = now.UTC()
	var recorded []string
	err := s.updateKeepsDigest(func(tx *bolt.Tx) error {
		recorded = recorded[:0]
		for _, o := range outs {
			ps, err := getPeerState(tx, o.ID)
			if err != nil || ps == nil || ps.Generation != o.Generation || ps.Op != o.Op {
				continue
			}
			if o.Cleanup {
				if o.OK && ps.Removing != nil {
					ps.Removing, ps.UpdatedAt = nil, now
					if err := putPeerState(tx, o.ID, ps); err != nil {
						return err
					}
				}
				continue
			}
			ps.UpdatedAt, ps.Reported, ps.ReportedAt = now, false, time.Time{}
			if o.OK {
				ps.Status, ps.LastError, ps.Retryable, ps.Attempts = StatusApplied, "", false, 0
				switch o.Op {
				case OpRemove:
					ps.Removing = nil
					if err := tx.Bucket(bucketApplied).Delete([]byte(o.ID)); err != nil {
						return err
					}
				case OpUpsert:
					if err := put(tx, bucketApplied, o.ID, Applied{Generation: o.Generation, Engine: o.Engine, At: now}); err != nil {
						return err
					}
				}
			} else {
				ps.Status, ps.LastError, ps.Retryable = StatusFailed, o.Reason, o.Retryable
				ps.Attempts++
			}
			if err := putPeerState(tx, o.ID, ps); err != nil {
				return err
			}
			recorded = append(recorded, o.ID)
		}
		return nil
	})
	return recorded, err
}

// RecordRestored records a local restore or retry for peers on the sync
// path: upserts read back at their generation become applied, and desired
// peers in failed (Generation, Reason, Retryable) become failed upserts.
// Peers whose state is a remove, or of another generation, are left alone.
func (s *Store) RecordRestored(applied map[string]uint64, failed map[string]SyncOutcome, now time.Time) error {
	if len(applied)+len(failed) == 0 {
		return nil
	}
	now = now.UTC()
	return s.update(func(tx *bolt.Tx) error {
		for id, gen := range applied {
			ps, err := getPeerState(tx, id)
			if err != nil || ps == nil || ps.Op != OpUpsert || ps.Generation != gen || ps.Status == StatusApplied {
				continue
			}
			ps.Status, ps.LastError, ps.Retryable, ps.Attempts = StatusApplied, "", false, 0
			ps.Reported, ps.ReportedAt, ps.UpdatedAt = false, time.Time{}, now
			if err := putPeerState(tx, id, ps); err != nil {
				return err
			}
		}
		for id, o := range failed {
			if d := getDesired(tx, id); d == nil || d.Generation != o.Generation {
				continue
			}
			ps, err := getPeerState(tx, id)
			if err != nil {
				ps = nil
			}
			if ps != nil && (ps.Op != OpUpsert || ps.Generation != o.Generation) {
				continue
			}
			if ps == nil {
				ps = &PeerState{Generation: o.Generation, Op: OpUpsert}
			}
			if ps.Status == StatusFailed && ps.LastError == o.Reason && ps.Retryable == o.Retryable {
				continue // the same outcome, already known
			}
			ps.Status, ps.LastError, ps.Retryable = StatusFailed, o.Reason, o.Retryable
			ps.Attempts++
			ps.Reported, ps.ReportedAt, ps.UpdatedAt = false, time.Time{}, now
			if err := putPeerState(tx, id, ps); err != nil {
				return err
			}
		}
		return nil
	})
}

// SyncReport is one outcome to report.
type SyncReport struct {
	ID    string
	State PeerState
}

// UnreportedSync returns at most limit outcomes not yet reported (applied
// or failed), in peer ID order.
func (s *Store) UnreportedSync(limit int) ([]SyncReport, error) {
	return s.UnreportedSyncAfter("", limit)
}

// UnreportedSyncAfter is UnreportedSync for the peer IDs after after (all
// with ""): a caller reporting in batches resumes after the last one
// instead of reading the reported ones again.
func (s *Store) UnreportedSyncAfter(after string, limit int) ([]SyncReport, error) {
	var out []SyncReport
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPeerState)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		k, v := c.First()
		if after != "" {
			if k, v = c.Seek([]byte(after)); k != nil && string(k) == after {
				k, v = c.Next()
			}
		}
		for ; k != nil && len(out) < limit; k, v = c.Next() {
			var ps PeerState
			if json.Unmarshal(v, &ps) != nil || ps.Reported || ps.Status == StatusPending {
				continue
			}
			out = append(out, SyncReport{ID: string(k), State: ps})
		}
		return nil
	})
	return out, err
}

// MarkSyncReported marks outcomes reported, each only while its state is
// unchanged (generation, op and status).
func (s *Store) MarkSyncReported(reports []SyncReport, now time.Time) error {
	if len(reports) == 0 {
		return nil
	}
	return s.updateKeepsDigest(func(tx *bolt.Tx) error {
		for _, r := range reports {
			ps, err := getPeerState(tx, r.ID)
			if err != nil || ps == nil || ps.Generation != r.State.Generation || ps.Op != r.State.Op ||
				ps.Status != r.State.Status || ps.Attempts != r.State.Attempts {
				continue
			}
			ps.Reported, ps.ReportedAt = true, now.UTC()
			if err := putPeerState(tx, r.ID, ps); err != nil {
				return err
			}
		}
		return nil
	})
}

// UnreportAllSync marks every applied or failed outcome unreported, so a
// new stream sends them again (the Core applies them idempotently).
func (s *Store) UnreportAllSync() error {
	return s.updateKeepsDigest(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPeerState)
		if b == nil {
			return nil
		}
		type kv struct {
			k  []byte
			ps PeerState
		}
		var todo []kv
		err := b.ForEach(func(k, v []byte) error {
			var ps PeerState
			if json.Unmarshal(v, &ps) == nil && ps.Reported {
				todo = append(todo, kv{slices.Clone(k), ps})
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, e := range todo {
			e.ps.Reported, e.ps.ReportedAt = false, time.Time{}
			if err := putPeerState(tx, string(e.k), &e.ps); err != nil {
				return err
			}
		}
		return nil
	})
}

// PruneSyncStates deletes applied outcomes reported before now-grace
// (failed ones stay until they succeed or are replaced) and unreadable
// states. It returns how many it deleted.
func (s *Store) PruneSyncStates(now time.Time, grace time.Duration) (int, error) {
	n := 0
	// Called every status tick: the digest is dropped only when a state
	// went (an applied upsert whose desired record is gone is in it).
	err := s.updateIfChanged(func(tx *bolt.Tx) (bool, error) {
		n = 0
		b := tx.Bucket(bucketPeerState)
		if b == nil {
			return false, nil
		}
		var old [][]byte
		err := b.ForEach(func(k, v []byte) error {
			var ps PeerState
			if json.Unmarshal(v, &ps) != nil {
				old = append(old, slices.Clone(k))
				return nil
			}
			if ps.Status == StatusApplied && ps.Reported && ps.Removing == nil && now.Sub(ps.ReportedAt) > grace {
				old = append(old, slices.Clone(k))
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

// RecentRemoves returns at most limit REMOVE outcomes (applied or failed)
// that were reported within grace before now and not yet pruned, in peer
// ID order. Their reported state is left as it is (so PruneSyncStates
// still prunes them by the first report).
func (s *Store) RecentRemoves(now time.Time, grace time.Duration, limit int) ([]SyncReport, error) {
	return s.recentOutcomes(now, grace, limit, true)
}

// RecentOutcomes is RecentRemoves for UPSERT and REMOVE outcomes: the
// Agent sends them again on every status tick, because a result queued on
// a stream that broke, or dropped by the gateway's event limit, is lost.
func (s *Store) RecentOutcomes(now time.Time, grace time.Duration, limit int) ([]SyncReport, error) {
	return s.recentOutcomes(now, grace, limit, false)
}

func (s *Store) recentOutcomes(now time.Time, grace time.Duration, limit int, removesOnly bool) ([]SyncReport, error) {
	var out []SyncReport
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPeerState)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil && len(out) < limit; k, v = c.Next() {
			var ps PeerState
			if json.Unmarshal(v, &ps) != nil || (removesOnly && ps.Op != OpRemove) || ps.Status == StatusPending || !ps.Reported {
				continue
			}
			if now.Sub(ps.ReportedAt) > grace {
				continue
			}
			out = append(out, SyncReport{ID: string(k), State: ps})
		}
		return nil
	})
	return out, err
}

// SyncPeerState returns a peer's sync state, or nil.
func (s *Store) SyncPeerState(peerID string) (*PeerState, error) {
	var ps *PeerState
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		ps, err = getPeerState(tx, peerID)
		return err
	})
	return ps, err
}

// --- the directory's view ---------------------------------------------------------

// RemovalRecords returns the records whose keys pending removals still
// have to drop from the engine (a remove not yet applied, or an upsert's
// older key), by peer ID, with the transaction ID read.
func (s *Store) RemovalRecords() (map[string]Desired, int, error) {
	out := map[string]Desired{}
	txid := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		txid = tx.ID()
		b := tx.Bucket(bucketPeerState)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var ps PeerState
			if json.Unmarshal(v, &ps) != nil || ps.Removing == nil {
				return nil
			}
			if ps.Op == OpRemove && ps.Status == StatusApplied {
				return nil
			}
			out[string(k)] = *ps.Removing
			return nil
		})
	})
	return out, txid, err
}

// RemovalRecord returns the record whose key a removal of peerID must
// drop, kept by its pending state, when the peer has no desired record
// (nil otherwise), and the transaction ID read.
func (s *Store) RemovalRecord(peerID string) (*Desired, int, error) {
	var out *Desired
	txid := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		txid = tx.ID()
		ps, err := getPeerState(tx, peerID)
		if err != nil || ps == nil || ps.Removing == nil || (ps.Op == OpRemove && ps.Status == StatusApplied) {
			return nil //nolint:nilerr // unreadable: no key to remove
		}
		if getDesired(tx, peerID) != nil {
			return nil // the desired record names the peer
		}
		out = cloneDesired(ps.Removing)
		return nil
	})
	return out, txid, err
}

// DesiredKeys returns the owner of every desired public key (by its bytes
// as a string), with the transaction ID read.
func (s *Store) DesiredKeys() (map[string]string, int, error) {
	out := map[string]string{}
	txid := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		txid = tx.ID()
		b := tx.Bucket(bucketDesired)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			d, err := decodeDesired(k, v)
			if err == nil {
				out[string(d.PublicKey)] = string(k)
			}
			return nil
		})
	})
	return out, txid, err
}

// --- local expiry ----------------------------------------------------------------

// ExpireDesired removes the desired peers whose NotAfter is not after at
// (the Core's clock) as removes at their generation, and returns their
// IDs: at most MaxExpiryPerCall in one transaction (the cursor's
// NextExpiry then stays due, and the next call goes on). It reads only
// the cursor before the cursor's NextExpiry, and then only the due part
// of the expiry index: never the whole desired set (but once, to build
// the index for a cursor written before it existed).
func (s *Store) ExpireDesired(nodeID string, at, now time.Time) ([]string, error) {
	c, _, err := s.SyncCursor(nodeID)
	if err != nil || c.NextExpiry.IsZero() || at.Before(c.NextExpiry) {
		return nil, err
	}
	var expired []string
	// A due cursor whose peers were renewed removes nothing: the digest
	// (the index and the cursor are not in it) is then kept.
	err = s.updateIfChanged(func(tx *bolt.Tx) (bool, error) {
		expired = expired[:0]
		c, _ := readCursor(tx, nodeID)
		if c.NodeID != nodeID {
			return false, nil
		}
		if !c.ExpiryIndexed {
			if err := rebuildExpiry(tx); err != nil {
				return false, err
			}
			c.ExpiryIndexed = true
		}
		t, err := newSyncTx(tx, now)
		if err != nil {
			return false, err
		}
		var drop []SyncRemove
		var stale [][]byte
		if idx := tx.Bucket(bucketExpiry); idx != nil {
			due := expiryNanos(at)
			cur := idx.Cursor()
			for k, _ := cur.First(); k != nil && len(drop) < MaxExpiryPerCall; k, _ = cur.Next() {
				if len(k) < 8 {
					stale = append(stale, slices.Clone(k))
					continue
				}
				if binary.BigEndian.Uint64(k) > due {
					break
				}
				id := string(k[8:])
				d := getDesired(tx, id)
				if d == nil || d.NotAfter.IsZero() || !bytes.Equal(expiryKey(d.NotAfter, id), k) {
					stale = append(stale, slices.Clone(k)) // the record changed or went
					continue
				}
				if at.Before(d.NotAfter) {
					continue // only past the clamped range
				}
				drop = append(drop, SyncRemove{ID: id, Generation: d.Generation})
			}
			for _, k := range stale {
				if err := idx.Delete(k); err != nil {
					return false, err
				}
			}
		}
		for _, r := range drop {
			if err := t.remove(r); err != nil { // also deletes its index entry
				return true, err
			}
			expired = append(expired, r.ID)
		}
		c.NextExpiry = firstExpiry(tx)
		return len(drop) > 0, writeCursor(tx, c)
	})
	return expired, err
}

// --- status and digest ---------------------------------------------------------------

// DigestLine is one line of the desired-set digest.
func DigestLine(peerID string, gen uint64) string {
	return peerID + " " + strconv.FormatUint(gen, 10) + "\n"
}

// Digest is SHA-256 over "<peer_id> <generation>\n" per peer, sorted by
// peer ID (byte order of the canonical lower-case UUID text); an empty
// set hashes the empty string (the Core's
// docs/grpc/agent-protocol.md#desired-set-digest).
func Digest(gens map[string]uint64) [32]byte {
	ids := make([]string, 0, len(gens))
	for id := range gens {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	h := sha256.New()
	for _, id := range ids {
		_, _ = h.Write([]byte(DigestLine(id, gens[id]))) // a hash never fails
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// digestCache is the desired-set digest as of a count of begun digest
// writes (Store.digestBegun).
type digestCache struct {
	valid  bool
	writes uint64
	sum    [32]byte
	count  uint32
	// corrupt: a desired record could not be decoded.
	corrupt bool
}

func (s *Store) cachedDigest(writes uint64) (digestCache, bool) {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if s.digest.valid && s.digest.writes == writes {
		return s.digest, true
	}
	return digestCache{}, false
}

func (s *Store) keepDigest(d digestCache) {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if !s.digest.valid || d.writes >= s.digest.writes {
		s.digest = d
	}
}

// invalidateDigest drops the cached digest (tests and benchmarks).
func (s *Store) invalidateDigest() {
	s.digestBegun.Add(1)
	s.digestDone.Add(1)
}

// SyncStatus reads the cursor of nodeID, the counts of failed and pending
// desired peers, the store's identity and the digest of the desired set:
// every desired record, and every upsert received that failed the
// Agent's checks (desired by the Core, held as failed), except those at
// or below their tombstone. Removed peers are not in it.
//
// The digest and the desired count are cached until a write that may
// change them (Store.update): a fleet node's 65,000 records are read
// again only after such a write, not for every status, heartbeat or
// write of usage, outcomes or reported marks.
//
// The cache is used and filled only when the read transaction is known
// to see exactly the state after the first N digest writes, N being the
// cache key: digestDone (loaded first) equals digestBegun, so no such
// write was in flight, and digestBegun is still N once the transaction
// has started, so none committed since. Otherwise (a write in flight)
// the digest is recomputed and not kept. A status between a write's
// commit and its end therefore never reports the old digest at the new
// revision.
func (s *Store) SyncStatus(nodeID string) (SyncStatus, error) {
	var st SyncStatus
	done := s.digestDone.Load()
	writes := s.digestBegun.Load()
	quiet := done == writes
	var dc digestCache
	hit := false
	if quiet {
		dc, hit = s.cachedDigest(writes)
	}
	if s.testBeforeStatusRead != nil {
		s.testBeforeStatusRead()
	}
	stable := false
	err := s.db.View(func(tx *bolt.Tx) error {
		// The snapshot is fixed: every digest write it sees counted
		// itself in digestBegun before its commit.
		stable = quiet && s.digestBegun.Load() == writes
		hit = hit && stable
		st.TxID = tx.ID()
		c, corrupt := readCursor(tx, nodeID)
		st.DurableRevision, st.SnapshotRevision, st.Corrupt = c.DurableRevision, c.SnapshotRevision, corrupt
		st.StoreID = string(tx.Bucket(bucketMeta).Get([]byte(MetaStoreID)))
		tombGen := func(id string) uint64 {
			if t := getTomb(tx, id); t != nil {
				return t.Generation
			}
			return 0
		}
		var gens map[string]uint64
		if !hit {
			dc = digestCache{valid: true, writes: writes}
			gens = map[string]uint64{}
			if b := tx.Bucket(bucketDesired); b != nil {
				err := b.ForEach(func(k, v []byte) error {
					d, err := decodeDesired(k, v)
					if err != nil {
						dc.corrupt = true
						return nil
					}
					if d.Generation > tombGen(string(k)) {
						gens[string(k)] = d.Generation
					}
					return nil
				})
				if err != nil {
					return err
				}
			}
		}
		// A peer state is counted (failed, pending) when its peer is in
		// the desired set: its desired record is above the tombstone, or,
		// with no (readable) record, the state's own generation is.
		desiredState := func(id string, ps *PeerState) bool {
			if !hit {
				if _, desired := gens[id]; desired {
					return true
				}
				if getDesired(tx, id) != nil || ps.Generation <= tombGen(id) {
					return false // a stale state, or tombstoned
				}
				gens[id] = ps.Generation
				return true
			}
			if d := getDesired(tx, id); d != nil {
				return d.Generation > tombGen(id)
			}
			return ps.Generation > tombGen(id)
		}
		if b := tx.Bucket(bucketPeerState); b != nil {
			err := b.ForEach(func(k, v []byte) error {
				var ps PeerState
				if json.Unmarshal(v, &ps) != nil {
					st.Corrupt = true
					return nil
				}
				if ps.Op != OpUpsert {
					return nil
				}
				if hit && ps.Status != StatusFailed && ps.Status != StatusPending {
					return nil // counts nothing (and the digest is cached)
				}
				if !desiredState(string(k), &ps) {
					return nil
				}
				switch ps.Status {
				case StatusFailed:
					st.FailedPeers++
				case StatusPending:
					st.PendingPeers++
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		if !hit {
			dc.sum = Digest(gens)
			dc.count = uint32(len(gens)) //nolint:gosec // bounded by MaxSyncPeers and the snapshot bound
		}
		st.Digest, st.DesiredCount = dc.sum, dc.count
		st.Corrupt = st.Corrupt || dc.corrupt
		return nil
	})
	if err == nil && !hit && stable {
		s.keepDigest(dc)
	}
	return st, err
}

// SyncVersion identifies the database state (bbolt's last committed
// transaction ID): SyncStatus is unchanged while it is.
func (s *Store) SyncVersion() (int, error) {
	v := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		v = tx.ID()
		return nil
	})
	return v, err
}

// EmptyDigest is the digest of an empty desired set (SHA-256 of "").
func EmptyDigest() []byte {
	d := Digest(nil)
	return d[:]
}

// ResetSyncCursor forgets the cursor (a corrupt store: the Core sends a
// snapshot).
func (s *Store) ResetSyncCursor() error {
	return s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSync)
		if b == nil {
			return nil
		}
		return b.Delete(keyCursor)
	})
}

// LeaveSync takes the store off revision sync: the cursor (of any node),
// every peer state (pending, failed and reported sync work, and the keys
// pending removals kept) and the snapshot staging are deleted in one
// transaction. The desired set, its completeness, the tombstones, the
// applied records and store_id stay: they are what the mailbox commands
// work on from now on. It returns the durable revision the cursor had and
// whether anything was deleted; a store with no sync state is not written.
// Joining again needs a snapshot (the cursor is unknown to the Core).
func (s *Store) LeaveSync() (revision uint64, left bool, err error) {
	has := func(tx *bolt.Tx) bool {
		b := tx.Bucket(bucketSync)
		return (b != nil && b.Get(keyCursor) != nil) || tx.Bucket(bucketPeerState) != nil || tx.Bucket(bucketStaging) != nil
	}
	err = s.db.View(func(tx *bolt.Tx) error {
		left = has(tx)
		return nil
	})
	if err != nil || !left {
		return 0, false, err
	}
	err = s.update(func(tx *bolt.Tx) error {
		revision, left = 0, has(tx)
		if !left {
			return nil
		}
		if b := tx.Bucket(bucketSync); b != nil {
			var c Cursor
			if raw := b.Get(keyCursor); raw != nil && json.Unmarshal(raw, &c) == nil {
				revision = c.DurableRevision
			}
			if err := b.Delete(keyCursor); err != nil {
				return err
			}
		}
		for _, name := range [][]byte{bucketPeerState, bucketStaging, bucketExpiry} {
			if tx.Bucket(name) != nil {
				if err := tx.DeleteBucket(name); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return revision, left, err
}
