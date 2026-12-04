package peer

// store.go — Storage (foundation, §1.7): the two layers
//
//	Content Store: hash -> entity   (immutable, content-addressed, dedup)
//	Entity Tree:   path -> hash     (mutable location index)
//
// In-memory minimal impl. Paths are canonical absolute "/{peer_id}/rest" (§1.4);
// the peer canonicalizes before calling in. Hash keys render the 33-byte
// content_hash as lowercase hex (a comparable map key).
//
// DATA-RACE SAFETY (§4.8 / profile [concurrency].store_safety = sync.RWMutex):
// per-request dispatch runs on its own goroutine (§6.11), so the store MUST stay
// consistent under simultaneous inbound dispatches. A sync.RWMutex guards both
// maps — reads (resolve / listing) take RLock, writes (bind / put) take Lock.
// This is the PRE-RESOLVED cohort trap (Zig/Common-Lisp shipped unsynchronized
// stores that fell over under the §7b sustained-load probe); the Go peer starts
// with the mutex from S3, no race window. Emit consumers are invoked OUTSIDE the
// lock (snapshot the consumer list + the event under the lock, fire after
// unlocking) so a consumer never re-enters the store while it is held.
//
// EMIT PATHWAY (§6.10 / §6.13(c)) — the Core Extensibility Boundary: tree/content
// writes produce events; the bus delivers them to registered consumers. The hook
// is LIVE even with ZERO consumers (events are produced and discarded) so a
// future extension can register a consumer without the peer being rebuilt. A
// core-only peer registers zero consumers, but the seam is exercised on every
// bind.

import (
	"errors"
	"sync"
)

// ErrStorage and ErrStorageFull are the two ways a CHECKED write can fail (§3.3's `500
// storage_error` and `507 storage_full`). THIS STORE HAS NO FAILURE MODE OF ITS OWN: it is
// two Go maps under a mutex, so Bind, Unbind, GetAt, HashAt and Listing cannot fail and
// return no error. The only producer of these errors is the injected StoreFault below,
// which exists so the operations whose contract is "if the write fails, the operation
// fails and delivers nothing" (core post-0.8.3.33 -K DRAFT 2 K3: the issuance record) can
// be driven against a failure at all. It is a test seam, not a backend.
var (
	ErrStorage     = errors.New("storage_error")
	ErrStorageFull = errors.New("storage_full")
)

// StoreFault decides whether a checked write at path fails. nil = never.
type StoreFault func(op, path string) error

// TreeEvent is a tree-change event (§6.10).
type TreeEvent struct {
	EventType    string // created / modified / deleted
	Path         string
	NewHash      string // hex, empty on delete
	PreviousHash string // hex, empty on create
}

// ContentEvent is a content-store event (§6.10) — fired when an entity is new.
type ContentEvent struct {
	Hash   []byte
	Entity Entity
}

// listingRow is one entry of a one-level listing: the path segment, the hex hash
// bound directly at it (empty if it is only an interior node), and whether it
// has children.
type listingRow struct {
	Segment     string
	Hash        string // hex, empty for an interior-only node
	HasChildren bool
}

// Store is the content-addressed store + the entity tree.
type Store struct {
	mu      sync.RWMutex
	content map[string]Entity // hash-hex -> entity
	tree    map[string]string // path -> hash-hex
	// retained: content hashes held by an effect a specification declares (C DRAFT 6/7
	// item 3c: "retained as an effect a specification declares (an extension's stored
	// authority …)"). Here: the links of a chain a built-in handler stores for later,
	// each recorded against the OWNER it serves (the policy entry configure binds, the
	// handler grant register binds): target hex -> owner hex -> true. C DRAFT 10 item 3c:
	// "A retention ends when the authority it serves is no longer bound", decided per
	// target, so a target is retained while ANY of its owners is bound at some path.
	retained map[string]map[string]bool

	treeConsumers    []func(TreeEvent) error
	contentConsumers []func(ContentEvent)

	// fault is the injected failure of a CHECKED write (BindChecked). See ErrStorage.
	fault StoreFault
}

// SetFault installs (or, with nil, clears) the injected write failure. Test seam only.
func (s *Store) SetFault(f StoreFault) {
	s.mu.Lock()
	s.fault = f
	s.mu.Unlock()
}

// BindChecked is Bind for a write whose failure fails the operation that makes it: the
// issuance record (-K K3). It answers the injected fault's error, if any, and binds
// nothing then; otherwise it binds exactly as Bind does.
func (s *Store) BindChecked(path string, e Entity) error {
	s.mu.RLock()
	f := s.fault
	s.mu.RUnlock()
	if f != nil {
		if err := f("bind", path); err != nil {
			return err
		}
	}
	s.Bind(path, e)
	return nil
}

// NewStore constructs an empty store.
func NewStore() *Store {
	return &Store{
		content: make(map[string]Entity),
		tree:    make(map[string]string),
		retained: make(map[string]map[string]bool),
	}
}

// RegisterTreeConsumer registers a tree-event consumer (§6.10 consumer-
// registration primitive). Reachable any time, including post-bootstrap. A consumer
// registered here cannot signal a halt; one registered with RegisterHaltingTreeConsumer
// can.
func (s *Store) RegisterTreeConsumer(fn func(TreeEvent)) {
	s.RegisterHaltingTreeConsumer(func(ev TreeEvent) error { fn(ev); return nil })
}

// RegisterHaltingTreeConsumer registers a Phase 1 tree-event consumer whose failure is
// carried back to the write (core post-0.8.3.33 -K DRAFT 2 K7, §6.10: "The registration
// primitive carries the consumer's failure back to the write. The write then answers
// `207`"). A consumer runs AFTER the binding commits, so its error never reverses the
// binding: the bind reports it (BindReport / UnbindReport) and tree:put answers 207.
// BEFORE (until 2026-11-19): every consumer was func(TreeEvent), with no return, so a
// consumer's failure had no road back to the write.
func (s *Store) RegisterHaltingTreeConsumer(fn func(TreeEvent) error) {
	s.mu.Lock()
	s.treeConsumers = append(s.treeConsumers, fn)
	s.mu.Unlock()
}

// RegisterContentConsumer registers a content-event consumer.
func (s *Store) RegisterContentConsumer(fn func(ContentEvent)) {
	s.mu.Lock()
	s.contentConsumers = append(s.contentConsumers, fn)
	s.mu.Unlock()
}

func deriveEventType(prev, next string) string {
	switch {
	case prev == "":
		return "created"
	case next == "":
		return "deleted"
	default:
		return "modified"
	}
}

// PutEntity inserts an entity into the content store if new (a re-put of an
// existing hash fires nothing). Fires content consumers outside the lock.
func (s *Store) PutEntity(e Entity) {
	k := hexOf(e.Hash)
	s.mu.Lock()
	if _, exists := s.content[k]; exists {
		s.mu.Unlock()
		return
	}
	s.content[k] = e
	consumers := append([](func(ContentEvent)){}, s.contentConsumers...)
	s.mu.Unlock()
	ev := ContentEvent{Hash: e.Hash, Entity: e}
	for _, fn := range consumers {
		fn(ev)
	}
}

// GetByHash returns the entity with content_hash h, or false.
func (s *Store) GetByHash(h []byte) (Entity, bool) {
	s.mu.RLock()
	e, ok := s.content[hexOf(h)]
	s.mu.RUnlock()
	return e, ok
}

// Bind binds path to entity e (putting e in the content store first) and reports
// whether it bound — always true; the bool is BindIfAbsent's. Fires tree consumers
// outside the lock when the binding changes.
//
// Proposal C DRAFT 2 (post-0.8.3.30, §2 items 1 and 6): a path of the invariant-pointer
// form /{signer}/system/signature/{hex(target)} is an ordinary path. "What a signature
// means is decided by verifying it, never by where it is stored": nothing is permanent at
// a pointer, and the store neither verifies, refuses nor holds what is bound there. Whether
// a caller may write it is the caller's capability (tree:put's check_path_permission);
// whether what is there is the signer's signature is the READER's question (§3.5's read
// recipe — see signatureAtPointer).
//
// BEFORE (0.8.3.26 S-10 through 0.8.3.30 D-17, until 2026-10-25): this was the one choke
// point of a write rule — a slot bound only an entity that verified AT THAT SLOT
// (signatureVerifiesAtSlot: a system/signature, target == the slot's, signer resolving to
// a system/peer whose peer_id_of is the slot's, `algorithm` equal to its key_type), a slot
// holding junk was reclaimed by one that did, and a verified binding was never displaced.
// tree:put answered a refused bind 400 signature_path_conflict. All of it is withdrawn.
func (s *Store) Bind(path string, e Entity) bool {
	bound, _ := s.bindWhen(path, e, false)
	return bound
}

// BindReport is Bind answering whether a registered Phase 1 consumer halted on the
// event the bind produced (K7). The binding is committed either way.
func (s *Store) BindReport(path string, e Entity) (halted bool) {
	_, halted = s.bindWhen(path, e, false)
	return halted
}

// BindIfAbsent binds path to e only if nothing is bound there, as one step under
// the store lock, and reports whether it bound. `revoke` never overwrites an existing
// marker (a repeat revoke is idempotent), and needs the check and the write together:
// two revokes racing through a separate check-then-Bind could each overwrite the
// other's marker. (This is the handler's own rule, not a reservation: a caller whose
// token covers the path may still write or delete there through tree:put.)
func (s *Store) BindIfAbsent(path string, e Entity) bool {
	bound, _ := s.bindWhen(path, e, true)
	return bound
}

// fireTree delivers ev to every consumer and reports whether any halted. Every consumer
// runs: one consumer's halt does not stop the others seeing the event (the binding is
// already committed).
func fireTree(consumers []func(TreeEvent) error, ev TreeEvent) (halted bool) {
	for _, fn := range consumers {
		if fn(ev) != nil {
			halted = true
		}
	}
	return halted
}

func (s *Store) bindWhen(path string, e Entity, onlyIfAbsent bool) (bound, halted bool) {
	next := hexOf(e.Hash)
	s.PutEntity(e)
	s.mu.Lock()
	prev, had := s.tree[path]
	if onlyIfAbsent && had {
		s.mu.Unlock()
		return false, false
	}
	s.tree[path] = next
	changed := prev != next
	consumers := append([](func(TreeEvent) error){}, s.treeConsumers...)
	s.mu.Unlock()
	if changed {
		ev := TreeEvent{EventType: deriveEventType(prev, next), Path: path, NewHash: next, PreviousHash: prev}
		halted = fireTree(consumers, ev)
	}
	return true, halted
}

// Unbind removes the binding at path. Fires a delete event when one was present.
func (s *Store) Unbind(path string) {
	s.UnbindReport(path)
}

// UnbindReport is Unbind answering whether a registered Phase 1 consumer halted (K7).
// The unbind itself cannot fail — this store has no failure mode (see ErrStorage) — so
// -K K8's "a failed unbind answers 500 storage_error, never 404" has no failed unbind to
// answer here; tree:put's 404 is answered only when nothing was bound.
func (s *Store) UnbindReport(path string) (halted bool) {
	s.mu.Lock()
	prev, had := s.tree[path]
	delete(s.tree, path)
	consumers := append([](func(TreeEvent) error){}, s.treeConsumers...)
	s.mu.Unlock()
	if had {
		ev := TreeEvent{EventType: "deleted", Path: path, NewHash: "", PreviousHash: prev}
		halted = fireTree(consumers, ev)
	}
	return halted
}

// HashAt returns the hex content_hash bound at path, or "".
// Retain records h as held by a declared effect (see Store.retained) on behalf of owner,
// the entity whose binding is the authority the retention serves. The retention ends
// when owner is bound at no path: unregister, a policy entry's removal, a replacing
// register/configure (a new grant or entry, so a new owner), all without a hook — the
// release follows the write that unbinds the owner, never precedes it. A replacement
// whose chain contains the same link retains it again under the new owner, so it
// releases nothing of it (per target).
//
// BEFORE (until 2026-11-03, C DRAFT 6–9): retained was a flat set with no release, so
// every re-registration grew what the peer held and what keep accepted over it (F199).
func (s *Store) Retain(h, owner []byte) {
	k := hexOf(h)
	s.mu.Lock()
	defer s.mu.Unlock()
	// Drop owners no longer bound, so the record does not grow with re-registrations —
	// never this owner, which its handler binds only after every link is retained.
	ok := hexOf(owner)
	bound := s.boundSetLocked()
	for t, owners := range s.retained {
		for o := range owners {
			if !bound[o] && o != ok {
				delete(owners, o)
			}
		}
		if len(owners) == 0 {
			delete(s.retained, t)
		}
	}
	if s.retained[k] == nil {
		s.retained[k] = make(map[string]bool)
	}
	s.retained[k][ok] = true
}

func (s *Store) boundSetLocked() map[string]bool {
	bound := make(map[string]bool, len(s.tree))
	for _, v := range s.tree {
		bound[v] = true
	}
	return bound
}

// Held is C DRAFT 6/7's *held*: h is bound at some path in the tree, or retained by a
// declared effect whose owner is still bound (C DRAFT 10 item 3c). Content-store presence
// alone is NOT held — "Content in the content store for no declared reason is not held …
// keep never reads it."
//
// BEFORE (2026-10-25, DRAFT 5): keep read GetByHash, content-store presence, which DRAFT 6
// removes because collection is implementation-defined (§6.3) and two peers split after a
// delete.
func (s *Store) Held(h []byte) bool {
	k := hexOf(h)
	s.mu.RLock()
	defer s.mu.RUnlock()
	bound := s.boundSetLocked()
	if bound[k] {
		return true
	}
	for o := range s.retained[k] {
		if bound[o] {
			return true
		}
	}
	return false
}

func (s *Store) HashAt(path string) string {
	s.mu.RLock()
	h := s.tree[path]
	s.mu.RUnlock()
	return h
}

// GetAt returns the entity bound at path, or false.
func (s *Store) GetAt(path string) (Entity, bool) {
	s.mu.RLock()
	h, ok := s.tree[path]
	if !ok {
		s.mu.RUnlock()
		return Entity{}, false
	}
	e, ok := s.content[h]
	s.mu.RUnlock()
	return e, ok
}

// BoundEntities snapshots every entity bound at a path under prefix (any depth).
func (s *Store) BoundEntities(prefix string) []Entity {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Entity
	for path, h := range s.tree {
		if startsWith(prefix, path) {
			if e, ok := s.content[h]; ok {
				out = append(out, e)
			}
		}
	}
	return out
}

// Listing returns a one-level listing under prefix (a path; a trailing "/" is
// added if absent), sorted by segment. Each row carries the hex hash bound
// directly at the segment (empty if it is only an interior node) and whether it
// has children (§3.9).
//
// -K DRAFT 2 §11.1 ("a listing whose store read fails partway answers 500
// storage_error, never a shorter 200") binds nothing here: the listing is one pass over
// an in-memory map under the read lock, with no I/O, no paging and no error path, so it
// cannot fail partway. It returns every row or does not return.
func (s *Store) Listing(prefix string) []listingRow {
	if len(prefix) == 0 || prefix[len(prefix)-1] != '/' {
		prefix += "/"
	}
	plen := len(prefix)
	type cell struct {
		hash   string
		deeper bool
	}
	acc := make(map[string]*cell)
	s.mu.RLock()
	for path, hash := range s.tree {
		if len(path) <= plen || path[:plen] != prefix {
			continue
		}
		rest := path[plen:]
		if i := indexByte(rest, '/'); i >= 0 {
			seg := rest[:i]
			c := acc[seg]
			if c == nil {
				acc[seg] = &cell{deeper: true}
			} else {
				c.deeper = true
			}
		} else {
			c := acc[rest]
			if c == nil {
				acc[rest] = &cell{hash: hash}
			} else {
				c.hash = hash
			}
		}
	}
	s.mu.RUnlock()

	rows := make([]listingRow, 0, len(acc))
	for seg, c := range acc {
		rows = append(rows, listingRow{Segment: seg, Hash: c.hash, HasChildren: c.deeper})
	}
	sortRows(rows)
	return rows
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func sortRows(rows []listingRow) {
	// small in-place insertion sort by segment (listings are small).
	for i := 1; i < len(rows); i++ {
		for j := i; j > 0 && rows[j-1].Segment > rows[j].Segment; j-- {
			rows[j-1], rows[j] = rows[j], rows[j-1]
		}
	}
}

// forget drops the content entry with hex hash h when no tree path binds it. It is
// used only for the peer's own §3.13 session records, which nothing references by
// hash, so the record count stays bounded under churn (§4.9 (b)).
func (s *Store) forget(h string) {
	if h == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, bound := range s.tree {
		if bound == h {
			return
		}
	}
	delete(s.content, h)
}
