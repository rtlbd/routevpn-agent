// Package awg drives userspace AmneziaWG engines (amneziawg-go, pinned in
// docs/awg.md) directly over their UAPI sockets, without 3x-ui. One engine
// is one amneziawg-go process and one rvawgN interface; the Agent talks to
// it only through /run/amneziawg/rvawgN.sock and never runs a command.
//
// The engine facts this package relies on are cited with the engine's
// file:line in docs/awg.md, and the requirement IDs (U*, G*) of the Phase 1
// contract are referenced in comments and tests. In short:
//
//   - set applies line by line with no rollback and stops at the first
//     error; after an error the engine reads the rest of the stream as an
//     operation and logs it raw (device/uapi.go:289-291, 743-770). So every
//     write is validated first, secrets go alone and first in a device-only
//     set, and every result is read back (U9, U13).
//   - re-inserting an allowed IP held by another peer silently moves it
//     (device/allowedips.go:117-122): addresses are checked against what
//     the engine holds before any write (U11).
//   - get always dumps every peer, preshared keys included: the parser keeps
//     only what the Agent needs and never keeps secrets it does not need
//     (G2).
//   - a userspace engine keeps peers in memory only: an engine that is not
//     running holds no peer.
package awg
